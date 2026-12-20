//go:build windows

/*
 * Copyright 2019-2026 by Nedim Sabic Sabic
 * https://www.fibratus.io
 * All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package probe

import (
	"cmp"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/util/filetime"
	"github.com/rabbitstack/fibratus/pkg/util/pair"
	"github.com/rabbitstack/fibratus/pkg/util/periodical"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"github.com/saferwall/pe/log"
)

// maxStackWait specifies the maximum period an entry (an event
// waiting for its stack walk, or a stack walk waiting for its
// event) can reside in the pending map before it is evicted.
var maxStackWait = time.Second * 2

// evictInterval specifies the interval at which the pending
// map is scanned for expired entries.
var evictInterval = time.Millisecond * 500

// maxFreeEvents bounds the parked events the linker keeps for reuse.
const maxFreeEvents = 1024

// CallstackStats groups callstack linking counters.
type CallstackStats struct {
	// Flushes computes overall flushes for unmatched stackwalk events
	Flushes atomic.Uint64

	// FlushesProcs computes overall flushes for unmatched stackwalk events per process.
	FlushesProcs sync.Map

	// FlushesEvents computes overall flushes for unmatched stackwalks per event type.
	FlushesEvents sync.Map

	// UnorderedMatches counts the unordered stackwalk matches.
	UnorderedMatches atomic.Uint64

	// UnorderedEnqueued counts enqueued unordered stackwalk matches.
	UnorderedEnqueued atomic.Uint64

	// SurrogateProcessCompletions counts the number of hits where the callstack is
	// attributed from the surrogate thread creation event.
	SurrogateProcessCompletions atomic.Uint64
}

func (s *CallstackStats) Procs() map[string]uint64 {
	procs := make(map[string]uint64)
	s.FlushesProcs.Range(func(key, value any) bool {
		procs[key.(string)] = value.(*atomic.Uint64).Load()
		return true
	})
	return procs
}

func (s *CallstackStats) Events() map[string]uint64 {
	events := make(map[string]uint64)
	s.FlushesEvents.Range(func(key, value any) bool {
		events[key.(string)] = value.(*atomic.Uint64).Load()
		return true
	})
	return events
}

// stackIndex pairs an event with its stack walk. The raw timestamp alone
// collides when two threads log an event within the same 100ns tick.
type stackIndex = pair.Pair[uint64, uint32]

// reservedStack is a callstack parked under the timestamp and thread of the
// event it belongs to.
type reservedStack struct {
	pid, tid uint32
	addrs    va.Callstack
}

// CallstackLinker splices callstack return addresses into the
// events that triggered them. Events eligible for stack enrichment
// are held in a pending map indexed by stack id until the respective
// stack walk event arrives. Since the two can arrive in either order,
// an early stack walk is parked in the same map until its event shows
// up. Once paired, the event is decorated with the return addresses
// which are later subject to symbolization.
type CallstackLinker struct {
	// buckets holds events waiting for their stack walk and stack walks waiting for their event
	buckets map[stackIndex]*event.Event

	periodical *periodical.Periodical

	procs map[uint32]*event.Event // stores CreateProcess events with surrogate parent

	// stacks holds the stack walks that arrived for reserved events and are waiting to be claimed
	stacks map[stackIndex]reservedStack

	// free holds the dispatched parked events for reuse
	free []*event.Event

	probe *Probe
}

// Put registers an event that is eligible for stack enrichment. If its
// stack walk has already arrived or the reservation exists, the callstack
// is attached and the event is returned for publishing. Otherwise, the event
// is parked until splice receives the stack walk.
func (l *CallstackLinker) Put(e *event.Event) *event.Event {
	index := pair.New(e.RawTimestamp(), e.Tid)

	// the stack walk arrived ahead of the event
	if stack, ok := l.stacks[index]; ok {
		l.probe.stats.Callstack.UnorderedMatches.Add(1)
		delete(l.stacks, index)
		e.SetParam(params.Callstack, params.Addresses(stack.addrs))
		// the surrogate process must be published ahead of the thread
		l.completeSurrogate(e, stack.addrs)
		return e
	}

	// the process is created on behalf of brokered
	// process and the callstack return addresses
	// need to be obtained from the surrogate process.
	// Only track it while it is parked, otherwise the
	// entry would never be cleaned up
	c := l.park(e)
	if e.IsSurrogateProcess() {
		l.procs[e.Params.GetPid()] = c
	}

	// park the event indexed by timestamp and thread
	l.buckets[index] = c

	return nil
}

// park copies the event, which the pipeline recycles once the sink returns,
// into one of the free events.
func (l *CallstackLinker) park(e *event.Event) *event.Event {
	var c *event.Event
	if n := len(l.free); n > 0 {
		c = l.free[n-1]
		l.free[n-1] = nil
		l.free = l.free[:n-1]
	} else {
		c = new(event.Event)
	}
	e.CopyTo(c)
	return c
}

// dispatchParked dispatches the parked event and keeps it for reuse. Handlers
// must not retain the event past the call, the same as for pipeline events.
func (l *CallstackLinker) dispatchParked(evt *event.Event) {
	l.dispatchEvent(evt)
	evt.Reset()
	if len(l.free) < maxFreeEvents {
		l.free = append(l.free, evt)
	}
}

// Link receives the stack walk data and attempts to connect the
// originating event to its callstack. If the connection succeeds
// the originating events are then decorated with callstack return
// addresses and dispatched to consumers/listeners. If the originating
// event hasn't arrived yet, the stack walk is parked.
func (l *CallstackLinker) Link(ts uint64, pid, tid uint32, addrs va.Callstack) {
	index := pair.New(ts, tid)
	evt, ok := l.buckets[index]
	if !ok {
		// park the stack walk, the event hasn't reached Put yet
		l.probe.stats.Callstack.UnorderedEnqueued.Add(1)
		l.stacks[index] = reservedStack{pid: pid, tid: tid, addrs: addrs}
		return
	}

	delete(l.buckets, index)
	l.removeSurrogate(evt)

	evt.SetParam(params.Callstack, params.Addresses(addrs))

	l.completeSurrogate(evt, addrs)
	l.dispatchParked(evt)
}

// completeSurrogate obtains the callstack of a CreateProcess event with a
// surrogate parent from the CreateRemoteThread event generated by the
// surrogate/brokering process, such as Secondary Logon. If the remote process
// id is present in the procs map, the stack is attached to the parked
// CreateProcess event, which is published before the CreateRemoteThread event
// since it happened first.
func (l *CallstackLinker) completeSurrogate(evt *event.Event, addrs va.Callstack) {
	if !evt.IsCreateRemoteThread() {
		return
	}

	pid := evt.Params.GetPid()
	proc, ok := l.procs[pid]
	if !ok {
		return
	}

	proc.SetParam(params.Callstack, params.Addresses(addrs.Clone()))
	delete(l.procs, pid)
	delete(l.buckets, pair.New(proc.RawTimestamp(), proc.Tid))
	l.probe.stats.Callstack.SurrogateProcessCompletions.Add(1)
	l.dispatchParked(proc)
}

// evictExpired removes entries that have been pending longer than the
// maximum stack wait period. Events are published without the callstack,
// while orphaned stack walks are discarded.
func (l *CallstackLinker) evictExpired() {
	for key, s := range l.stacks {
		if !l.expired(filetime.Nanoseconds(key.First)) {
			continue
		}
		s.addrs.ReleasePool()
		delete(l.stacks, key)
	}

	var expired []stackIndex
	for key := range l.buckets {
		if l.expired(filetime.Nanoseconds(key.First)) {
			expired = append(expired, key)
		}
	}

	slices.SortFunc(expired, func(a, b stackIndex) int {
		return cmp.Or(cmp.Compare(a.First, b.First), cmp.Compare(a.Second, b.Second))
	})

	for _, key := range expired {
		evt := l.buckets[key]
		delete(l.buckets, key)
		l.removeSurrogate(evt)

		l.probe.stats.Callstack.Flushes.Add(1)
		if evt.PS != nil {
			flushes, _ := l.probe.stats.Callstack.FlushesProcs.LoadOrStore(evt.PS.Name, new(atomic.Uint64))
			flushes.(*atomic.Uint64).Add(1)
		}
		flushes, _ := l.probe.stats.Callstack.FlushesEvents.LoadOrStore(evt.Name(), new(atomic.Uint64))
		flushes.(*atomic.Uint64).Add(1)
		// recycling resets the event, so the stats read it first
		l.dispatchParked(evt)
	}
}

func (l *CallstackLinker) dispatchEvent(evt *event.Event) {
	if err := l.probe.dispatchEvent(evt); err != nil && !errors.Is(err, filter.ErrEventFilteredOut) {
		log.Warnf("callstack linker dispatch: %v", err)
	}
}

// removeSurrogate stops tracking the CreateProcess event with surrogate
// parent. The linker is only accessed from the pipeline goroutine.
func (l *CallstackLinker) removeSurrogate(e *event.Event) {
	if e.IsSurrogateProcess() {
		delete(l.procs, e.Params.GetPid())
	}
}

// doPeriodic advances the event-time clock and evicts the expired entries once per
// eviction interval.
func (l *CallstackLinker) doPeriodic(ts int64) { l.periodical.Do(ts, l.evictExpired) }

// expired reports whether an entry parked at the given clock reading has
// waited longer than maxStackWait.
func (l *CallstackLinker) expired(at int64) bool {
	return l.periodical.Clock()-at >= int64(maxStackWait)
}

// NewCallstackLinker creates a new callstack linker which receives
// the probe. Events that outlive the maximum stack wait period are
// evicted to the handlers/consumers without the callstack.
func NewCallstackLinker(probe *Probe) *CallstackLinker {
	l := &CallstackLinker{
		probe:      probe,
		periodical: periodical.New(evictInterval),
		buckets:    make(map[stackIndex]*event.Event),
		procs:      make(map[uint32]*event.Event),
		stacks:     make(map[stackIndex]reservedStack),
	}
	return l
}
