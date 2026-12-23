/*
 * Copyright 2026 by Nedim Sabic Sabic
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

package pipeline

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
)

const (
	// maxSpare is the most staged events whose slice the drainer keeps for
	// reuse.
	maxSpare = 1 << 13
	// freeCap bounds the recycled events a stage keeps for its source. It
	// covers how far the number of events in flight swings on a busy host.
	freeCap = 1 << 14
	// trimInterval is the period over which a stage measures how many events
	// its source acquires, and so how many it keeps. Activity on a quiet host
	// comes in bursts a few seconds apart. A shorter interval drops the events
	// of a burst before the next one can reuse them.
	trimInterval = 5 * time.Second
)

// staged is a published event with its timestamp and the time it arrived.
type staged struct {
	ev      *event.Event
	ts, now int64
}

// stage holds the events a source published since the drainer last collected
// them, and the recycled events the source acquires. Its lock is only held to
// take or add an event, or for the drainer to swap the slices, so a source
// never waits for the drainer's heap work. Waiting is costly: the ETW
// callbacks run locked to their thread, and waking a thread that slept on a
// lock takes hundreds of microseconds on a busy host. At 64 bytes, the stages
// of different sources don't share a cache line.
type stage struct {
	mu     sync.Mutex
	events []staged
	free   []*event.Event
	taken  int32 // events the source acquired since the last trim
	want   int32 // events the source acquired in the interval before
}

// get returns a recycled event, or a new one if the source used them up. The
// per-source free list replaces a sync.Pool, whose per-P caches miss when the
// drainer recycles events on another P than the source acquires them on.
func (s *stage) get() *event.Event {
	s.mu.Lock()
	s.taken++
	n := len(s.free) - 1
	if n < 0 {
		s.mu.Unlock()
		return new(event.Event)
	}
	ev := s.free[n]
	s.free[n] = nil
	s.free = s.free[:n]
	s.mu.Unlock()
	return ev
}

// put resets an event the source didn't publish and keeps it for reuse. The
// event must not be used afterwards.
func (s *stage) put(ev *event.Event) {
	ev.Reset()
	s.mu.Lock()
	if len(s.free) < s.keep() {
		s.free = append(s.free, ev)
	}
	s.mu.Unlock()
}

// keep is how many free events the stage holds at most. A source keeps what
// it acquired in the last interval, so a quiet source doesn't hoard events a
// busy one then has to allocate.
func (s *stage) keep() int {
	return int(min(max(s.want, s.taken), freeCap))
}

// add appends a published event. It reports false, and keeps nothing, once
// the pipeline is closed. The check runs under the lock, so an event either
// lands before the final flush or is turned away.
func (s *stage) add(ev *event.Event, ts, now int64, closed *atomic.Bool) bool {
	s.mu.Lock()
	if closed.Load() {
		s.mu.Unlock()
		return false
	}
	s.events = append(s.events, staged{ev: ev, ts: ts, now: now})
	s.mu.Unlock()
	return true
}

// swap hands the staged events to the caller and stages into spare from
// then on. It tops up the free list from the tail of the reset events in
// recycled and returns what is left of them.
func (s *stage) swap(spare []staged, recycled []*event.Event) ([]staged, []*event.Event) {
	s.mu.Lock()
	events := s.events
	s.events = spare
	rest := len(recycled) - min(max(s.keep()-len(s.free), 0), len(recycled))
	s.free = append(s.free, recycled[rest:]...)
	s.mu.Unlock()
	return events, recycled[:rest]
}

// trim starts a new interval and drops the free events beyond what the source
// acquired in the one that ended, so the memory a burst left behind is given
// back once the source calms down.
func (s *stage) trim() {
	s.mu.Lock()
	s.want, s.taken = min(s.taken, freeCap), 0
	if n := int(s.want); len(s.free) > n {
		clear(s.free[n:])
		s.free = s.free[:n]
	}
	s.mu.Unlock()
}

// barrier waits for an add that is under way to finish.
func (s *stage) barrier() {
	s.mu.Lock()
	//nolint:staticcheck // an empty critical section is the point
	s.mu.Unlock()
}
