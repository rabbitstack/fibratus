//go:build windows && !integration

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

package probe

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/probehandlers"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/util/pair"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// baseTime is the event-time origin of the linker tests. The linker is driven
// by event time only, so no test depends on the wall clock. The value is a
// multiple of 100ns to survive the round trip through the FILETIME format.
var baseTime = time.Date(2026, time.January, 1, 12, 0, 0, 0, time.UTC)

func newTestLinker(t *testing.T) (*CallstackLinker, *recordingHandler) {
	t.Helper()
	p := &Probe{}
	h := &recordingHandler{}
	p.AddEventHandler(h)
	return NewCallstackLinker(p), h
}

func newFileEvent(ts time.Time) *event.Event {
	return &event.Event{
		Type:      event.CreateFile,
		PID:       1000,
		Tid:       1001,
		Timestamp: ts,
		Params: event.ParamsOf(
			event.NewParam(params.FilePath, params.Path, params.Str(`C:\Temp\file.txt`)),
			vacantCallstack(),
		),
	}
}

// newProcessEvent builds a CreateProcess event. The process is created on
// behalf of a surrogate when the parent and the real parent differ.
func newProcessEvent(ts time.Time, pid, ppid, realPpid uint32) *event.Event {
	return &event.Event{
		Type:      event.CreateProcess,
		PID:       pid,
		Tid:       1,
		Timestamp: ts,
		Params: event.ParamsOf(
			event.NewParam(params.ProcessID, params.PID, params.U32(pid)),
			event.NewParam(params.ProcessParentID, params.PID, params.U32(ppid)),
			event.NewParam(params.ProcessRealParentID, params.PID, params.U32(realPpid)),
			vacantCallstack(),
		),
	}
}

// newThreadEvent builds a CreateThread event. The thread is remote when the
// creator and the target process differ.
func newThreadEvent(ts time.Time, creatorPID, targetPID uint32) *event.Event {
	return &event.Event{
		Type:      event.CreateThread,
		PID:       creatorPID,
		Tid:       1,
		Timestamp: ts,
		Params: event.ParamsOf(
			event.NewParam(params.ProcessID, params.PID, params.U32(targetPID)),
			vacantCallstack(),
		),
	}
}

// vacantCallstack is the empty callstack slot parsed events carry until the
// linker fills it in.
func vacantCallstack() event.Param {
	return event.NewParam(params.Callstack, params.Slice, params.Value{})
}

// stackIndexOf returns the index the event is parked under.
func stackIndexOf(e *event.Event) stackIndex { return pair.New(e.RawTimestamp(), e.Tid) }

func testStack() va.Callstack { return va.Callstack{0x7ffd0001, 0x7ffd0002, 0xfffff80000000001} }

func callstackOf(e *event.Event) []va.Address {
	return e.Params.GetAddressesByName(params.Callstack)
}

func TestNewCallstackLinker(t *testing.T) {
	p := &Probe{}
	l := NewCallstackLinker(p)

	assert.Same(t, p, l.probe)
	assert.Equal(t, evictInterval, l.periodical.Interval())
	assert.Empty(t, l.buckets)
	assert.Empty(t, l.stacks)
	assert.Empty(t, l.procs)
}

func TestCallstackLinkerEventBeforeStackWalk(t *testing.T) {
	l, h := newTestLinker(t)
	e := newFileEvent(baseTime)

	require.Nil(t, l.Put(e), "the event must be parked until its stack walk arrives")
	require.Len(t, l.buckets, 1)
	require.Empty(t, h.events)

	l.Link(e.RawTimestamp(), 1000, 1001, testStack())

	require.Len(t, h.events, 1)
	assert.Equal(t, []va.Address(testStack()), callstackOf(h.events[0]))
	assert.Equal(t, event.CreateFile, h.events[0].Type)
	assert.Empty(t, l.buckets)
	assert.Empty(t, l.stacks)
}

func TestCallstackLinkerStackWalkBeforeEvent(t *testing.T) {
	l, h := newTestLinker(t)
	e := newFileEvent(baseTime)

	l.Link(e.RawTimestamp(), 1000, 1001, testStack())

	require.Len(t, l.stacks, 1)
	assert.Equal(t, uint32(1000), l.stacks[stackIndexOf(e)].pid)
	assert.Equal(t, uint32(1001), l.stacks[stackIndexOf(e)].tid)

	paired := l.Put(e)

	require.Same(t, e, paired, "an already paired event is returned to the caller for publishing")
	assert.Equal(t, []va.Address(testStack()), callstackOf(paired))
	assert.Empty(t, h.events, "Put must not dispatch on its own")
	assert.Empty(t, l.stacks)
	assert.Empty(t, l.buckets)
}

func TestCallstackLinkerParksCopyOfEvent(t *testing.T) {
	l, h := newTestLinker(t)
	e := newFileEvent(baseTime)
	ts := e.RawTimestamp()

	require.Nil(t, l.Put(e))
	// the pipeline recycles the event as soon as the sink returns
	e.Reset()
	l.Link(ts, 1000, 1001, testStack())

	require.Len(t, h.events, 1)
	assert.Equal(t, uint32(1000), h.events[0].PID)
	assert.Equal(t, `C:\Temp\file.txt`, h.events[0].GetParamAsString(params.FilePath))
}

func TestCallstackLinkerMatchesOnTimestamp(t *testing.T) {
	l, h := newTestLinker(t)
	first := newFileEvent(baseTime)
	second := newFileEvent(baseTime.Add(100 * time.Nanosecond))

	require.Nil(t, l.Put(first))
	require.Nil(t, l.Put(second))

	l.Link(second.RawTimestamp(), 1000, 1001, testStack())

	require.Len(t, h.events, 1)
	assert.Equal(t, second.Timestamp.UnixNano(), h.events[0].Timestamp.UnixNano())
	assert.Contains(t, l.buckets, stackIndexOf(first))
}

func TestCallstackLinkerTimestampCollision(t *testing.T) {
	otherStack := va.Callstack{0x7ffd0003, 0xfffff80000000002}

	// both threads log an event within the same 100ns tick
	newEvents := func() (*event.Event, *event.Event) {
		first := newFileEvent(baseTime)
		second := newFileEvent(baseTime)
		second.PID, second.Tid = 2000, 2001
		return first, second
	}

	assertLinked := func(t *testing.T, events []*event.Event) {
		t.Helper()
		require.Len(t, events, 2, "no event is lost")
		for _, e := range events {
			switch e.Tid {
			case 1001:
				assert.Equal(t, []va.Address(testStack()), callstackOf(e))
			case 2001:
				assert.Equal(t, []va.Address(otherStack), callstackOf(e))
			default:
				t.Fatalf("unexpected event from thread %d", e.Tid)
			}
		}
	}

	t.Run("events before stack walks", func(t *testing.T) {
		l, h := newTestLinker(t)
		first, second := newEvents()

		require.Nil(t, l.Put(first))
		require.Nil(t, l.Put(second))
		l.Link(second.RawTimestamp(), 2000, 2001, otherStack)
		l.Link(first.RawTimestamp(), 1000, 1001, testStack())

		assertLinked(t, h.events)
		assert.Empty(t, l.buckets)
		assert.Empty(t, l.stacks)
	})

	t.Run("stack walks before events", func(t *testing.T) {
		l, _ := newTestLinker(t)
		first, second := newEvents()

		l.Link(first.RawTimestamp(), 1000, 1001, testStack())
		l.Link(second.RawTimestamp(), 2000, 2001, otherStack)

		paired := []*event.Event{l.Put(first), l.Put(second)}
		require.NotContains(t, paired, (*event.Event)(nil))
		assertLinked(t, paired)
		assert.Empty(t, l.buckets)
		assert.Empty(t, l.stacks)
	})
}

func TestCallstackLinkerRepeatedStackWalkIsParked(t *testing.T) {
	l, h := newTestLinker(t)
	e := newFileEvent(baseTime)

	require.Nil(t, l.Put(e))
	l.Link(e.RawTimestamp(), 1000, 1001, testStack())
	l.Link(e.RawTimestamp(), 1000, 1001, testStack())

	assert.Len(t, h.events, 1, "the event is dispatched only once")
	assert.Len(t, l.stacks, 1)
}

func TestCallstackLinkerTracksOnlyParkedSurrogates(t *testing.T) {
	t.Run("parked surrogate process is tracked", func(t *testing.T) {
		l, _ := newTestLinker(t)
		require.Nil(t, l.Put(newProcessEvent(baseTime, 200, 10, 20)))
		assert.Contains(t, l.procs, uint32(200))
	})

	t.Run("regular process is not tracked", func(t *testing.T) {
		l, _ := newTestLinker(t)
		require.Nil(t, l.Put(newProcessEvent(baseTime, 200, 10, 10)))
		assert.Empty(t, l.procs)
	})

	t.Run("surrogate with an early stack walk is not tracked", func(t *testing.T) {
		l, _ := newTestLinker(t)
		e := newProcessEvent(baseTime, 200, 10, 20)
		l.Link(e.RawTimestamp(), 20, 1, testStack())
		require.NotNil(t, l.Put(e))
		assert.Empty(t, l.procs, "an unparked event would never be cleaned up")
	})

	t.Run("surrogate with its own stack walk is untracked", func(t *testing.T) {
		l, h := newTestLinker(t)
		e := newProcessEvent(baseTime, 200, 10, 20)
		require.Nil(t, l.Put(e))
		l.Link(e.RawTimestamp(), 20, 1, testStack())
		assert.Len(t, h.events, 1)
		assert.Empty(t, l.procs)
		assert.Empty(t, l.buckets)
	})
}

func TestCallstackLinkerSurrogateProcess(t *testing.T) {
	l, h := newTestLinker(t)
	proc := newProcessEvent(baseTime, 200, 10, 20)
	thread := newThreadEvent(baseTime.Add(time.Millisecond), 20, 200)

	require.Nil(t, l.Put(proc))
	require.Nil(t, l.Put(thread))

	l.Link(thread.RawTimestamp(), 20, 1, testStack())

	require.Len(t, h.events, 2)
	assert.Equal(t, event.CreateProcess, h.events[0].Type, "the process was created first")
	assert.Equal(t, event.CreateThread, h.events[1].Type)
	for _, e := range h.events {
		assert.Equal(t, []va.Address(testStack()), callstackOf(e), e.Type.String())
	}
	assert.NotSame(t, &callstackOf(h.events[0])[0], &callstackOf(h.events[1])[0],
		"each event must own its return addresses as the symbolizer releases them")
	assert.Empty(t, l.buckets)
	assert.Empty(t, l.procs)
}

func TestCallstackLinkerLocalThreadDoesNotCompleteSurrogate(t *testing.T) {
	l, h := newTestLinker(t)
	proc := newProcessEvent(baseTime, 200, 10, 20)
	thread := newThreadEvent(baseTime.Add(time.Millisecond), 200, 200)

	require.Nil(t, l.Put(proc))
	require.Nil(t, l.Put(thread))
	l.Link(thread.RawTimestamp(), 200, 1, testStack())

	require.Len(t, h.events, 1)
	assert.Equal(t, event.CreateThread, h.events[0].Type)
	assert.Contains(t, l.procs, uint32(200))
	assert.Contains(t, l.buckets, stackIndexOf(proc))
}

func TestCallstackLinkerSurrogateWithEarlyThreadStackWalk(t *testing.T) {
	l, h := newTestLinker(t)
	proc := newProcessEvent(baseTime, 200, 10, 20)
	thread := newThreadEvent(baseTime.Add(time.Millisecond), 20, 200)

	require.Nil(t, l.Put(proc))
	l.Link(thread.RawTimestamp(), 20, 1, testStack())
	require.NotNil(t, l.Put(thread))

	require.Len(t, h.events, 1)
	assert.Equal(t, []va.Address(testStack()), callstackOf(h.events[0]))
	assert.Empty(t, l.procs)
}

func TestCallstackLinkerEviction(t *testing.T) {
	tests := []struct {
		name      string
		age       time.Duration
		wantEvict bool
	}{
		{"fresh entry is retained", maxStackWait / 2, false},
		{"entry just below the deadline is retained", maxStackWait - 100*time.Nanosecond, false},
		{"entry at the deadline is evicted", maxStackWait, true},
		{"stale entry is evicted", maxStackWait * 3, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, h := newTestLinker(t)
			parked := newFileEvent(baseTime)
			orphan := newFileEvent(baseTime.Add(100 * time.Nanosecond))

			require.Nil(t, l.Put(parked))
			l.Link(orphan.RawTimestamp(), 1, 2, testStack().Clone())

			l.doPeriodic(orphan.Timestamp.Add(tt.age).UnixNano() - 100)
			if !tt.wantEvict {
				assert.Empty(t, h.events)
				assert.Len(t, l.buckets, 1)
				assert.Len(t, l.stacks, 1)
				return
			}
			require.Len(t, h.events, 1, "the parked event is published")
			assert.False(t, h.events[0].Params.Contains(params.Callstack), "without the callstack")
			assert.Empty(t, l.buckets)

			// the orphan is 100ns younger than the parked event
			l.doPeriodic(orphan.Timestamp.Add(tt.age + evictInterval).UnixNano())
			assert.Empty(t, l.stacks, "orphaned stack walks are discarded")
			assert.Len(t, h.events, 1, "orphaned stack walks are never published")
		})
	}
}

func TestCallstackLinkerEvictionIsThrottled(t *testing.T) {
	l, h := newTestLinker(t)
	now := baseTime.Add(maxStackWait * 2)

	l.doPeriodic(now.UnixNano()) // the first tick always fires
	require.Nil(t, l.Put(newFileEvent(baseTime)))

	l.doPeriodic(now.Add(evictInterval - time.Nanosecond).UnixNano())
	assert.Empty(t, h.events, "no scan before the eviction interval elapses")

	l.doPeriodic(now.Add(evictInterval).UnixNano())
	assert.Len(t, h.events, 1)
}

func TestCallstackLinkerEvictsInTimestampOrder(t *testing.T) {
	l, h := newTestLinker(t)
	const n = 50
	for i := range n {
		require.Nil(t, l.Put(newFileEvent(baseTime.Add(time.Duration(i)*time.Microsecond))))
	}

	l.doPeriodic(baseTime.Add(maxStackWait * 2).UnixNano())

	require.Len(t, h.events, n)
	for i := 1; i < n; i++ {
		require.True(t, h.events[i-1].Timestamp.Before(h.events[i].Timestamp), "event %d is out of order", i)
	}
}

func TestCallstackLinkerClockNeverGoesBackwards(t *testing.T) {
	l, h := newTestLinker(t)

	l.doPeriodic(baseTime.Add(maxStackWait * 2).UnixNano())
	require.Nil(t, l.Put(newFileEvent(baseTime)))
	// an out-of-order event must not rewind the event-time clock
	l.doPeriodic(baseTime.UnixNano())
	l.doPeriodic(baseTime.Add(maxStackWait*2 + evictInterval).UnixNano())

	assert.Len(t, h.events, 1)
}

func TestCallstackLinkerEvictsSurrogate(t *testing.T) {
	l, h := newTestLinker(t)
	require.Nil(t, l.Put(newProcessEvent(baseTime, 200, 10, 20)))

	l.doPeriodic(baseTime.Add(maxStackWait).UnixNano())

	assert.Len(t, h.events, 1)
	assert.Empty(t, l.procs)
	assert.Empty(t, l.buckets)
}

func TestCallstackLinkerEvictionStats(t *testing.T) {
	l, _ := newTestLinker(t)
	e := newFileEvent(baseTime)
	e.PS = &pstypes.PS{Name: "linker-stats.exe"}
	require.Nil(t, l.Put(e))

	l.doPeriodic(baseTime.Add(maxStackWait).UnixNano())

	byProc, _ := l.probe.stats.Callstack.FlushesProcs.Load("linker-stats.exe")
	byEvent, _ := l.probe.stats.Callstack.FlushesEvents.Load(e.Name())

	assert.Equal(t, uint64(1), l.probe.stats.Callstack.Flushes.Load())
	assert.Equal(t, uint64(1), byProc.(*atomic.Uint64).Load())
	assert.Equal(t, uint64(1), byEvent.(*atomic.Uint64).Load())
}

func TestCallstackLinkerHandlerErrorStillRemovesEntry(t *testing.T) {
	l, h := newTestLinker(t)
	h.err = errors.New("handler failed")
	e := newFileEvent(baseTime)

	require.Nil(t, l.Put(e))
	l.Link(e.RawTimestamp(), 1000, 1001, testStack())

	assert.Len(t, h.events, 1)
	assert.Empty(t, l.buckets)
}

func TestCallstackLinkerReusesParkedEvents(t *testing.T) {
	l, h := newTestLinker(t)
	first := newFileEvent(baseTime)

	require.Nil(t, l.Put(first))
	parked := l.buckets[stackIndexOf(first)]
	l.Link(first.RawTimestamp(), 1000, 1001, testStack())

	require.Len(t, h.events, 1)
	require.Len(t, l.free, 1)
	assert.Same(t, parked, l.free[0])
	assert.Empty(t, parked.Params, "the dispatched event is reset")

	second := newFileEvent(baseTime.Add(time.Millisecond))
	require.Nil(t, l.Put(second))
	assert.Same(t, parked, l.buckets[stackIndexOf(second)])
	assert.Empty(t, l.free)

	l.Link(second.RawTimestamp(), 1000, 1001, testStack())
	require.Len(t, h.events, 2)
	assert.Equal(t, `C:\Temp\file.txt`, h.events[1].GetParamAsString(params.FilePath))
	assert.Equal(t, second.Timestamp, h.events[1].Timestamp)
}

func TestCallstackLinkerParksSurrogateOnce(t *testing.T) {
	l, _ := newTestLinker(t)
	proc := newProcessEvent(baseTime, 200, 10, 20)

	require.Nil(t, l.Put(proc))
	assert.Same(t, l.procs[200], l.buckets[stackIndexOf(proc)])
}

func TestCallstackLinkerRecyclesEvicted(t *testing.T) {
	l, h := newTestLinker(t)
	e := newFileEvent(baseTime)
	e.PS = &pstypes.PS{Name: "cmd.exe"}

	require.Nil(t, l.Put(e))
	l.doPeriodic(e.Timestamp.Add(maxStackWait * 2).UnixNano())

	require.Len(t, h.events, 1)
	assert.Equal(t, event.CreateFile, h.events[0].Type)
	assert.Len(t, l.free, 1)
	assert.Equal(t, uint64(1), l.probe.stats.Callstack.Flushes.Load())
	assert.Contains(t, l.probe.stats.Callstack.Procs(), "cmd.exe")
}

func TestCallstackLinkerFreeListIsBounded(t *testing.T) {
	l, _ := newTestLinker(t)
	for i := range maxFreeEvents + 10 {
		e := newFileEvent(baseTime.Add(time.Duration(i) * time.Microsecond))
		require.Nil(t, l.Put(e))
	}
	for key := range l.buckets {
		l.Link(key.First, 1000, key.Second, testStack())
	}
	assert.Len(t, l.free, maxFreeEvents)
}

// discardHandler drops the events, so the benchmarks measure only the linker.
type discardHandler struct{}

func (discardHandler) HandleEvent(*event.Event) error { return nil }

func (discardHandler) ID() probehandlers.ID { return probehandlers.RuleEngine }

func BenchmarkCallstackLinkerParkAndLink(b *testing.B) {
	p := &Probe{}
	p.AddEventHandler(discardHandler{})
	l := NewCallstackLinker(p)
	e := newFileEvent(baseTime)
	ts := e.RawTimestamp()
	stack := testStack()

	b.ReportAllocs()
	for b.Loop() {
		l.Put(e)
		l.Link(ts, 1000, 1001, stack)
	}
}
