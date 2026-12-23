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
	"fmt"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStageFillsACacheLine(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("the layout targets 64-bit platforms")
	}
	// a larger stage straddles the cache line of the next source's stage
	assert.EqualValues(t, 64, unsafe.Sizeof(stage{}))
}

func TestStage(t *testing.T) {
	var (
		s      stage
		closed atomic.Bool
	)
	e1, e2, e3 := &event.Event{}, &event.Event{}, &event.Event{}
	require.True(t, s.add(e1, 1, 10, &closed))
	require.True(t, s.add(e2, 2, 20, &closed))

	spare := make([]staged, 0, 4)
	got, _ := s.swap(spare, nil)
	assert.Equal(t, []staged{{e1, 1, 10}, {e2, 2, 20}}, got)

	require.True(t, s.add(e3, 3, 30, &closed))
	got, _ = s.swap(nil, nil)
	assert.Equal(t, []staged{{e3, 3, 30}}, got)
	assert.Same(t, &spare[:1][0], &got[0], "the spare was not reused")

	closed.Store(true)
	assert.False(t, s.add(e1, 4, 40, &closed))
	got, _ = s.swap(nil, nil)
	assert.Empty(t, got, "a closed stage kept an event")
}

func TestStageFreeList(t *testing.T) {
	tests := []struct {
		name                  string
		taken, free, recycled int
		wantFree, wantRest    int
	}{
		{name: "a quiet source gets none", taken: 0, free: 0, recycled: 20, wantFree: 0, wantRest: 20},
		{name: "refills what was taken", taken: 30, free: 10, recycled: 50, wantFree: 30, wantRest: 30},
		{name: "fills up to the cap", taken: freeCap + 100, free: freeCap - 5, recycled: 20, wantFree: freeCap, wantRest: 15},
		{name: "already full", taken: 50, free: 50, recycled: 3, wantFree: 50, wantRest: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := stage{taken: int32(tt.taken), free: make([]*event.Event, tt.free)}
			recycled := make([]*event.Event, tt.recycled)
			for i := range recycled {
				recycled[i] = &event.Event{}
			}
			_, rest := s.swap(nil, recycled)
			assert.Len(t, s.free, tt.wantFree)
			assert.Len(t, rest, tt.wantRest)
			if tt.wantRest > 0 {
				assert.Same(t, recycled[0], rest[0], "the free list took the head of recycled")
			}
		})
	}
}

func TestStageGet(t *testing.T) {
	var s stage
	ev := s.get()
	require.NotNil(t, ev, "an empty free list must allocate")
	ev.PID = 4
	s.put(ev)
	assert.Zero(t, ev.PID, "put must reset the event")
	assert.Same(t, ev, s.get())
	assert.Empty(t, s.free)
}

// TestDeliveredEventsAreReused checks that the drainer hands delivered events
// back to the source instead of the source allocating new ones.
func TestDeliveredEventsAreReused(t *testing.T) {
	c := &collector{t: t}
	p := newTestPipeline(t, 1, c, func(cfg *Config) { cfg.FlushInterval = time.Millisecond })
	go p.Start()
	ev := p.Acquire(0)
	ev.Timestamp = 1
	p.Publish(0, ev)
	waitFor(t, "the event to be reused", func() bool {
		got := p.Acquire(0)
		p.Release(0, got)
		return got == ev
	})
	p.Close()
}

func TestCollectDropsOversizedSpares(t *testing.T) {
	tests := []struct {
		n    int
		kept bool
	}{
		{n: 100, kept: true},
		{n: maxSpare + 1, kept: false},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("events=%d", tt.n), func(t *testing.T) {
			c := &collector{t: t}
			p := newTestPipeline(t, 1, c, nil)
			for ts := 1; ts <= tt.n; ts++ {
				require.NoError(t, put(t, p, 0, int64(ts), 0))
			}
			p.mu.Lock()
			p.collect()
			p.mu.Unlock()
			assert.Equal(t, tt.kept, p.spare[0] != nil)
			p.Close()
			assert.EqualValues(t, tt.n, c.n.Load())
		})
	}
}

func TestStageTrim(t *testing.T) {
	tests := []struct {
		name     string
		used     []int // events the source takes and gives back in each interval
		wantFree []int // free events after each trim
	}{
		{name: "a busy source keeps them", used: []int{100, 100, 100}, wantFree: []int{100, 100, 100}},
		{name: "a quiet source gives them back", used: []int{100, 0}, wantFree: []int{100, 0}},
		{name: "keeps what it used", used: []int{100, 40}, wantFree: []int{100, 40}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s stage
			for i, n := range tt.used {
				taken := make([]*event.Event, n)
				for j := range taken {
					taken[j] = s.get()
				}
				for _, ev := range taken {
					s.put(ev)
				}
				s.trim()
				assert.Len(t, s.free, tt.wantFree[i], "trim %d", i)
			}
		})
	}
}

func TestDrainerTrimsFreeLists(t *testing.T) {
	var clock atomic.Int64
	clock.Store(testNow)
	p := newTestPipeline(t, 1, &collector{t: t}, func(cfg *Config) {
		cfg.Clock = clock.Load
	})
	taken := make([]*event.Event, 100)
	for i := range taken {
		taken[i] = p.Acquire(0)
	}
	for _, ev := range taken {
		p.Release(0, ev)
	}
	p.pop(false)
	require.Len(t, p.stages[0].free, 100, "the source used them in the first interval")
	p.pop(false)
	require.Len(t, p.stages[0].free, 100, "trimmed before the interval was up")
	clock.Add(int64(trimInterval))
	p.pop(false)
	assert.Empty(t, p.stages[0].free, "a quiet source kept its free events")
	p.Close()
}

// TestBurstsReuseEvents checks that activity that comes and goes every few
// seconds, as on a desktop, reuses the events of the burst before.
func TestBurstsReuseEvents(t *testing.T) {
	const burst = 10_000
	var clock atomic.Int64
	clock.Store(testNow)
	p := newTestPipeline(t, 1, SinkFunc(func(*event.Event) {}), func(cfg *Config) {
		cfg.Clock = clock.Load
		cfg.Lag = time.Second
	})
	seen := make(map[*event.Event]struct{})
	for range 4 {
		for range burst {
			ev := p.Acquire(0)
			seen[ev] = struct{}{}
			ev.Timestamp = clock.Load()
			p.Publish(0, ev)
		}
		for range 3 {
			clock.Add(int64(time.Second))
			p.run(false)
		}
	}
	p.Close()
	assert.Equal(t, burst, len(seen), "events allocated for the bursts")
}

// BenchmarkBursts delivers bursts of events of all types two seconds apart on
// a simulated clock. The allocations show how many events a burst can't reuse
// from the one before.
func BenchmarkBursts(b *testing.B) {
	const burst = 10_000
	var clock atomic.Int64
	clock.Store(testNow)
	cfg := DefaultConfig(1)
	cfg.Sink = SinkFunc(func(*event.Event) {})
	cfg.Clock = clock.Load
	cfg.Lag = time.Second
	p, err := New(cfg)
	require.NoError(b, err)
	types := event.AllTypes()

	b.ReportAllocs()
	i := 0
	for b.Loop() {
		ev := p.Acquire(0)
		ev.Timestamp = clock.Load()
		ev.Params = ev.Params.Init(types[i%len(types)])
		p.Publish(0, ev)
		if i++; i%burst == 0 {
			for range 2 {
				clock.Add(int64(time.Second))
				p.run(false)
			}
		}
	}
	p.Close()
}
