//go:build linux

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

package ebpf

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestClock(t *testing.T) {
	c := NewClock()
	now := c.Now()
	assert.WithinDuration(t, time.Now(), c.Time(now), time.Second)
	assert.True(t, c.Time(0).IsZero())
	assertEstimate(t, c)
}

// assertEstimate checks the estimate against the clock, no matter how long the test is
// preempted in between.
func assertEstimate(t *testing.T, c *Clock) {
	t.Helper()
	before, estimate, after := c.Now(), c.Estimate(), c.Now()
	assert.GreaterOrEqual(t, estimate, before-uint64(minClockStep))
	assert.LessOrEqual(t, estimate, after+uint64(minClockStep))
}

// The offsets must not wobble with the time it takes to read the clocks. The pipeline
// relies on the estimate to never go backwards.
func TestClockOnlyFollowsSteps(t *testing.T) {
	const offset = int64(time.Hour)
	tests := map[string]struct {
		diff, precision time.Duration
		adopted         bool
	}{
		"noise":                {diff: -300 * time.Nanosecond, precision: 100 * time.Nanosecond},
		"preempted":            {diff: 4 * time.Millisecond, precision: 5 * time.Millisecond},
		"set ahead":            {diff: time.Second, precision: 100 * time.Nanosecond, adopted: true},
		"set back":             {diff: -time.Second, precision: 100 * time.Nanosecond, adopted: true},
		"set while preempted":  {diff: time.Second, precision: 5 * time.Millisecond, adopted: true},
		"set by a millisecond": {diff: 2 * time.Millisecond, precision: 100 * time.Nanosecond, adopted: true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var got atomic.Int64
			got.Store(offset)
			follow(&got, offset+int64(tt.diff), tt.precision)
			want := offset
			if tt.adopted {
				want += int64(tt.diff)
			}
			assert.Equal(t, want, got.Load())
		})
	}
}

// The offsets of a sample that was interrupted may be off by any amount, and nothing
// corrects them before the clock is set.
func TestClockIgnoresInterruptedSamples(t *testing.T) {
	tests := map[string]struct {
		precisions []time.Duration
		want       int64
		taken      int
	}{
		"precise":             {[]time.Duration{100}, 0, 1},
		"interrupted once":    {[]time.Duration{5 * time.Millisecond, 100}, 1, 2},
		"always interrupted":  {[]time.Duration{9e6, 7e6, 3e6, 8e6, 5e6, 100}, 2, clockSamples},
		"just precise enough": {[]time.Duration{minClockStep, minClockStep - 1, 100}, 1, 2},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			taken := 0
			got := mostPrecise(func() clockSample {
				s := clockSample{boot: int64(taken), precision: tt.precisions[taken]}
				taken++
				return s
			})
			assert.Equal(t, tt.want, got.boot)
			assert.Equal(t, tt.taken, taken)
		})
	}
}

// A suspended system and a wall clock that is set look the same to the clock, which
// has an outdated offset until it is synchronized.
func TestClockSync(t *testing.T) {
	c := NewClock()
	c.boot.Add(-int64(time.Hour))
	c.wall.Add(int64(time.Hour))
	c.Sync()
	assertEstimate(t, c)
	assert.WithinDuration(t, time.Now(), c.Time(c.Now()), time.Second)
}

// The wall clock may be set after an event was stamped with it.
func TestClockBootTime(t *testing.T) {
	const at = uint64(time.Second)
	c := NewClock()
	timestamp := c.Timestamp(at)
	assert.Equal(t, c.Time(at).UnixNano(), timestamp)
	assert.Equal(t, at, c.BootTime(timestamp))

	c.wall.Add(int64(time.Hour))
	assert.Zero(t, c.BootTime(timestamp), "the system wasn't running back then")
	c.wall.Add(-24 * int64(time.Hour))
	assert.LessOrEqual(t, c.BootTime(timestamp), c.Estimate(), "events don't happen in the future")
}

func BenchmarkClock(b *testing.B) {
	c := NewClock()
	b.Run("now", func(b *testing.B) {
		for b.Loop() {
			c.Now()
		}
	})
	b.Run("estimate", func(b *testing.B) {
		for b.Loop() {
			c.Estimate()
		}
	})
}
