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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestClock(t *testing.T) {
	c := NewClock()
	now := c.Now()
	assert.WithinDuration(t, time.Now(), c.Time(now), time.Second)
	assert.Equal(t, now, c.BootTime(c.Time(now)))

	assert.True(t, c.Time(0).IsZero())
	assert.Zero(t, c.BootTime(time.Time{}))
}

// Events are ordered by their wall-clock time, so the offset must not wobble with
// the time it takes to read the clocks.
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
			c := &Clock{}
			c.offset.Store(offset)
			c.update(offset+int64(tt.diff), tt.precision)
			want := offset
			if tt.adopted {
				want += int64(tt.diff)
			}
			assert.Equal(t, want, c.offset.Load())
		})
	}
}
