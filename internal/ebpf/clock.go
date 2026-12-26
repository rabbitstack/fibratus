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
	"time"

	"golang.org/x/sys/unix"
)

// minClockStep is the smallest adjustment of the wall clock that counts.
const minClockStep = time.Millisecond

// Clock converts the kernel timestamps, which are measured from boot, into
// wall-clock time and back. It is safe for concurrent use.
type Clock struct {
	// offset is CLOCK_REALTIME - CLOCK_BOOTTIME in nanoseconds
	offset atomic.Int64
}

// NewClock creates a clock synchronized with the system.
func NewClock() *Clock {
	c := &Clock{}
	c.Sync()
	return c
}

// Sync samples the offset between the clocks. Call it periodically to notice
// when the wall clock is set.
func (c *Clock) Sync() {
	before := c.Now()
	wall := read(unix.CLOCK_REALTIME)
	after := c.Now()
	c.update(wall-int64(before), time.Duration(after-before))
}

// update adopts the offset if the wall clock was set. Both clocks run at the same
// pace otherwise, so a small difference is down to the time it takes to read them.
// Following it would swap events that are converted before and after the update.
func (c *Clock) update(offset int64, precision time.Duration) {
	diff := time.Duration(offset - c.offset.Load())
	if diff.Abs() >= minClockStep+precision {
		c.offset.Store(offset)
	}
}

// Now returns the time the kernel stamps records with, in nanoseconds since boot.
func (c *Clock) Now() uint64 { return uint64(read(unix.CLOCK_BOOTTIME)) }

// Time converts nanoseconds since boot into wall-clock time. Zero yields the
// zero time.
func (c *Clock) Time(ns uint64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, int64(ns)+c.offset.Load())
}

// BootTime converts wall-clock time into nanoseconds since boot. The zero time
// yields zero.
func (c *Clock) BootTime(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	return uint64(t.UnixNano() - c.offset.Load())
}

// read returns the time of the clock. It can't fail for a clock the kernel has.
func read(clock int32) int64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(clock, &ts)
	return ts.Nano()
}
