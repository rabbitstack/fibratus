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

const (
	// minClockStep is the smallest movement of one clock against another that counts.
	minClockStep = time.Millisecond
	// clockSamples is how often to compare the clocks at most until the result is
	// precise enough.
	clockSamples = 5
)

// Clock relates the time since boot, which the kernel stamps the records with, to
// the wall clock and to the monotonic clock. It is safe for concurrent use.
type Clock struct {
	// origin is an arbitrary reading of the monotonic clock.
	origin time.Time
	// boot is the time since boot at the origin. It grows when the system is
	// suspended, because the monotonic clock stands still in the meantime.
	boot atomic.Int64
	// wall is the wall-clock time at boot. It changes when the wall clock is set.
	wall atomic.Int64
}

// NewClock creates a clock synchronized with the system.
func NewClock() *Clock {
	c := &Clock{origin: time.Now()}
	c.Sync()
	return c
}

// Sync compares the clocks. Call it periodically to notice when the wall clock is
// set, or the system was suspended.
func (c *Clock) Sync() {
	s := mostPrecise(c.sample)
	follow(&c.boot, s.boot, s.precision)
	follow(&c.wall, s.wall, s.precision)
}

// clockSample holds the offsets between the clocks. They are too high by at most the
// time it took to read the clocks one after the other.
type clockSample struct {
	boot, wall int64
	precision  time.Duration
}

func (c *Clock) sample() clockSample {
	before := time.Since(c.origin)
	boot, wall := read(unix.CLOCK_BOOTTIME), read(unix.CLOCK_REALTIME)
	return clockSample{
		boot:      boot - int64(before),
		wall:      wall - boot,
		precision: time.Since(c.origin) - before,
	}
}

// mostPrecise samples the clocks again if the thread was preempted in the middle.
func mostPrecise(sample func() clockSample) clockSample {
	best := sample()
	for i := 1; i < clockSamples && best.precision >= minClockStep; i++ {
		if s := sample(); s.precision < best.precision {
			best = s
		}
	}
	return best
}

// follow adopts the offset between two clocks if one of them was moved. They run at
// the same pace otherwise, so a small difference is down to the time it takes to read
// them. Following it would make the time go backwards every now and then.
func follow(offset *atomic.Int64, sample int64, precision time.Duration) {
	diff := time.Duration(sample - offset.Load())
	if diff.Abs() >= minClockStep+precision {
		offset.Store(sample)
	}
}

// Now returns the time the kernel stamps records with, in nanoseconds since boot.
func (c *Clock) Now() uint64 { return uint64(read(unix.CLOCK_BOOTTIME)) }

// Estimate is a cheap Now for hot paths, because it gets by without a system call.
// It falls behind when the system is suspended, until the next Sync.
func (c *Clock) Estimate() uint64 {
	return uint64(c.boot.Load() + int64(time.Since(c.origin)))
}

// Time converts nanoseconds since boot into wall-clock time. Zero yields the
// zero time.
func (c *Clock) Time(ns uint64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, c.Timestamp(ns))
}

// Timestamp converts nanoseconds since boot into nanoseconds since the UNIX epoch.
func (c *Clock) Timestamp(ns uint64) int64 { return int64(ns) + c.wall.Load() }

// BootTime is the inverse of Timestamp. If the wall clock was set in between, the
// result is off by the same amount, but it is never in the future.
func (c *Clock) BootTime(timestamp int64) uint64 {
	return min(uint64(max(timestamp-c.wall.Load(), 0)), c.Estimate())
}

// read returns the time of the clock. It can't fail for a clock the kernel has.
func read(clock int32) int64 {
	var ts unix.Timespec
	_ = unix.ClockGettime(clock, &ts)
	return ts.Nano()
}
