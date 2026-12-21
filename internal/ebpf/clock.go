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

// Clock converts the kernel timestamps, which are measured from boot, into
// wall-clock time. It is safe for concurrent use.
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

// Sync samples the offset between the clocks. Call it periodically to follow
// the adjustments of the wall clock.
func (c *Clock) Sync() {
	var wall, boot unix.Timespec
	if unix.ClockGettime(unix.CLOCK_REALTIME, &wall) != nil || unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot) != nil {
		return
	}
	c.offset.Store(wall.Nano() - boot.Nano())
}

// Time converts nanoseconds since boot into wall-clock time. Zero yields the
// zero time.
func (c *Clock) Time(ns uint64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, int64(ns)+c.offset.Load())
}
