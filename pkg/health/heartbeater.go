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

package health

import (
	"sync"
	"sync/atomic"
	"time"
)

// epoch is the origin of every stamp. Stamps are nanoseconds since epoch plus
// one, so that 0 can mean "never".
var epoch = time.Now()

func stampOf(t time.Time) int64 { return int64(t.Sub(epoch)) + 1 }

// The hot path must not read the clock: Heartbeat loads a coarse stamp that a
// single background goroutine refreshes every coarseEvery. Ages are therefore
// accurate to ~10ms, which is nothing against timeouts of seconds.
const coarseEvery = 10 * time.Millisecond

var (
	coarse     atomic.Int64
	coarseOnce sync.Once
)

func startCoarse() {
	coarseOnce.Do(func() {
		coarse.Store(stampOf(time.Now()))
		go func() {
			for range time.Tick(coarseEvery) {
				coarse.Store(stampOf(time.Now()))
			}
		}()
	})
}

// Option configures InitHeartbeat.
type Option func(*Heartbeater)

// WithClock replaces the clock (tests). The supervisor's Config.Clock must
// be the same clock.
func WithClock(now func() time.Time) Option {
	return func(h *Heartbeater) { h.clock = func() int64 { return stampOf(now()) } }
}

// WithPressure makes the watchdog report sustained load shedding, see
// PressureConfig. The supervisor samples it and the default IsHealthy reports it.
func WithPressure(cfg PressureConfig) Option {
	return func(h *Heartbeater) {
		if cfg.Counters != nil || cfg.Losses != nil {
			h.pressure = newPressure(cfg)
		}
	}
}

// Heartbeater is embedded in every watchdog.
//
//	type Pipeline struct {
//	    health.Heartbeater
//	    ...
//	}
//	p.InitHeartbeat(health.Pipeline)
//	...
//	for { p.Heartbeat(); ... }
//
// It implements every Watchdog method but needs WatchdogID set through
// InitHeartbeat. The zero value is usable (with WatchdogUnknown). Methods are
// safe for concurrent use. Do not copy a Heartbeater.
type Heartbeater struct {
	id    WatchdogID
	clock func() int64 // nil: the coarse clock

	last       atomic.Int64
	terminated atomic.Bool
	pressure   *pressure
}

// InitHeartbeat sets the identity and options. Call it before the first Heartbeat.
func (h *Heartbeater) InitHeartbeat(id WatchdogID, opts ...Option) {
	h.id = id
	for _, o := range opts {
		o(h)
	}
	if h.clock == nil {
		startCoarse()
	}
}

// Heartbeat is the liveness signal, called once per processing loop. It is made
// for the hot path: no clock read, no allocation, one atomic load, and a store
// only when the coarse clock ticked (about 100 times a second at most). It returns
// false once the watchdog is terminated, so a loop may use it as its keep-running test.
func (h *Heartbeater) Heartbeat() bool {
	var n int64
	if h.clock != nil {
		n = h.clock()
	} else if n = coarse.Load(); n == 0 {
		startCoarse()
		n = coarse.Load()
	}
	if n != h.last.Load() {
		h.last.Store(n)
	}
	return !h.terminated.Load()
}

// LastHeartbeat returns the stamp of the last heartbeat, 0 if there was none.
func (h *Heartbeater) LastHeartbeat() int64 { return h.last.Load() }

// ResetHeartbeat starts a new life (after a restart): the watchdog is not
// started again until it calls Heartbeat.
func (h *Heartbeater) ResetHeartbeat() {
	h.last.Store(0)
	h.terminated.Store(false)
	if h.pressure != nil {
		h.pressure.reset()
	}
}

// MarkTerminated says the runnable is shutting down on purpose.
func (h *Heartbeater) MarkTerminated() { h.terminated.Store(true) }

// IsStarted is true once Heartbeat has been called.
func (h *Heartbeater) IsStarted() bool { return h.last.Load() != 0 }

// IsTerminated is true after MarkTerminated.
func (h *Heartbeater) IsTerminated() bool { return h.terminated.Load() }

// WatchdogID returns the ID given to InitHeartbeat.
func (h *Heartbeater) WatchdogID() WatchdogID { return h.id }

// IsHealthy is the default: healthy unless sustained pressure is reported.
// Override it on the embedding type and call this one for the base checks.
func (h *Heartbeater) IsHealthy(age int64) (HealthReason, bool) {
	if bad, why := h.PressureVerdict(); bad {
		return ReasonPressure.With("%s", why), false
	}
	return ReasonNone, true
}

// IsTimedout is the default: no heartbeat for longer than timeout.
func (h *Heartbeater) IsTimedout(lastHeartbeat, timeout, age int64) bool {
	return timeout > 0 && age > timeout
}

// IsTimeoutEnabled is true by default.
func (h *Heartbeater) IsTimeoutEnabled() bool { return true }

// ObservePressure samples the pressure counters (the supervisor calls it once
// per check). It reports true once per episode when the pressure has lasted
// PressureConfig.EscalateAfter.
func (h *Heartbeater) ObservePressure(now time.Time) (escalate bool, reason string) {
	if h.pressure == nil {
		return false, ""
	}
	if h.pressure.observe(now) {
		_, reason = h.pressure.verdict()
		return true, reason
	}
	return false, ""
}

// PressureVerdict is the latest verdict of the pressure monitor.
func (h *Heartbeater) PressureVerdict() (bad bool, reason string) {
	if h.pressure == nil {
		return false, ""
	}
	return h.pressure.verdict()
}

// RebasePressure forgets the pressure history (clock discontinuity).
func (h *Heartbeater) RebasePressure() {
	if h.pressure != nil {
		h.pressure.reset()
	}
}

// MaxStamp is an atomic "latest timestamp seen" that only ever moves forward.
// It is meant for event timestamps (Unix nanoseconds) fed by several goroutines
// (ETW sessions): an older event never lowers it, and updates smaller than
// Resolution are skipped so the hot path is one atomic load and, a few
// times a second, one compare-and-swap.
type MaxStamp struct {
	v atomic.Int64
}

// Resolution is the smallest advance MaxStamp bothers to record.
const Resolution = int64(10 * time.Millisecond)

// Observe records ts if it is newer than the current value by at least Resolution
// (or if nothing was recorded yet).
func (m *MaxStamp) Observe(ts int64) {
	cur := m.v.Load()
	if cur != 0 && ts-cur < Resolution {
		return
	}
	for ts > cur {
		if m.v.CompareAndSwap(cur, ts) {
			return
		}
		cur = m.v.Load()
	}
}

// Load returns the latest timestamp, 0 if none.
func (m *MaxStamp) Load() int64 { return m.v.Load() }

// Reset clears the value.
func (m *MaxStamp) Reset() { m.v.Store(0) }
