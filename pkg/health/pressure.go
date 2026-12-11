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
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// PressureConfig supervises sustained load shedding.
//
// Dropping events during a burst is the design working. A full consumer queue
// sheds the event and moves on. Dropping for minutes is different. The
// consumer cannot keep up for good, and the usual reasons are internal (a
// handler that got slow, GC thrash, a leak). Restarting does not fix any of those, so
// sustained pressure degrades the component, is reported, and is escalated
// once through Config.OnPressure with a chance to take diagnostics.
type PressureConfig struct {
	// Counters returns cumulative event counts: how many were dropped and how
	// many were offered in total (published plus dropped).
	Counters func() (dropped, offered uint64)
	// MaxRatio is the dropped/offered ratio over Window that counts as
	// pressure (default 0.05). It must fall below MaxRatio/2 to clear.
	MaxRatio float64
	// Window is the measurement window (default 10s).
	Window time.Duration
	// MinOffered is the least number of events a window must have seen for its
	// ratio to mean anything (default 1000). A quiet component that drops 1 of
	// 3 events is not under pressure.
	MinOffered uint64
	// Sustain is how long the ratio must stay above the threshold before the
	// component is reported unhealthy (default 2m). Bursts are shorter.
	Sustain time.Duration
	// EscalateAfter is how long sustained pressure may last before
	// Config.OnPressure fires, once per episode (default 10m, negative never).
	EscalateAfter time.Duration

	// Losses returns a cumulative count of events whose loss is not
	// acceptable (state events: process, thread, image). Any increase makes
	// the component unhealthy for LossHold, whatever the ratio.
	Losses   func() uint64
	LossHold time.Duration // default 5m
}

func (c *PressureConfig) defaults() {
	if c.MaxRatio <= 0 {
		c.MaxRatio = 0.05
	}
	if c.Window <= 0 {
		c.Window = 10 * time.Second
	}
	if c.MinOffered == 0 {
		c.MinOffered = 1000
	}
	if c.Sustain <= 0 {
		c.Sustain = 2 * time.Minute
	}
	if c.EscalateAfter == 0 {
		c.EscalateAfter = 10 * time.Minute
	}
	if c.LossHold <= 0 {
		c.LossHold = 5 * time.Minute
	}
}

type pressureSample struct {
	t                time.Time
	dropped, offered uint64
}

// pressure is the stateful monitor behind PressureConfig. The supervisor
// calls observe once per check and IsHealthy reads the latest verdict.
type pressure struct {
	cfg PressureConfig

	mu         sync.Mutex
	samples    []pressureSample
	over       bool
	overSince  time.Time
	escalated  bool
	primed     bool
	lastLosses uint64
	lossAt     time.Time
	lossCount  uint64

	bad    atomic.Bool
	reason atomic.Pointer[string]
}

func newPressure(cfg PressureConfig) *pressure {
	cfg.defaults()
	return &pressure{cfg: cfg}
}

// reset forgets the measurement history (after a restart or a clock
// discontinuity) but not the loss baseline.
func (p *pressure) reset() {
	p.mu.Lock()
	p.samples, p.over, p.escalated = nil, false, false
	p.overSince = time.Time{}
	p.mu.Unlock()
	p.bad.Store(false)
}

// observe takes one sample. It returns true exactly once per episode, when
// the pressure has lasted EscalateAfter.
func (p *pressure) observe(now time.Time) (escalate bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.cfg.Losses != nil {
		l := p.cfg.Losses()
		if !p.primed {
			p.lastLosses, p.primed = l, true
		}
		if l > p.lastLosses {
			p.lossAt, p.lossCount = now, l-p.lastLosses+p.lossCount
		}
		p.lastLosses = l
	}

	var ratio float64
	var dropped, offered uint64
	known := false
	if p.cfg.Counters != nil {
		d, o := p.cfg.Counters()
		if n := len(p.samples); n > 0 && (d < p.samples[n-1].dropped || o < p.samples[n-1].offered) {
			p.samples = p.samples[:0] // counters were reset
		}
		p.samples = append(p.samples, pressureSample{now, d, o})
		// base is the newest sample at least one Window old. Older ones are history.
		base := -1
		for i, s := range p.samples {
			if now.Sub(s.t) >= p.cfg.Window {
				base = i
			} else {
				break
			}
		}
		if base > 0 {
			p.samples = append(p.samples[:0], p.samples[base:]...)
			base = 0
		}
		if base == 0 {
			dropped, offered = d-p.samples[0].dropped, o-p.samples[0].offered
			known = true
			if offered >= p.cfg.MinOffered {
				ratio = float64(dropped) / float64(offered)
			}
		}
	}

	if known {
		switch {
		case !p.over && offered >= p.cfg.MinOffered && ratio >= p.cfg.MaxRatio:
			p.over, p.overSince = true, now
		case p.over && (offered < p.cfg.MinOffered || ratio < p.cfg.MaxRatio/2):
			p.over, p.escalated = false, false
		}
	}

	sustained := p.over && now.Sub(p.overSince) >= p.cfg.Sustain
	lossRecent := !p.lossAt.IsZero() && now.Sub(p.lossAt) < p.cfg.LossHold

	var why string
	switch {
	case lossRecent:
		why = fmt.Sprintf("%d critical events lost, last %s ago", p.lossCount, now.Sub(p.lossAt).Round(time.Second))
	case sustained:
		why = fmt.Sprintf("dropping %.1f%% of events (%d of %d in %s) for %s",
			ratio*100, dropped, offered, p.cfg.Window, now.Sub(p.overSince).Round(time.Second))
	}
	if why != "" {
		p.reason.Store(&why)
	}
	p.bad.Store(why != "")

	if sustained && p.cfg.EscalateAfter > 0 && !p.escalated && now.Sub(p.overSince) >= p.cfg.EscalateAfter {
		p.escalated = true
		return true
	}
	return false
}

func (p *pressure) verdict() (bad bool, reason string) {
	if !p.bad.Load() {
		return false, ""
	}
	if r := p.reason.Load(); r != nil {
		return true, *r
	}
	return true, "pressure"
}
