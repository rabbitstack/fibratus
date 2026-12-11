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
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// load simulates the pipeline counters: per second, offered events of which a
// fraction is dropped.
type load struct {
	dropped, offered, lost atomic.Uint64
}

func (l *load) tick(offered int, dropFrac float64) {
	l.offered.Add(uint64(offered))
	l.dropped.Add(uint64(float64(offered) * dropFrac))
}

func pressureRig(t *testing.T, l *load, mut func(*PressureConfig)) *rig {
	t.Helper()
	pc := PressureConfig{
		Counters:      func() (uint64, uint64) { return l.dropped.Load(), l.offered.Load() },
		Losses:        l.lost.Load,
		Window:        10 * time.Second,
		Sustain:       2 * time.Minute,
		EscalateAfter: 10 * time.Minute,
		LossHold:      5 * time.Minute,
	}
	if mut != nil {
		mut(&pc)
	}
	return newRig(t, func(c *rigCfg) { c.hb = append(c.hb, WithPressure(pc)) })
}

// run advances n seconds with a steady load, the watchdog heartbeating.
func (r *rig) run(l *load, n int, offered int, dropFrac float64) {
	for i := 0; i < n; i++ {
		l.tick(offered, dropFrac)
		r.w.Heartbeat()
		r.step(1)
	}
}

func TestSustainedDropsDegradeButNeverRestart(t *testing.T) {
	var l load
	r := pressureRig(t, &l, nil)
	r.warm()
	r.run(&l, 100, 10000, 0.2) // 20% dropped, still inside Window + Sustain
	r.want(StateHealthy)
	r.run(&l, 50, 10000, 0.2)
	r.want(StateDegraded)
	if got := r.s.Reports()[0].Reason; !strings.Contains(got, "dropping 20.0%") {
		t.Fatalf("reason = %q", got)
	}
	if func() bool { _, ok := r.w.IsHealthy(0); return ok }() {
		t.Fatal("IsComponentHealthy should be false under sustained pressure")
	}
	r.run(&l, 300, 10000, 0.2)
	r.wantRestarts(0)
}

func TestBurstIsNotPressure(t *testing.T) {
	var l load
	r := pressureRig(t, &l, nil)
	r.warm()
	for round := 0; round < 5; round++ {
		r.run(&l, 60, 10000, 0.6) // a minute of heavy shedding...
		r.want(StateHealthy)
		r.run(&l, 60, 10000, 0) // ...then it clears: never reaches Sustain
		r.want(StateHealthy)
	}
}

func TestPressureClearsWithHysteresis(t *testing.T) {
	var l load
	r := pressureRig(t, &l, nil)
	r.warm()
	r.run(&l, 180, 10000, 0.2)
	r.want(StateDegraded)
	r.run(&l, 60, 10000, 0.03) // below the 5% enter threshold, above half of it
	r.want(StateDegraded)
	r.run(&l, 30, 10000, 0.01)
	r.want(StateHealthy)
}

func TestQuietComponentIsNotUnderPressure(t *testing.T) {
	var l load
	r := pressureRig(t, &l, nil)
	r.warm()
	r.run(&l, 600, 1, 1.0) // 1 event per second, every one dropped: too little traffic to judge
	r.want(StateHealthy)
}

func TestPressureEscalatesOncePerEpisode(t *testing.T) {
	var l load
	r := pressureRig(t, &l, nil)
	r.warm()
	r.run(&l, 9*60, 10000, 0.3)
	if len(r.pressure) != 0 {
		t.Fatal("escalated too early")
	}
	r.run(&l, 4*60, 10000, 0.3)
	if len(r.pressure) != 1 {
		t.Fatalf("OnPressure calls = %d, want exactly 1", len(r.pressure))
	}
	if msg := <-r.pressure; !strings.Contains(msg, "dropping 30.0%") {
		t.Fatalf("message = %q", msg)
	}
	r.run(&l, 10*60, 10000, 0.3) // still the same episode
	if len(r.pressure) != 0 {
		t.Fatal("escalated twice in one episode")
	}
	r.run(&l, 60, 10000, 0) // clears
	r.run(&l, 13*60, 10000, 0.3)
	if len(r.pressure) != 1 {
		t.Fatalf("new episode: OnPressure calls = %d, want 1", len(r.pressure))
	}
	r.wantRestarts(0)
}

func TestLostStateEventsAreReportedAtOnce(t *testing.T) {
	var l load
	r := pressureRig(t, &l, nil)
	r.warm()
	r.run(&l, 30, 10000, 0)
	r.want(StateHealthy)
	l.lost.Add(3)
	r.run(&l, 2, 10000, 0)
	r.want(StateDegraded)
	if got := r.s.Reports()[0].Reason; !strings.Contains(got, "3 critical events lost") {
		t.Fatalf("reason = %q", got)
	}
	r.run(&l, 5*60+5, 10000, 0) // LossHold elapses
	r.want(StateHealthy)
	r.wantRestarts(0)
}

func TestPreexistingLossesAreNotReported(t *testing.T) {
	var l load
	l.lost.Store(42) // lost before supervision began
	r := pressureRig(t, &l, nil)
	r.warm()
	r.run(&l, 30, 10000, 0)
	r.want(StateHealthy)
}

func TestCounterResetDoesNotFakePressure(t *testing.T) {
	var l load
	r := pressureRig(t, &l, nil)
	r.warm()
	r.run(&l, 60, 10000, 0.01) // some drops, well below the threshold
	l.dropped.Store(0)         // e.g. the pipeline was rebuilt
	l.offered.Store(0)
	r.run(&l, 200, 10000, 0.01)
	r.want(StateHealthy)
}

// A counter reset (pipeline rebuilt) must not read as a huge drop burst, even
// with a short Sustain that would not mask a wrapped delta.
func TestCounterResetIsNotAHugeDelta(t *testing.T) {
	var dropped, offered atomic.Uint64
	p := newPressure(PressureConfig{
		Counters: func() (uint64, uint64) { return dropped.Load(), offered.Load() },
		Window:   10 * time.Second, Sustain: time.Second, MinOffered: 1000,
	})
	clk := newClock()
	tick := func() { clk.Add(time.Second); p.observe(clk.Now()) }
	for i := 0; i < 30; i++ {
		offered.Add(10000)
		dropped.Add(100) // 1%
		tick()
	}
	dropped.Store(0)
	offered.Store(0)
	for i := 0; i < 30; i++ {
		offered.Add(10000)
		dropped.Add(100)
		tick()
		if bad, why := p.verdict(); bad {
			t.Fatalf("pressure reported after a counter reset: %s", why)
		}
	}
}
