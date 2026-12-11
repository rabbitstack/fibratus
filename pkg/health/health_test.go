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
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func init() { epoch = time.Unix(1_700_000_000, 0) } // tests run on a fake clock with this origin

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock { return &fakeClock{t: epoch} }
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type testLog struct {
	mu   sync.Mutex
	msgs []string
}

func (l *testLog) add(f string, a ...any) {
	l.mu.Lock()
	l.msgs = append(l.msgs, fmt.Sprintf(f, a...))
	l.mu.Unlock()
}
func (l *testLog) Infof(f string, a ...any)  { l.add(f, a...) }
func (l *testLog) Warnf(f string, a ...any)  { l.add(f, a...) }
func (l *testLog) Errorf(f string, a ...any) { l.add(f, a...) }
func (l *testLog) has(sub string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, m := range l.msgs {
		if strings.Contains(m, sub) {
			return true
		}
	}
	return false
}

// wd is a Watchdog built the way the probe and the pipeline are: it embeds a
// Heartbeater and overrides what it needs.
type wd struct {
	Heartbeater
	healthFn   func(age int64) (HealthReason, bool)
	timeoutOff bool
}

func (w *wd) IsHealthy(age int64) (HealthReason, bool) {
	if w.healthFn != nil {
		return w.healthFn(age)
	}
	return w.Heartbeater.IsHealthy(age)
}
func (w *wd) IsTimeoutEnabled() bool { return !w.timeoutOff }

type rig struct {
	t        *testing.T
	clk      *fakeClock
	s        *Supervisor
	w        *wd
	log      *testLog
	restarts atomic.Int32
	fatals   chan string
	pressure chan string
	restart  func(context.Context) error
}

type rigCfg struct {
	timeout time.Duration
	policy  RestartPolicy
	hb      []Option
	w       *wd
}

type rigOpt func(*rigCfg)

func newRig(t *testing.T, opts ...rigOpt) *rig {
	t.Helper()
	r := &rig{t: t, clk: newClock(), log: &testLog{}, fatals: make(chan string, 8), pressure: make(chan string, 8)}
	c := rigCfg{
		timeout: 30 * time.Second,
		policy: RestartPolicy{Grace: 10 * time.Second, Confirmations: 3, BackoffMin: 5 * time.Second, BackoffMax: 40 * time.Second,
			MaxRestarts: 3, Window: 10 * time.Minute, StableAfter: time.Minute, Timeout: 200 * time.Millisecond},
		w: &wd{},
	}
	for _, o := range opts {
		o(&c)
	}
	r.w = c.w
	r.w.InitHeartbeat(KernelTrace, append([]Option{WithClock(r.clk.Now)}, c.hb...)...)
	r.s = NewSupervisor(Config{Clock: r.clk.Now, Logger: r.log,
		OnFatal:    func(id WatchdogID, reason string) { r.fatals <- id.String() + ": " + reason },
		OnPressure: func(id WatchdogID, reason string) { r.pressure <- id.String() + ": " + reason }})
	r.restart = func(context.Context) error { return nil }
	if err := r.s.Register(r.w, Options{Timeout: c.timeout, Policy: c.policy, Restart: func(ctx context.Context) error {
		r.restarts.Add(1)
		return r.restart(ctx)
	}}); err != nil {
		t.Fatal(err)
	}
	return r
}

// step advances the fake clock one check interval at a time.
func (r *rig) step(d time.Duration) {
	for ; d > 0; d -= time.Second {
		r.clk.Add(time.Second)
		r.s.Check()
		r.settle()
	}
}

// beating advances d seconds, heartbeating every second.
func (r *rig) beating(d time.Duration) {
	for ; d > 0; d -= time.Second {
		r.w.Heartbeat()
		r.step(1)
	}
}

func (r *rig) settle() {
	deadline := time.Now().Add(2 * time.Second)
	for r.state() == StateRestarting && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
}

func (r *rig) state() State { return r.s.Reports()[0].State }

func (r *rig) want(s State) {
	r.t.Helper()
	if got := r.state(); got != s {
		r.t.Fatalf("state = %s (%s), want %s", got, r.s.Reports()[0].Reason, s)
	}
}

func (r *rig) wantRestarts(n int32) {
	r.t.Helper()
	if got := r.restarts.Load(); got != n {
		r.t.Fatalf("restarts = %d, want %d", got, n)
	}
}

func (r *rig) warm() { r.beating(15 * time.Second) } // past the grace period, started

func TestHeartbeaterBasics(t *testing.T) {
	clk := newClock()
	var h Heartbeater
	h.InitHeartbeat(Pipeline, WithClock(clk.Now))
	if h.IsStarted() || h.LastHeartbeat() != 0 {
		t.Fatal("started before the first heartbeat")
	}
	if h.WatchdogID() != Pipeline {
		t.Fatalf("id = %v", h.WatchdogID())
	}
	clk.Add(time.Second)
	if !h.Heartbeat() || !h.IsStarted() || h.LastHeartbeat() == 0 {
		t.Fatal("heartbeat not recorded")
	}
	first := h.LastHeartbeat()
	clk.Add(time.Second)
	h.Heartbeat()
	if h.LastHeartbeat()-first != int64(time.Second) {
		t.Fatalf("stamps advanced by %v", time.Duration(h.LastHeartbeat()-first))
	}
	h.MarkTerminated()
	if !h.IsTerminated() || h.Heartbeat() {
		t.Fatal("a terminated heartbeater must report it from Heartbeat")
	}
	h.ResetHeartbeat()
	if h.IsStarted() || h.IsTerminated() {
		t.Fatal("ResetHeartbeat must start a new life")
	}
}

func TestHeartbeaterDefaults(t *testing.T) {
	var h Heartbeater
	h.InitHeartbeat(KernelTrace)
	if r, ok := h.IsHealthy(0); !ok || r != ReasonNone {
		t.Fatalf("default IsHealthy = %q %v", r, ok)
	}
	if !h.IsTimeoutEnabled() {
		t.Fatal("timeout is enabled by default")
	}
	sec := int64(time.Second)
	if h.IsTimedout(1, 30*sec, 29*sec) || !h.IsTimedout(1, 30*sec, 31*sec) || h.IsTimedout(1, 0, 99*sec) {
		t.Fatal("default IsTimedout is age > timeout, and a zero timeout never fires")
	}
}

func TestZeroValueHeartbeaterWorks(t *testing.T) {
	var h Heartbeater // no InitHeartbeat: uses the coarse clock
	h.Heartbeat()
	if !h.IsStarted() {
		t.Fatal("zero value did not record a heartbeat")
	}
	if d := stampOf(time.Now()) - h.LastHeartbeat(); d < 0 || d > int64(time.Second) {
		t.Fatalf("coarse stamp is %v off", time.Duration(d))
	}
}

func TestHeartbeatDoesNotAllocate(t *testing.T) {
	var h Heartbeater
	h.InitHeartbeat(KernelTrace)
	if n := testing.AllocsPerRun(1000, func() { h.Heartbeat() }); n != 0 {
		t.Fatalf("Heartbeat allocates %v", n)
	}
}

func TestMaxStampOnlyMovesForward(t *testing.T) {
	var m MaxStamp
	ms := int64(time.Millisecond)
	m.Observe(1000 * ms)
	m.Observe(900 * ms) // an older event from the other session
	if m.Load() != 1000*ms {
		t.Fatalf("went backwards: %d", m.Load()/ms)
	}
	m.Observe(1004 * ms) // below Resolution: not worth a store
	if m.Load() != 1000*ms {
		t.Fatalf("stored a sub-resolution advance: %d", m.Load()/ms)
	}
	m.Observe(1010 * ms)
	if m.Load() != 1010*ms {
		t.Fatalf("missed an advance: %d", m.Load()/ms)
	}
	m.Reset()
	if m.Load() != 0 {
		t.Fatal("Reset")
	}
}

func TestMaxStampConcurrent(t *testing.T) {
	var m MaxStamp
	var wg sync.WaitGroup
	const per = 20000
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 1; i <= per; i++ {
				m.Observe(int64(i)*int64(time.Second) + int64(g))
			}
		}(g)
	}
	wg.Wait()
	if got := m.Load(); got < int64(per)*int64(time.Second) {
		t.Fatalf("lost the maximum: %d", got)
	}
}

func TestFlowCheck(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := FlowConfig{NoEventsTimeout: 30 * time.Second, EventDelayTimeout: 10 * time.Second}
	ts := func(ago time.Duration) int64 { return now.Add(-ago).UnixNano() }

	if r, ok := f.Check(int64(time.Second), ts(time.Second), now); !ok {
		t.Fatalf("healthy flow reported %q", r)
	}
	if r, ok := f.Check(int64(31*time.Second), ts(time.Second), now); ok || !strings.HasPrefix(string(r), string(ReasonNoEvents)) {
		t.Fatalf("silence: %q %v", r, ok)
	}
	if r, ok := f.Check(int64(time.Second), ts(11*time.Second), now); ok || !strings.HasPrefix(string(r), string(ReasonEventDelay)) {
		t.Fatalf("delay: %q %v", r, ok)
	}
	if _, ok := f.Check(int64(time.Second), 0, now); !ok {
		t.Fatal("no event yet is the NoEvents rule's business, not delay")
	}
	if _, ok := (FlowConfig{}).Check(int64(time.Hour), ts(time.Hour), now); !ok {
		t.Fatal("zero config must disable both rules")
	}
}

func TestHeartbeatingWatchdogIsNeverRestarted(t *testing.T) {
	r := newRig(t)
	r.beating(3600 * time.Second)
	r.want(StateHealthy)
	r.wantRestarts(0)
}

func TestWatchdogThatCannotTimeOutIsNeverRestarted(t *testing.T) {
	r := newRig(t, func(c *rigCfg) { c.w = &wd{timeoutOff: true} })
	r.warm()
	r.step(3600 * time.Second) // silent for an hour, but it is allowed to be
	r.want(StateHealthy)
	r.wantRestarts(0)
}

func TestSilenceUnderTheTimeoutIsFine(t *testing.T) {
	r := newRig(t)
	r.warm()
	for i := 0; i < 20; i++ {
		r.step(20 * time.Second) // 20s between heartbeats, limit 30s
		r.w.Heartbeat()
	}
	r.want(StateHealthy)
	r.wantRestarts(0)
}

func TestTransientSilenceIsNotRestarted(t *testing.T) {
	r := newRig(t)
	r.warm()
	r.step(31 * time.Second) // 2 of 3 confirmations
	r.want(StateSuspect)
	r.w.Heartbeat() // it was only slow
	r.step(1)
	r.want(StateHealthy)
	r.wantRestarts(0)
}

func TestSilenceDuringGraceIsIgnored(t *testing.T) {
	r := newRig(t, func(c *rigCfg) { c.policy.Grace = 60 * time.Second })
	r.step(50 * time.Second)
	r.want(StateStarting)
	r.wantRestarts(0)
	r.step(30 * time.Second) // grace over, still nothing
	if r.restarts.Load() != 1 {
		t.Fatalf("restarts = %d, want 1 after grace", r.restarts.Load())
	}
}

func TestClockDiscontinuityDoesNotCauseRestart(t *testing.T) {
	r := newRig(t)
	r.warm()
	r.step(31 * time.Second)
	r.want(StateSuspect)
	r.clk.Add(time.Hour) // the machine slept
	r.s.Check()
	r.step(5 * time.Second)
	r.wantRestarts(0)
	r.step(60 * time.Second) // ...but a watchdog that really is silent is still caught
	r.wantRestarts(1)
}

func TestUnhealthyIsDegradedNotRestarted(t *testing.T) {
	var bad atomic.Bool
	r := newRig(t, func(c *rigCfg) {
		c.w = &wd{healthFn: func(int64) (HealthReason, bool) {
			if bad.Load() {
				return ReasonEventDelay.With("20s"), false
			}
			return ReasonNone, true
		}}
	})
	r.warm()
	bad.Store(true)
	r.beating(300 * time.Second)
	r.want(StateDegraded)
	if got := r.s.Reports()[0].Reason; !strings.Contains(got, "event delay") {
		t.Fatalf("reason = %q", got)
	}
	r.wantRestarts(0)
	bad.Store(false)
	r.beating(2 * time.Second)
	r.want(StateHealthy)
}

func TestUnhealthyRestartIsOptIn(t *testing.T) {
	run := func(after time.Duration) int32 {
		r := newRig(t, func(c *rigCfg) {
			c.policy.UnhealthyRestartAfter = after
			c.w = &wd{healthFn: func(int64) (HealthReason, bool) { return ReasonEventDelay, false }}
		})
		r.warm()
		r.beating(120 * time.Second)
		return r.restarts.Load()
	}
	if n := run(0); n != 0 {
		t.Fatalf("default restarted %d times on unhealthy", n)
	}
	if n := run(60 * time.Second); n != 1 {
		t.Fatalf("UnhealthyRestartAfter restarted %d times, want 1", n)
	}
}

func TestTerminatedWatchdogIsNotJudged(t *testing.T) {
	r := newRig(t)
	r.warm()
	r.w.MarkTerminated() // Close was called
	r.step(600 * time.Second)
	r.want(StateStopped)
	r.wantRestarts(0)
}

func TestSilentWatchdogIsRestartedOnce(t *testing.T) {
	r := newRig(t)
	r.warm()
	r.step(40 * time.Second) // wedged: no more heartbeats
	r.wantRestarts(1)
	r.want(StateStarting)
	if r.w.IsStarted() {
		t.Fatal("a restarted watchdog must not count as started until it beats")
	}
	if !r.log.has("goroutine dump") {
		t.Fatal("expected a goroutine dump in the log")
	}
	r.beating(15 * time.Second)
	r.want(StateHealthy)
	r.wantRestarts(1)
	if got := r.s.Reports()[0].Restarts; got != 1 {
		t.Fatalf("report restarts = %d", got)
	}
}

func TestNeverStartedIsRestartedAfterGraceAndTimeout(t *testing.T) {
	r := newRig(t)
	r.step(32 * time.Second) // never beat: the timeout runs from the start, confirmations pending
	r.wantRestarts(0)
	r.step(10 * time.Second)
	r.wantRestarts(1)
	if got := r.s.Reports()[0].Started; got {
		t.Fatal("report claims started")
	}
}

func TestNotRestartableGoesStraightToFailed(t *testing.T) {
	clk := newClock()
	fatals := make(chan string, 1)
	s := NewSupervisor(Config{Clock: clk.Now, NoStackDump: true, OnFatal: func(id WatchdogID, r string) { fatals <- id.String() + ": " + r }})
	w := &wd{}
	w.InitHeartbeat(Pipeline, WithClock(clk.Now))
	if err := s.Register(w, Options{Timeout: 30 * time.Second, Policy: RestartPolicy{Grace: time.Second, Confirmations: 2}}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 60; i++ {
		clk.Add(time.Second)
		s.Check()
	}
	if st := s.Reports()[0].State; st != StateFailed {
		t.Fatalf("state = %s", st)
	}
	select {
	case f := <-fatals:
		if !strings.Contains(f, "not restartable") || !strings.HasPrefix(f, "pipeline") {
			t.Fatalf("fatal = %q", f)
		}
	default:
		t.Fatal("OnFatal not called")
	}
}

// wedgeAndWaitRestart makes the watchdog go silent and waits for the next restart.
func (r *rig) wedgeAndWaitRestart(max time.Duration) (time.Time, bool) {
	before := r.restarts.Load()
	for d := time.Duration(0); d < max; d += time.Second {
		r.step(1)
		if r.restarts.Load() > before {
			return r.clk.Now(), true
		}
		if r.state() == StateFailed {
			return time.Time{}, false
		}
	}
	return time.Time{}, false
}

func TestBackoffGrowsBetweenRestarts(t *testing.T) {
	r := newRig(t, func(c *rigCfg) {
		c.policy.BackoffMin, c.policy.BackoffMax, c.policy.MaxRestarts, c.policy.StableAfter = 100*time.Second, 400*time.Second, 10, time.Hour
	})
	r.warm()
	var at []time.Time
	for i := 0; i < 3; i++ {
		ts, ok := r.wedgeAndWaitRestart(10 * time.Minute)
		if !ok {
			t.Fatalf("restart %d never happened (state %s)", i+1, r.state())
		}
		at = append(at, ts)
		r.beating(12 * time.Second) // it comes back, then wedges again
	}
	if gap := at[1].Sub(at[0]); gap < 80*time.Second {
		t.Fatalf("gap between restart 1 and 2 = %s, want >= 80s (BackoffMin - jitter)", gap)
	}
	if gap := at[2].Sub(at[1]); gap < 160*time.Second {
		t.Fatalf("gap between restart 2 and 3 = %s, want >= 160s (doubled)", gap)
	}
}

func TestStableRunResetsBackoff(t *testing.T) {
	r := newRig(t, func(c *rigCfg) {
		c.policy.BackoffMin, c.policy.StableAfter, c.policy.MaxRestarts = 100*time.Second, time.Minute, 10
	})
	r.warm()
	if _, ok := r.wedgeAndWaitRestart(10 * time.Minute); !ok {
		t.Fatal("no restart")
	}
	r.beating(115 * time.Second)
	r.want(StateHealthy)
	r.s.mu.Lock()
	streak := r.s.supervised[0].consecutive
	r.s.mu.Unlock()
	if streak != 0 {
		t.Fatalf("consecutive = %d after a stable minute, want 0", streak)
	}
}

func TestRestartBudgetExhaustionFails(t *testing.T) {
	r := newRig(t, func(c *rigCfg) { c.policy.BackoffMin, c.policy.BackoffMax = time.Second, time.Second })
	r.warm()
	for i := 0; i < 3; i++ {
		if _, ok := r.wedgeAndWaitRestart(10 * time.Minute); !ok {
			t.Fatalf("restart %d missing (state %s)", i+1, r.state())
		}
		r.beating(12 * time.Second)
	}
	r.wedgeAndWaitRestart(10 * time.Minute)
	r.want(StateFailed)
	r.wantRestarts(3)
	select {
	case f := <-r.fatals:
		if !strings.Contains(f, "budget exhausted") {
			t.Fatalf("fatal = %q", f)
		}
	default:
		t.Fatal("OnFatal not called")
	}
	r.step(120 * time.Second) // terminal: nothing more happens
	r.wantRestarts(3)
	if len(r.fatals) != 0 {
		t.Fatal("OnFatal called more than once")
	}
}

func TestStuckRestartEscalates(t *testing.T) {
	r := newRig(t)
	release := make(chan struct{})
	defer close(release)
	r.restart = func(context.Context) error { <-release; return nil } // Close blocked behind the wedged callback
	r.warm()
	r.step(35 * time.Second)
	r.want(StateFailed)
	select {
	case f := <-r.fatals:
		if !strings.Contains(f, "did not finish") {
			t.Fatalf("fatal = %q", f)
		}
	case <-time.After(time.Second):
		t.Fatal("OnFatal not called")
	}
}

func TestFailedRestartIsRetriedAfterBackoff(t *testing.T) {
	r := newRig(t)
	var calls atomic.Int32
	r.restart = func(context.Context) error {
		if calls.Add(1) == 1 {
			return errors.New("StartTrace: access denied")
		}
		return nil
	}
	r.warm()
	r.step(34 * time.Second)
	r.wantRestarts(1)
	r.want(StateBackoff)
	r.step(10 * time.Second)
	r.wantRestarts(2)
	r.want(StateStarting)
}

func TestPanickingRestartIsContained(t *testing.T) {
	r := newRig(t)
	r.restart = func(context.Context) error { panic("boom") }
	r.warm()
	r.step(34 * time.Second)
	r.want(StateBackoff)
	if got := r.s.Reports()[0].LastError; !strings.Contains(got, "boom") {
		t.Fatalf("last error = %q", got)
	}
}

func TestStopDuringRestartIsNotAFailure(t *testing.T) {
	fatal := make(chan string, 1)
	s := NewSupervisor(Config{CheckInterval: 2 * time.Millisecond, NoStackDump: true,
		OnFatal: func(id WatchdogID, r string) { fatal <- id.String() + ": " + r }})
	w := &wd{}
	w.InitHeartbeat(KernelTrace)
	inRestart := make(chan struct{})
	if err := s.Register(w, Options{
		Timeout: 10 * time.Millisecond,
		Policy:  RestartPolicy{Grace: time.Millisecond, Confirmations: 1, Timeout: 10 * time.Second},
		Restart: func(ctx context.Context) error {
			close(inRestart)
			<-ctx.Done()
			return ctx.Err()
		}}); err != nil {
		t.Fatal(err)
	}
	s.Start(context.Background())
	select {
	case <-inRestart:
	case <-time.After(5 * time.Second):
		t.Fatal("restart never started")
	}
	s.Stop() // process shutdown while a restart is in progress
	select {
	case f := <-fatal:
		t.Fatalf("shutdown reported as a failure: %s", f)
	default:
	}
}

func TestDependencyHoldsRestartOfDependent(t *testing.T) {
	clk := newClock()
	s := NewSupervisor(Config{Clock: clk.Now, NoStackDump: true})
	policy := RestartPolicy{Grace: time.Second, Confirmations: 3, BackoffMin: time.Second, Timeout: 5 * time.Second}
	var pipeRestarts, probeRestarts atomic.Int32
	releasePipe, pipeInRestart := make(chan struct{}), make(chan struct{})
	pipe, probe := &wd{}, &wd{}
	pipe.InitHeartbeat(Pipeline, WithClock(clk.Now))
	probe.InitHeartbeat(KernelTrace, WithClock(clk.Now))
	if err := s.Register(pipe, Options{Timeout: 30 * time.Second, Policy: policy, Restart: func(context.Context) error {
		pipeRestarts.Add(1)
		close(pipeInRestart)
		<-releasePipe // the pipeline restart is in progress until the test says so
		return nil
	}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Register(probe, Options{Timeout: 30 * time.Second, Policy: policy, DependsOn: []WatchdogID{Pipeline},
		Restart: func(context.Context) error { probeRestarts.Add(1); return nil }}); err != nil {
		t.Fatal(err)
	}
	step := func() { clk.Add(time.Second); s.Check() }
	for i := 0; i < 5; i++ {
		pipe.Heartbeat()
		probe.Heartbeat()
		step()
	}
	// both go silent
	for i := 0; i < 80 && s.Reports()[1].State != StateBlocked; i++ {
		step()
	}
	if got := s.Reports()[1].State; got != StateBlocked {
		t.Fatalf("probe was never held, states: %+v", s.Reports())
	}
	for i := 0; i < 60 && s.Reports()[0].State != StateRestarting; i++ {
		step()
	}
	select {
	case <-pipeInRestart:
	case <-time.After(2 * time.Second):
		t.Fatal("pipeline restart never started")
	}
	step()
	if probeRestarts.Load() != 0 || s.Reports()[1].State != StateBlocked {
		t.Fatalf("probe restarts=%d states=%+v", probeRestarts.Load(), s.Reports())
	}
	close(releasePipe) // dependency is back
	deadline := time.Now().Add(2 * time.Second)
	for s.Reports()[0].State == StateRestarting && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	for i := 0; i < 60 && s.Reports()[1].Restarts == 0; i++ { // probe is still silent: its turn
		step()
	}
	for deadline = time.Now().Add(2 * time.Second); probeRestarts.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond) // the restart runs on its own goroutine
	}
	if probeRestarts.Load() != 1 {
		t.Fatalf("probe restarts = %d, want 1", probeRestarts.Load())
	}
}

type noSource struct{}

func (noSource) IsStarted() bool                          { return true }
func (noSource) IsTerminated() bool                       { return false }
func (noSource) WatchdogID() WatchdogID                   { return WatchdogUser }
func (noSource) IsHealthy(int64) (HealthReason, bool)     { return ReasonNone, true }
func (noSource) IsTimedout(last, timeout, age int64) bool { return false }
func (noSource) IsTimeoutEnabled() bool                   { return false }

func TestRegisterValidation(t *testing.T) {
	s := NewSupervisor(Config{})
	a := &wd{}
	a.InitHeartbeat(KernelTrace)
	if err := s.Register(a, Options{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Register(a, Options{}); err == nil {
		t.Fatal("duplicate ID accepted")
	}
	b := &wd{}
	b.InitHeartbeat(Pipeline)
	if err := s.Register(b, Options{DependsOn: []WatchdogID{WatchdogUser}}); err == nil {
		t.Fatal("unknown dependency accepted")
	}
	if err := s.Register(noSource{}, Options{}); err == nil || !strings.Contains(err.Error(), "HeartbeatSource") {
		t.Fatalf("a watchdog without a heartbeat source was accepted: %v", err)
	}
}

func TestHealthyFollowsDegradation(t *testing.T) {
	var bad atomic.Bool
	r := newRig(t, func(c *rigCfg) {
		c.w = &wd{healthFn: func(int64) (HealthReason, bool) {
			if bad.Load() {
				return ReasonNoEvents, false
			}
			return ReasonNone, true
		}}
	})
	r.warm()
	if !r.s.Healthy() || r.s.Reports()[0].Name != "kernel-trace" {
		t.Fatalf("reports = %+v", r.s.Reports())
	}
	bad.Store(true)
	r.beating(5 * time.Second)
	if r.s.Healthy() {
		t.Fatalf("healthy while the watchdog is degraded: %+v", r.s.Reports())
	}
}

func TestConcurrentUseWithRealClock(t *testing.T) {
	s := NewSupervisor(Config{CheckInterval: 2 * time.Millisecond, NoStackDump: true})
	w := &wd{}
	w.InitHeartbeat(KernelTrace)
	var restarts atomic.Int32
	if err := s.Register(w, Options{Timeout: time.Second, Policy: RestartPolicy{Grace: 10 * time.Millisecond},
		Restart: func(context.Context) error { restarts.Add(1); return nil }}); err != nil {
		t.Fatal(err)
	}
	s.Start(context.Background())

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for g := 0; g < 2; g++ { // two ETW sessions heartbeating concurrently
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				w.Heartbeat()
			}
		}()
	}
	wg.Add(1)
	go func() { // readers
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = s.Reports()
			_, _ = w.IsHealthy(0)
			_ = w.IsStarted()
			time.Sleep(time.Millisecond)
		}
	}()
	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()
	s.Stop()
	if restarts.Load() != 0 {
		t.Fatalf("a busy, healthy watchdog was restarted %d times", restarts.Load())
	}
	if !s.Healthy() {
		t.Fatalf("reports: %+v", s.Reports())
	}
}

func BenchmarkHeartbeat(b *testing.B) {
	var h Heartbeater
	h.InitHeartbeat(KernelTrace)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		h.Heartbeat()
	}
}

func BenchmarkHeartbeatTwoSessions(b *testing.B) {
	var h Heartbeater
	h.InitHeartbeat(KernelTrace)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			h.Heartbeat()
		}
	})
}

func BenchmarkMaxStamp(b *testing.B) {
	var m MaxStamp
	ts := time.Now().UnixNano()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			ts++ // ~1ns apart: nearly every call is below the resolution
			m.Observe(ts)
		}
	})
}
