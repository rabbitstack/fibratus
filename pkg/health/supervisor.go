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
	"math/rand/v2"
	"runtime"
	"sync"
	"time"
)

// maxBackoffShift bounds the exponent of the restart backoff. Past it the
// backoff is clamped to the policy maximum, so the left shift of BackoffMin
// can't overflow the int64 duration.
const maxBackoffShift = 32

// State is the supervisor's verdict on a watchdog.
type State int32

const (
	// StateStarting: inside the startup grace period. Nothing is judged.
	StateStarting State = iota
	StateHealthy
	// StateDegraded: IsHealthy is false but the watchdog is not timed out.
	// Reported, never restarted (unless UnhealthyRestartAfter).
	StateDegraded
	// StateSuspect: a timeout was seen, waiting for confirmation.
	StateSuspect
	// StateBlocked: timed out, but a dependency is unhealthy, restart is held.
	StateBlocked
	// StateBackoff: timed out and confirmed, waiting out the restart backoff
	// (or retrying after a failed restart).
	StateBackoff
	StateRestarting
	// StateFailed: restart budget exhausted, restart timed out, or the
	// watchdog is not restartable. Terminal. OnFatal was called.
	StateFailed
	// StateStopped: terminated on purpose (IsTerminated), no longer judged.
	StateStopped
)

var stateNames = [...]string{"starting", "healthy", "degraded", "suspect", "blocked", "backoff", "restarting", "failed", "stopped"}

func (s State) String() string {
	if int(s) < len(stateNames) {
		return stateNames[s]
	}
	return fmt.Sprintf("state(%d)", int(s))
}

// MarshalText makes State render as its name in JSON/expvar.
func (s State) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Logger is satisfied by logrus.
type Logger interface {
	Infof(format string, args ...any)
	Warnf(format string, args ...any)
	Errorf(format string, args ...any)
}

type nopLogger struct{}

func (nopLogger) Infof(string, ...any)  {}
func (nopLogger) Warnf(string, ...any)  {}
func (nopLogger) Errorf(string, ...any) {}

// ErrRestartTimeout is the failure of a Restart that did not return in time.
// The process is then in an unknown state, so it is escalated, not retried:
// the usual cause is Close blocked behind the wedged callback.
var ErrRestartTimeout = errors.New("health: restart timed out")

// RestartPolicy governs when and how often a watchdog is restarted.
// Zero fields take the defaults shown.
type RestartPolicy struct {
	// Grace after (re)start during which nothing is judged. Default 30s.
	Grace time.Duration
	// Confirmations is how many consecutive checks must see a timeout before
	// acting. Default 3.
	Confirmations int
	// UnhealthyRestartAfter restarts a watchdog that has been unhealthy (not
	// timed out) for this long. Default 0: never. Restarting an overloaded
	// component loses events, so enable it deliberately.
	UnhealthyRestartAfter time.Duration
	// MaxRestarts within Window is the restart budget. When it is exhausted
	// the watchdog is Failed and OnFatal is called. Default 5 per 10m.
	MaxRestarts int
	Window      time.Duration
	// BackoffMin doubles on every restart of a streak, up to BackoffMax, with
	// +-20% jitter. The first restart of a streak is immediate. Default 1s/1m.
	BackoffMin, BackoffMax time.Duration
	// StableAfter healthy time resets the backoff streak. Default 2m.
	StableAfter time.Duration
	// Timeout bounds one Restart call. Default 30s.
	Timeout time.Duration
}

func (p *RestartPolicy) defaults() {
	if p.Grace <= 0 {
		p.Grace = 30 * time.Second
	}
	if p.Confirmations <= 0 {
		p.Confirmations = 3
	}
	if p.MaxRestarts <= 0 {
		p.MaxRestarts = 5
	}
	if p.Window <= 0 {
		p.Window = 10 * time.Minute
	}
	if p.BackoffMin <= 0 {
		p.BackoffMin = time.Second
	}
	if p.BackoffMax <= 0 {
		p.BackoffMax = time.Minute
	}
	if p.StableAfter <= 0 {
		p.StableAfter = 2 * time.Minute
	}
	if p.Timeout <= 0 {
		p.Timeout = 30 * time.Second
	}
}

// Options are the per watchdog supervision settings.
type Options struct {
	// Timeout is the heartbeat timeout handed to IsTimedout: how long we
	// tolerate no heartbeat before the watchdog is a candidate for restart.
	Timeout time.Duration
	// Restart brings the watchdog back. It must stop the old instance
	// completely (including waiting for its goroutines to exit) before it
	// starts the new one, and return only when the new one is running.
	// nil means "not restartable": a confirmed timeout goes straight to
	// StateFailed and OnFatal.
	Restart func(ctx context.Context) error
	Policy  RestartPolicy
	// DependsOn lists watchdogs registered earlier whose health this one
	// relies on. A timeout is not acted on while a dependency is unhealthy,
	// so the root cause is restarted instead of its victims.
	DependsOn []WatchdogID
}

// Transition is passed to Config.OnTransition.
type Transition struct {
	ID       WatchdogID
	From, To State
	Reason   string
	At       time.Time
}

// Config configures a Supervisor.
type Config struct {
	// CheckInterval is the evaluation cadence. Default 1s.
	CheckInterval time.Duration
	// Logger is the interface that satisifes the logging framework logger.
	Logger Logger
	// OnTransition observes every state change (metrics, alerts).
	OnTransition func(Transition)
	// OnFatal is called, once, when a watchdog enters StateFailed. This is
	// where a service decides to exit so the service manager restarts it.
	OnFatal func(id WatchdogID, reason string)
	// OnPressure is called once per episode when sustained load shedding has
	// lasted PressureConfig.EscalateAfter. Restarting does not cure it. This is
	// the place to take diagnostics and alert.
	OnPressure func(id WatchdogID, reason string)
	// NoStackDump disables logging all goroutine stacks when a timeout is
	// confirmed. The dump is what tells you where the wedge is.
	NoStackDump bool
	// Clock is injectable for tests. Use the same clock for the heartbeaters
	// (WithClock). Default time.Now.
	Clock func() time.Time
}

// Report is the externally visible status of one watchdog.
type Report struct {
	ID          WatchdogID    `json:"id"`
	Name        string        `json:"name"`
	State       State         `json:"state"`
	Healthy     bool          `json:"healthy"`
	Reason      string        `json:"reason,omitempty"`
	Since       time.Time     `json:"since"`
	Started     bool          `json:"started"`
	Age         time.Duration `json:"age"` // since the last heartbeat
	Restarts    int           `json:"restarts"`
	LastRestart time.Time     `json:"last_restart,omitzero"`
	LastError   string        `json:"last_error,omitempty"`
}

type pressureObserver interface {
	ObservePressure(now time.Time) (bool, string)
	RebasePressure()
}

type heartbeatResetter interface{ ResetHeartbeat() }

type supervised struct {
	w    Watchdog
	id   WatchdogID
	hb   HeartbeatSource
	opts Options

	state     State
	reason    string
	since     time.Time
	startedAt time.Time // registration or last restart, the reference while it never beat
	started   bool
	lastAge   time.Duration

	fails         int
	floor         int64 // stamp: ages are measured from here at the earliest
	degradedSince time.Time
	healthySince  time.Time
	dumped        bool

	history     []time.Time
	consecutive int
	notBefore   time.Time
	restarts    int
	lastRestart time.Time
	lastErr     string
}

// Supervisor evaluates registered watchdogs and restarts wedged ones.
type Supervisor struct {
	cfg Config

	checkMu  sync.Mutex // serializes Check
	lastTick time.Time

	mu         sync.Mutex
	supervised []*supervised
	byID       map[WatchdogID]*supervised

	cancel context.CancelFunc
	wg     sync.WaitGroup
	ctx    context.Context
}

// NewSupervisor creates a supervisor. Call Start (or drive Check yourself).
func NewSupervisor(cfg Config) *Supervisor {
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = nopLogger{}
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	return &Supervisor{cfg: cfg, byID: make(map[WatchdogID]*supervised), ctx: context.Background()}
}

// Register adds a watchdog and starts its grace period. The watchdog must
// also implement HeartbeatSource (embedding Heartbeater does). Dependencies
// must be registered first, which makes dependency cycles impossible.
func (s *Supervisor) Register(w Watchdog, opts Options) error {
	hb, ok := w.(HeartbeatSource)
	if !ok {
		return fmt.Errorf("health: %s does not implement HeartbeatSource (embed Heartbeater)", w.WatchdogID())
	}
	opts.Policy.defaults()
	id := w.WatchdogID()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.byID[id]; dup {
		return fmt.Errorf("health: %s already registered", id)
	}
	for _, d := range opts.DependsOn {
		if _, ok := s.byID[d]; !ok {
			return fmt.Errorf("health: %s depends on unregistered %s (register dependencies first)", id, d)
		}
	}
	now := s.cfg.Clock()
	watch := &supervised{w: w, id: id, hb: hb, opts: opts, state: StateStarting, since: now, startedAt: now}
	s.supervised = append(s.supervised, watch)
	s.byID[id] = watch
	return nil
}

// Start runs the check loop in a goroutine until Stop or ctx is done.
func (s *Supervisor) Start(ctx context.Context) {
	ctx, s.cancel = context.WithCancel(ctx)
	s.ctx = ctx
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		t := time.NewTicker(s.cfg.CheckInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.safeCheck()
			}
		}
	}()
}

// Stop ends the loop and waits for it. Watchdogs that terminate on purpose
// should call MarkTerminated first (or Stop must come before the shutdown).
func (s *Supervisor) Stop() {
	if s.cancel != nil {
		s.cancel()
	}
	s.wg.Wait()
}

func (s *Supervisor) safeCheck() {
	defer func() {
		if r := recover(); r != nil {
			s.cfg.Logger.Errorf("health: panic in supervisor check: %v", r)
		}
	}()
	s.Check()
}

// Check runs one evaluation round synchronously.
func (s *Supervisor) Check() {
	s.checkMu.Lock()
	defer s.checkMu.Unlock()

	now := s.cfg.Clock()
	if !s.lastTick.IsZero() {
		gap := now.Sub(s.lastTick)
		wall := now.Round(0).Sub(s.lastTick.Round(0))
		// We were not scheduled for much longer than the interval (suspend,
		// VM pause, starved process) or the wall clock jumped against the
		// monotonic one. Nobody could make progress either, so judging now
		// would blame the watchdogs for it: start measuring again.
		if gap > 3*s.cfg.CheckInterval || abs(wall-gap) > 2*time.Second {
			s.cfg.Logger.Warnf("health: clock discontinuity (gap %s), skipping one round", gap.Round(time.Millisecond))
			s.lastTick = now
			s.rebaseline(now)
			return
		}
	}
	s.lastTick = now

	s.mu.Lock()
	snapshot := append([]*supervised(nil), s.supervised...)
	s.mu.Unlock()
	for _, watch := range snapshot {
		s.evaluate(watch, now)
	}
}

func abs(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func (s *Supervisor) rebaseline(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, watch := range s.supervised {
		watch.fails = 0
		watch.degradedSince = time.Time{}
		watch.floor = stampOf(now)
		if po, ok := watch.w.(pressureObserver); ok {
			po.RebasePressure()
		}
	}
}

type decision struct {
	transition *Transition
	restart    bool
	fatal      string
	dump       bool
}

func (s *Supervisor) evaluate(watch *supervised, now time.Time) {
	s.mu.Lock()
	st, floor, startedAt := watch.state, watch.floor, watch.startedAt
	s.mu.Unlock()
	switch st {
	case StateRestarting, StateFailed, StateStopped:
		return
	}

	// user code runs outside the lock
	if watch.w.IsTerminated() {
		s.mu.Lock()
		transition := s.set(watch, StateStopped, "terminated", now)
		s.mu.Unlock()
		s.apply(watch, decision{transition: transition})
		return
	}
	var escalate bool
	var pressureWhy string
	if po, ok := watch.w.(pressureObserver); ok {
		escalate, pressureWhy = po.ObservePressure(now)
	}

	last := watch.hb.LastHeartbeat()
	ref := last
	if ref == 0 { // never beat: measure from the (re)start
		ref = stampOf(startedAt)
	}
	ref = max(ref, floor)
	age := max(stampOf(now)-ref, 0)

	started := watch.w.IsStarted()
	timedout := watch.w.IsTimeoutEnabled() && watch.w.IsTimedout(last, int64(watch.opts.Timeout), age)
	hreason, healthy := watch.w.IsHealthy(age)

	s.mu.Lock()
	watch.started, watch.lastAge = started, time.Duration(age)
	d := s.decide(watch, now, timedout, healthy, hreason)
	s.mu.Unlock()
	s.apply(watch, d)
	if escalate {
		s.cfg.Logger.Errorf("health: %s under sustained pressure: %s", watch.id, pressureWhy)
		if s.cfg.OnPressure != nil {
			s.cfg.OnPressure(watch.id, pressureWhy)
		}
	}
}

// decide advances the state machine. Caller holds s.mu.
func (s *Supervisor) decide(watch *supervised, now time.Time, timedout, healthy bool, hreason HealthReason) (d decision) {
	policy := watch.opts.Policy
	if now.Sub(watch.startedAt) < policy.Grace {
		watch.fails = 0
		if watch.state != StateStarting {
			d.transition = s.set(watch, StateStarting, "grace period", now)
		}
		return d
	}

	if timedout {
		watch.fails++
		why := fmt.Sprintf("no heartbeat for %s (limit %s)", watch.lastAge.Round(time.Millisecond), watch.opts.Timeout)
		if !watch.started {
			why = fmt.Sprintf("never sent a heartbeat in %s (limit %s)", watch.lastAge.Round(time.Millisecond), watch.opts.Timeout)
		}
		if hreason != ReasonNone {
			why += "; " + string(hreason)
		}
		if watch.fails < policy.Confirmations {
			d.transition = s.set(watch, StateSuspect, fmt.Sprintf("%s (%d/%d)", why, watch.fails, policy.Confirmations), now)
			return d
		}
		return s.confirmed(watch, now, why, hreason != ReasonSourceStopped)
	}
	watch.fails = 0

	if !healthy {
		if watch.degradedSince.IsZero() {
			watch.degradedSince = now
		}
		watch.healthySince = time.Time{}
		if ur := policy.UnhealthyRestartAfter; ur > 0 && now.Sub(watch.degradedSince) >= ur {
			return s.confirmed(watch, now, fmt.Sprintf("unhealthy for %s: %s", now.Sub(watch.degradedSince).Round(time.Second), hreason), hreason != ReasonSourceStopped)
		}
		d.transition = s.set(watch, StateDegraded, string(hreason), now)
		return d
	}

	watch.degradedSince = time.Time{}
	watch.dumped = false
	if watch.state != StateHealthy {
		d.transition = s.set(watch, StateHealthy, "", now)
	}
	if watch.healthySince.IsZero() {
		watch.healthySince = now
	}
	if watch.consecutive > 0 && now.Sub(watch.healthySince) >= policy.StableAfter {
		watch.consecutive, watch.notBefore = 0, time.Time{}
	}
	return d
}

// confirmed handles a timeout (or long degradation) that survived confirmation.
// The goroutine dump is taken only when the watchdog may be wedged. A source that
// stopped on its own has nothing to show in it.
func (s *Supervisor) confirmed(watch *supervised, now time.Time, why string, wedged bool) (d decision) {
	watch.healthySince = time.Time{}
	policy := watch.opts.Policy

	for _, dep := range watch.opts.DependsOn {
		if de := s.byID[dep]; de != nil {
			switch de.state {
			case StateSuspect, StateBlocked, StateBackoff, StateRestarting, StateFailed:
				d.transition = s.set(watch, StateBlocked, fmt.Sprintf("%s; held while %s is %s", why, dep, de.state), now)
				return d
			}
		}
	}
	if wedged && !watch.dumped {
		watch.dumped, d.dump = true, true
	}
	if watch.opts.Restart == nil {
		d.fatal = fmt.Sprintf("%s (not restartable)", why)
		d.transition = s.set(watch, StateFailed, d.fatal, now)
		return d
	}
	if now.Before(watch.notBefore) {
		d.transition = s.set(watch, StateBackoff, fmt.Sprintf("%s; next restart in %s", why, watch.notBefore.Sub(now).Round(time.Millisecond)), now)
		return d
	}
	keep := watch.history[:0]
	for _, t := range watch.history {
		if now.Sub(t) < policy.Window {
			keep = append(keep, t)
		}
	}
	watch.history = keep
	if len(watch.history) >= policy.MaxRestarts {
		d.fatal = fmt.Sprintf("restart budget exhausted (%d in %s); last cause: %s", len(watch.history), policy.Window, why)
		d.transition = s.set(watch, StateFailed, d.fatal, now)
		return d
	}

	watch.history = append(watch.history, now)
	watch.restarts++
	watch.lastRestart = now
	watch.consecutive++
	backoff := policy.BackoffMax
	if watch.consecutive <= maxBackoffShift {
		backoff = min(policy.BackoffMin<<(watch.consecutive-1), policy.BackoffMax)
	}
	backoff = time.Duration(float64(backoff) * (0.8 + 0.4*rand.Float64()))
	watch.notBefore = now.Add(backoff)
	d.restart = true
	d.transition = s.set(watch, StateRestarting, why, now)
	return d
}

// set records a state change. Caller holds s.mu. Returns nil if nothing changed
// (the reason of an unchanged state is refreshed silently).
func (s *Supervisor) set(watch *supervised, to State, reason string, now time.Time) *Transition {
	watch.reason = reason
	if watch.state == to {
		return nil
	}
	tr := &Transition{ID: watch.id, From: watch.state, To: to, Reason: reason, At: now}
	watch.state, watch.since = to, now
	return tr
}

func (s *Supervisor) apply(watch *supervised, d decision) {
	if d.transition != nil {
		s.notify(*d.transition)
	}
	if d.dump && !s.cfg.NoStackDump {
		buf := make([]byte, 1<<20)
		buf = buf[:runtime.Stack(buf, true)]
		s.cfg.Logger.Errorf("health: %s timed out (%s), goroutine dump:\n%s", watch.id, watch.reason, buf)
	}
	if d.fatal != "" {
		s.cfg.Logger.Errorf("health: %s failed: %s", watch.id, d.fatal)
		if s.cfg.OnFatal != nil {
			s.cfg.OnFatal(watch.id, d.fatal)
		}
		return
	}
	if d.restart {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.runRestart(watch)
		}()
	}
}

func (s *Supervisor) notify(t Transition) {
	log := s.cfg.Logger.Infof
	switch t.To {
	case StateDegraded, StateSuspect, StateBlocked, StateBackoff:
		log = s.cfg.Logger.Warnf
	case StateFailed:
		log = s.cfg.Logger.Errorf
	}
	if t.To == StateHealthy && t.Reason == "" {
		detail := "heartbeats are arriving and the health checks pass"
		if t.From == StateStarting {
			detail = "the startup grace period is over and " + detail
		} else {
			detail = "recovered after being " + t.From.String() + ", " + detail
		}
		log("health: %s transitioned from %s to %s. %s", t.ID, t.From, t.To, detail)
	} else if t.Reason == "" {
		log("health: %s transitioned from %s to %s", t.ID, t.From, t.To)
	} else {
		log("health: %s transitioned from %s to %s. %s", t.ID, t.From, t.To, t.Reason)
	}
	if s.cfg.OnTransition != nil {
		s.cfg.OnTransition(t)
	}
}

func (s *Supervisor) runRestart(watch *supervised) {
	policy := watch.opts.Policy
	ctx, cancel := context.WithTimeout(s.ctx, policy.Timeout)
	defer cancel()

	s.cfg.Logger.Warnf("health: restarting %s", watch.id)
	done := make(chan error, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("restart panicked: %v", r)
			}
		}()
		done <- watch.opts.Restart(ctx)
	}()

	var err error
	select {
	case err = <-done:
	case <-ctx.Done():
		if s.ctx.Err() != nil {
			return // supervisor stopped: shutting down, not a failed restart
		}
		err = ErrRestartTimeout
	}

	now := s.cfg.Clock()
	var transition *Transition
	var fatal string
	s.mu.Lock()
	switch {
	case errors.Is(err, ErrRestartTimeout):
		watch.lastErr = err.Error()
		fatal = fmt.Sprintf("restart did not finish within %s (is Close blocked behind the wedged component?)", policy.Timeout)
		transition = s.set(watch, StateFailed, fatal, now)
	case err != nil:
		watch.lastErr = err.Error()
		transition = s.set(watch, StateBackoff, "restart failed: "+err.Error(), now)
	default:
		watch.lastErr = ""
		if r, ok := watch.w.(heartbeatResetter); ok {
			r.ResetHeartbeat()
		}
		watch.fails, watch.startedAt, watch.floor = 0, now, 0
		watch.degradedSince, watch.healthySince = time.Time{}, time.Time{}
		watch.dumped = false
		transition = s.set(watch, StateStarting, "restarted", now)
	}
	s.mu.Unlock()
	if transition != nil {
		s.notify(*transition)
	}
	if fatal != "" {
		s.cfg.Logger.Errorf("health: %s failed: %s", watch.id, fatal)
		if s.cfg.OnFatal != nil {
			s.cfg.OnFatal(watch.id, fatal)
		}
	}
}

// Reports returns the status of every watchdog, in registration order.
func (s *Supervisor) Reports() []Report {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Report, 0, len(s.supervised))
	for _, watch := range s.supervised {
		out = append(out, Report{
			ID:          watch.id,
			Name:        watch.id.String(),
			State:       watch.state,
			Healthy:     watch.state == StateHealthy || watch.state == StateStarting,
			Reason:      watch.reason,
			Since:       watch.since,
			Started:     watch.started,
			Age:         watch.lastAge,
			Restarts:    watch.restarts,
			LastRestart: watch.lastRestart,
			LastError:   watch.lastErr,
		})
	}
	return out
}

// Healthy is true when every watchdog is healthy or still starting.
func (s *Supervisor) Healthy() bool {
	for _, r := range s.Reports() {
		if !r.Healthy {
			return false
		}
	}
	return true
}
