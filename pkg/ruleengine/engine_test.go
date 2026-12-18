/*
 * Copyright 2021-present by Nedim Sabic Sabic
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

package ruleengine

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/probe"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeProvider serves the policies that tests can replace at any time.
type fakeProvider struct {
	mu       sync.Mutex
	policies []*policy.Policy
	err      error
	cb       func()
	started  bool
	closed   bool
	startErr error
	onStart  func()
}

func (p *fakeProvider) Type() string { return "fake" }
func (p *fakeProvider) LoadPolicies() ([]*policy.Policy, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.policies, p.err
}
func (p *fakeProvider) SetOnPoliciesChanged(cb func()) { p.cb = cb }
func (p *fakeProvider) Start() error {
	if p.onStart != nil {
		p.onStart()
	}
	p.started = true
	return p.startErr
}
func (p *fakeProvider) Close() error { p.closed = true; return nil }

// update replaces the policies and notifies the loader like a real provider.
func (p *fakeProvider) update(err error, policies ...*policy.Policy) {
	p.mu.Lock()
	p.policies, p.err = policies, err
	p.mu.Unlock()
	p.cb()
}

// newTestProbe builds the probe the engine applies the rule sets to. The
// probe is never started, so it doesn't touch the event sources.
func newTestProbe(t *testing.T) *probe.Probe {
	t.Helper()
	p, err := probe.New(context.Background(), testSnapshotter(), &config.Config{}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = p.Close() })
	return p
}

// recorder is the rule set listener that records the matches.
type recorder struct {
	mu      sync.Mutex
	matches []rules.RuleMatch
}

func (r *recorder) RuleMatch(rule *rules.Rule, events []*event.Event) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.matches = append(r.matches, rules.RuleMatch{Rule: rule, Events: events})
	return true
}

func (r *recorder) take() []rules.RuleMatch {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.matches
	r.matches = nil
	return m
}

// def builds the rule definition. The identifier is derived from the name.
func def(name, condition string) *policy.RuleDef {
	return &policy.RuleDef{ID: policy.RuleID("id-" + name), Name: name, Condition: condition}
}

func behaviour(source string, defs ...*policy.RuleDef) *policy.Policy {
	return &policy.Policy{ID: policy.ID(source), Name: source, Source: source, Type: policy.Behaviour, Rules: defs}
}

// fakeAlerts records the alerts the engine sends.
type fakeAlerts struct {
	mu     sync.Mutex
	alerts []alertsender.Alert
}

func (a *fakeAlerts) SendAlert(alert alertsender.Alert) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.alerts = append(a.alerts, alert)
}

type fakeHeartbeats struct {
	mu    sync.Mutex
	beats []*Heartbeat
}

func (f *fakeHeartbeats) SendHeartbeat(h *Heartbeat) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.beats = append(f.beats, h)
	return nil
}

func (f *fakeHeartbeats) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.beats)
}

func (f *fakeHeartbeats) last() *Heartbeat {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.beats) == 0 {
		return nil
	}
	return f.beats[len(f.beats)-1]
}

func newTestEngine(t *testing.T, matchAll bool, p policy.Provider, pr *probe.Probe, alerts AlertSender, opts ...EngineOption) *RuleEngine {
	t.Helper()
	opts = append([]EngineOption{WithProviders(p), WithAlertSender(alerts)}, opts...)
	e := NewRuleEngine(config.RulesConfig{Enabled: true, MatchAll: matchAll}, pr, opts...)
	t.Cleanup(e.Stop)
	return e
}

// startEngine starts the engine and returns the channel that triggers the reload.
func startEngine(t *testing.T, e *RuleEngine) chan struct{} {
	t.Helper()
	reload := make(chan struct{})
	require.NoError(t, e.Start(context.Background(), reload))
	return reload
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	require.Eventually(t, cond, 3*time.Second, 5*time.Millisecond)
}

func TestEngineWithoutPolicies(t *testing.T) {
	p := &fakeProvider{}
	pr := newTestProbe(t)
	e := newTestEngine(t, true, p, pr, nil)
	// the engine that wasn't started has no rule set
	assert.Nil(t, e.GetRuleSet())
	assert.NotPanics(t, func() { _ = e.HandleEvent(nil) })

	startEngine(t, e)
	// the empty rule set is applied, so the event source drops what it can
	assert.Same(t, e.GetRuleSet(), pr.GetRuleSet())
	assert.Equal(t, 0, e.GetRuleSet().Len())
	assert.True(t, p.started)
}

func TestEngineStartAppliesRuleSetBeforeStartingProviders(t *testing.T) {
	pr := newTestProbe(t)
	var appliedAtStart *rules.RuleSet
	p := &fakeProvider{}
	p.onStart = func() { appliedAtStart = pr.GetRuleSet() }
	e := newTestEngine(t, true, p, pr, nil)
	startEngine(t, e)
	require.NotNil(t, appliedAtStart)
	assert.Same(t, e.GetRuleSet(), appliedAtStart)
}

func TestEngineStartsWhenProviderCantWatch(t *testing.T) {
	p := &fakeProvider{startErr: assert.AnError}
	e := newTestEngine(t, true, p, newTestProbe(t), nil)
	// the provider served the policies, so the engine keeps running
	require.NoError(t, e.Start(context.Background(), nil))
	assert.NotNil(t, e.GetRuleSet())
}

func TestEngineStop(t *testing.T) {
	p := &fakeProvider{}
	hb := &fakeHeartbeats{}
	e := newTestEngine(t, true, p, nil, nil, WithHeartbeatSender(hb), WithHeartbeatIntervals(5*time.Millisecond, 5*time.Millisecond))
	startEngine(t, e)
	waitFor(t, func() bool { return hb.count() > 0 })

	e.Stop()
	assert.True(t, p.closed)

	// no heartbeats after the engine has stopped
	n := hb.count()
	time.Sleep(30 * time.Millisecond)
	assert.Equal(t, n, hb.count())

	// stopping twice is safe
	assert.NotPanics(t, e.Stop)
}

func TestEngineStopsWhenContextIsCancelled(t *testing.T) {
	e := newTestEngine(t, true, &fakeProvider{}, nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	require.NoError(t, e.Start(ctx, nil))
	cancel()

	done := make(chan struct{})
	go func() { e.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the engine goroutines should stop when the context is cancelled")
	}
}

func TestEngineReloadLoopSurvivesPanics(t *testing.T) {
	p := &fakeProvider{}
	pr := newTestProbe(t)
	e := newTestEngine(t, true, p, pr, nil)

	var loads atomic.Int32
	e.SetRulesetLoadedCallback(func(*rules.RuleSet, error) {
		if loads.Add(1) == 2 {
			panic("boom")
		}
	})
	startEngine(t, e)
	applied := pr.GetRuleSet()

	p.update(nil)
	waitFor(t, func() bool { return loads.Load() == 2 })
	// the loop is still alive after the panic, and the lock is released
	p.update(nil)
	waitFor(t, func() bool { return pr.GetRuleSet() != applied })
}

func TestReloadWatchdog(t *testing.T) {
	var w reloadWatchdog
	w.InitHeartbeat(health.RulePolicy)
	late := int64(reloadStuckAfter + time.Second)

	// the idle engine doesn't beat, so a stale age is not a problem
	_, healthy := w.IsHealthy(late)
	assert.True(t, healthy)
	assert.False(t, w.IsTimeoutEnabled())

	w.begin()
	require.True(t, w.IsStarted())
	_, healthy = w.IsHealthy(int64(time.Second))
	assert.True(t, healthy)
	reason, healthy := w.IsHealthy(late)
	assert.False(t, healthy)
	assert.Contains(t, string(reason), string(reasonReloadStuck))

	w.end()
	_, healthy = w.IsHealthy(late)
	assert.True(t, healthy)
}

func TestEngineReloadIsWatched(t *testing.T) {
	sv := health.NewSupervisor(health.Config{})
	pr := newTestProbe(t)
	p := &fakeProvider{}
	e := newTestEngine(t, true, p, pr, nil, WithSupervisor(sv))
	startEngine(t, e)

	reports := sv.Reports()
	require.Len(t, reports, 1)
	assert.Equal(t, health.RulePolicy, reports[0].ID)
	assert.False(t, e.watchdog.reloading.Load(), "the finished reload is not in flight")
	assert.True(t, e.watchdog.IsStarted())

	require.NoError(t, e.ReloadPolicies(false))
	assert.False(t, e.watchdog.reloading.Load())

	e.Stop()
	assert.True(t, e.watchdog.IsTerminated())
}
