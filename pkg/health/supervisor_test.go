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
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStateNames(t *testing.T) {
	tests := []struct {
		state State
		want  string
	}{
		{StateStarting, "starting"},
		{StateHealthy, "healthy"},
		{StateDegraded, "degraded"},
		{StateSuspect, "suspect"},
		{StateBlocked, "blocked"},
		{StateBackoff, "backoff"},
		{StateRestarting, "restarting"},
		{StateFailed, "failed"},
		{StateStopped, "stopped"},
		{State(42), "state(42)"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.state.String())
			b, err := tt.state.MarshalText()
			require.NoError(t, err)
			assert.Equal(t, tt.want, string(b))
		})
	}
}

// The reports are published through expvar, so their JSON is the interface.
func TestReportJSON(t *testing.T) {
	r := newRig(t, func(c *rigCfg) {
		c.w = &wd{healthFn: func(int64) (HealthReason, bool) { return ReasonNoEvents, false }}
	})
	r.warm()

	b, err := json.Marshal(r.s.Reports())
	require.NoError(t, err)
	var got []map[string]any
	require.NoError(t, json.Unmarshal(b, &got))
	require.Len(t, got, 1)
	assert.Equal(t, "kernel-trace", got[0]["name"])
	assert.Equal(t, "degraded", got[0]["state"])
	assert.Equal(t, false, got[0]["healthy"])
	assert.Equal(t, string(ReasonNoEvents), got[0]["reason"])
	assert.NotContains(t, got[0], "last_restart", "a zero restart time is omitted")
}

func TestTimeoutReasonCarriesHealthReason(t *testing.T) {
	r := newRig(t, func(c *rigCfg) {
		c.w = &wd{healthFn: func(int64) (HealthReason, bool) { return ReasonSourceStopped, false }}
	})
	r.warm()
	r.want(StateDegraded)

	r.step(31 * time.Second)
	r.want(StateSuspect)
	reason := r.s.Reports()[0].Reason
	assert.Contains(t, reason, "no heartbeat for")
	assert.Contains(t, reason, string(ReasonSourceStopped))
}

func TestStoppedSourceIsRestartedWithoutGoroutineDump(t *testing.T) {
	r := newRig(t, func(c *rigCfg) {
		c.w = &wd{healthFn: func(int64) (HealthReason, bool) { return ReasonSourceStopped, false }}
	})
	r.warm()
	r.step(40 * time.Second)
	r.wantRestarts(1)
	assert.False(t, r.log.has("goroutine dump"), "a stopped source is not wedged")
}

func TestOnTransitionSeesEveryChange(t *testing.T) {
	clk := newClock()
	var mu sync.Mutex
	var seen []string
	s := NewSupervisor(Config{Clock: clk.Now, NoStackDump: true, OnTransition: func(tr Transition) {
		mu.Lock()
		seen = append(seen, tr.From.String()+">"+tr.To.String())
		mu.Unlock()
		assert.Equal(t, KernelTrace, tr.ID)
		assert.Equal(t, clk.Now(), tr.At)
	}})
	w := &wd{}
	w.InitHeartbeat(KernelTrace, WithClock(clk.Now))
	restarted := make(chan struct{}, 1)
	require.NoError(t, s.Register(w, Options{
		Timeout: 30 * time.Second,
		Policy:  RestartPolicy{Grace: 5 * time.Second, Confirmations: 2},
		Restart: func(context.Context) error { restarted <- struct{}{}; return nil },
	}))

	for i := 0; i < 10; i++ { // past the grace period
		w.Heartbeat()
		clk.Add(time.Second)
		s.Check()
	}
	for i := 0; i < 32; i++ { // silent past the timeout and both confirmations
		clk.Add(time.Second)
		s.Check()
	}
	select {
	case <-restarted:
	case <-time.After(2 * time.Second):
		t.Fatal("no restart")
	}
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(seen) == 4
	}, 2*time.Second, time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []string{"starting>healthy", "healthy>suspect", "suspect>restarting", "restarting>starting"}, seen)
}

// panicky panics from IsHealthy while armed, as a buggy watchdog would.
type panicky struct {
	Heartbeater
	armed atomic.Bool
}

func (p *panicky) IsHealthy(age int64) (HealthReason, bool) {
	if p.armed.Load() {
		panic("bug in watchdog")
	}
	return p.Heartbeater.IsHealthy(age)
}

func TestPanickingWatchdogDoesNotStopSupervision(t *testing.T) {
	log := &testLog{}
	s := NewSupervisor(Config{CheckInterval: time.Millisecond, Logger: log, NoStackDump: true})
	w := &panicky{}
	w.InitHeartbeat(KernelTrace)
	w.armed.Store(true)
	require.NoError(t, s.Register(w, Options{Timeout: time.Hour, Policy: RestartPolicy{Grace: time.Millisecond}}))
	s.Start(context.Background())
	defer s.Stop()

	require.Eventually(t, func() bool { return log.has("panic in supervisor check: bug in watchdog") },
		2*time.Second, time.Millisecond)

	w.armed.Store(false)
	require.Eventually(t, func() bool {
		w.Heartbeat()
		return s.Reports()[0].State == StateHealthy
	}, 2*time.Second, time.Millisecond, "the check loop must survive the panic")
}

func TestStopWithoutStart(t *testing.T) {
	s := NewSupervisor(Config{})
	s.Stop()
	assert.True(t, s.Healthy(), "no watchdogs, nothing unhealthy")
}
