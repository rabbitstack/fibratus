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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWatchdogIDString(t *testing.T) {
	tests := []struct {
		id   WatchdogID
		want string
	}{
		{WatchdogUnknown, "unknown"},
		{Pipeline, "pipeline"},
		{UserTrace, "user-trace"},
		{KernelTrace, "kernel-trace"},
		{YARAScanner, "yara-scanner"},
		{WatchdogUser, "watchdog(64)"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.id.String())
		})
	}
}

func TestHeartbeatStoresOnlyWhenTheClockTicks(t *testing.T) {
	clk := newClock()
	var h Heartbeater
	h.InitHeartbeat(Pipeline, WithClock(clk.Now))

	clk.Add(time.Second)
	require.True(t, h.Heartbeat())
	first := h.LastHeartbeat()
	for i := 0; i < 10; i++ {
		h.Heartbeat()
	}
	assert.Equal(t, first, h.LastHeartbeat(), "beats within one tick share a stamp")

	clk.Add(time.Millisecond)
	h.Heartbeat()
	assert.Equal(t, first+int64(time.Millisecond), h.LastHeartbeat())
}

func TestPressureIsOptional(t *testing.T) {
	tests := []struct {
		name string
		opts []Option
	}{
		{"no option", nil},
		{"option without counters", []Option{WithPressure(PressureConfig{})}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var h Heartbeater
			h.InitHeartbeat(Pipeline, tt.opts...)
			require.Nil(t, h.pressure)

			escalate, why := h.ObservePressure(time.Now())
			assert.False(t, escalate)
			assert.Empty(t, why)
			bad, _ := h.PressureVerdict()
			assert.False(t, bad)
			h.RebasePressure()
			h.ResetHeartbeat()
		})
	}
}

// pressured returns a heartbeater whose pressure monitor runs with the
// default window and sustain, and a function that advances one second at a
// load of 10000 events with drop fraction drop.
func pressured(t *testing.T) (*Heartbeater, func(drop float64)) {
	t.Helper()
	clk := newClock()
	var l load
	var h Heartbeater
	h.InitHeartbeat(Pipeline, WithClock(clk.Now), WithPressure(PressureConfig{
		Counters: func() (uint64, uint64) { return l.dropped.Load(), l.offered.Load() },
	}))
	return &h, func(drop float64) {
		l.tick(10000, drop)
		clk.Add(time.Second)
		h.ObservePressure(clk.Now())
	}
}

func TestPressureDefaults(t *testing.T) {
	h, tick := pressured(t)
	// window (10s) plus sustain (2m) is the earliest verdict
	for i := 0; i < 125; i++ {
		tick(0.2)
	}
	bad, _ := h.PressureVerdict()
	require.False(t, bad, "pressure reported before the default sustain")
	for i := 0; i < 10; i++ {
		tick(0.2)
	}
	bad, why := h.PressureVerdict()
	require.True(t, bad)
	assert.Contains(t, why, "dropping 20.0%")

	reason, ok := h.IsHealthy(0)
	assert.False(t, ok)
	assert.Contains(t, string(reason), string(ReasonPressure))
}

func TestResetForgetsPressure(t *testing.T) {
	tests := []struct {
		name  string
		reset func(*Heartbeater)
	}{
		{"restart", (*Heartbeater).ResetHeartbeat},
		{"clock discontinuity", (*Heartbeater).RebasePressure},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, tick := pressured(t)
			for i := 0; i < 140; i++ {
				tick(0.2)
			}
			bad, _ := h.PressureVerdict()
			require.True(t, bad)

			tt.reset(h)
			bad, _ = h.PressureVerdict()
			assert.False(t, bad, "the verdict must be cleared")

			// the history is gone too: the episode has to be sustained again
			for i := 0; i < 60; i++ {
				tick(0.2)
			}
			bad, _ = h.PressureVerdict()
			assert.False(t, bad, "pressure came back before a new sustain period")
		})
	}
}
