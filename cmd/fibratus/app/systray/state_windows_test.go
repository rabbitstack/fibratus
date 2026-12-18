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

package systray

import (
	"fmt"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/alertsender/systray"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows/registry"
)

// testKey returns a scratch registry key that is removed when the test ends.
func testKey(t *testing.T) string {
	t.Helper()
	key := fmt.Sprintf(`Software\Fibratus\SystrayTest\%s`, t.Name())
	t.Cleanup(func() {
		_ = registry.DeleteKey(registry.CURRENT_USER, key)
		_ = registry.DeleteKey(registry.CURRENT_USER, `Software\Fibratus\SystrayTest`)
	})
	return key
}

func TestTrayStateDefaults(t *testing.T) {
	s := NewTrayState(testKey(t))
	assert.False(t, s.Notifications())
	assert.Equal(t, alertsender.Normal, s.MinSeverity())

	// nothing is queued while the notifications are off
	assert.False(t, s.Enqueue(systray.Notification{Title: "t", Severity: alertsender.Critical}))
	pending, _ := s.Drain()
	assert.Empty(t, pending)
}

func TestTrayStatePersistence(t *testing.T) {
	key := testKey(t)

	s := NewTrayState(key)
	require.NoError(t, s.SetNotifications(true))
	require.NoError(t, s.SetMinSeverity(alertsender.High))

	s = NewTrayState(key)
	assert.True(t, s.Notifications())
	assert.Equal(t, alertsender.High, s.MinSeverity())

	require.NoError(t, s.SetNotifications(false))
	assert.False(t, NewTrayState(key).Notifications())

	require.Error(t, s.SetMinSeverity(alertsender.Critical+1))
	assert.Equal(t, alertsender.High, s.MinSeverity())
}

func TestTrayStateIgnoresInvalidPersistedSeverity(t *testing.T) {
	key := testKey(t)
	k, _, err := registry.CreateKey(registry.CURRENT_USER, key, registry.SET_VALUE)
	require.NoError(t, err)
	require.NoError(t, k.SetDWordValue(valueMinSeverity, 99))
	require.NoError(t, k.Close())

	assert.Equal(t, alertsender.Normal, NewTrayState(key).MinSeverity())
}

func TestTrayStateEnqueue(t *testing.T) {
	var tests = []struct {
		name string
		min  alertsender.Severity
		sev  alertsender.Severity
		want bool
	}{
		{"all shows low", alertsender.Normal, alertsender.Normal, true},
		{"medium+ hides low", alertsender.Medium, alertsender.Normal, false},
		{"medium+ shows medium", alertsender.Medium, alertsender.Medium, true},
		{"high+ hides medium", alertsender.High, alertsender.Medium, false},
		{"high+ shows critical", alertsender.High, alertsender.Critical, true},
		{"critical hides high", alertsender.Critical, alertsender.High, false},
		{"critical shows critical", alertsender.Critical, alertsender.Critical, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewTrayState(testKey(t))
			require.NoError(t, s.SetNotifications(true))
			require.NoError(t, s.SetMinSeverity(tt.min))
			assert.Equal(t, tt.want, s.Enqueue(systray.Notification{Title: "t", Severity: tt.sev}))
		})
	}
}

func TestTrayStatePendingIsBounded(t *testing.T) {
	s := NewTrayState(testKey(t))
	require.NoError(t, s.SetNotifications(true))
	s.SetSettings(systray.Settings{Sound: true})

	for i := 0; i < maxPending*2; i++ {
		require.True(t, s.Enqueue(systray.Notification{Title: fmt.Sprint(i)}))
	}
	pending, settings := s.Drain()
	require.Len(t, pending, maxPending)
	// the oldest notifications are the ones dropped
	assert.Equal(t, fmt.Sprint(maxPending), pending[0].Title)
	assert.Equal(t, fmt.Sprint(maxPending*2-1), pending[maxPending-1].Title)
	assert.True(t, settings.Sound)

	pending, _ = s.Drain()
	assert.Empty(t, pending)
}

func TestTrayStateTurningOffDiscardsPending(t *testing.T) {
	s := NewTrayState(testKey(t))
	require.NoError(t, s.SetNotifications(true))
	require.True(t, s.Enqueue(systray.Notification{Title: "t"}))
	require.NoError(t, s.SetNotifications(false))

	pending, _ := s.Drain()
	assert.Empty(t, pending)
}

func TestTrayStateLabels(t *testing.T) {
	now := time.Now()
	started := now.Add(-(3*24*time.Hour + 4*time.Hour + 20*time.Minute + 5*time.Second))

	s := NewTrayState(testKey(t))
	assert.Equal(t, "● Not running", s.StatusLabel(now))
	assert.Equal(t, "Threats detected: 0", s.ThreatsLabel())

	s.SetConnected(true)
	assert.Equal(t, "● Running", s.StatusLabel(now))

	s.SetStatus(systray.Status{Version: "2.1.0", StartedAt: started.Unix(), Threats: 7, Critical: 2})
	assert.Equal(t, "● Running (v2.1.0, uptime 3d 4h 20m)", s.StatusLabel(now))
	assert.Equal(t, "Threats detected: 7 (2 critical)", s.ThreatsLabel())

	s.SetStatus(systray.Status{Version: "dev", StartedAt: now.Unix(), Threats: 3})
	assert.Equal(t, "● Running (dev, uptime 0s)", s.StatusLabel(now))
	assert.Equal(t, "Threats detected: 3", s.ThreatsLabel())

	s.SetConnected(false)
	assert.Equal(t, "● Not running", s.StatusLabel(now))
	// the last known counters are kept while disconnected
	assert.Equal(t, "Threats detected: 3", s.ThreatsLabel())
}

func TestFormatUptime(t *testing.T) {
	var tests = []struct {
		d    time.Duration
		want string
	}{
		{-time.Hour, "0s"},
		{0, "0s"},
		{30 * time.Second, "30s"},
		{time.Minute, "1m 0s"},
		{12*time.Minute + 5*time.Second, "12m 5s"},
		{59*time.Minute + 59*time.Second, "59m 59s"},
		{time.Hour + 5*time.Minute + 30*time.Second, "1h 5m"},
		{23*time.Hour + 59*time.Minute + 59*time.Second, "23h 59m"},
		{24 * time.Hour, "1d 0h 0m"},
		{3*24*time.Hour + 4*time.Hour + 20*time.Minute + 5*time.Second, "3d 4h 20m"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			assert.Equal(t, tt.want, formatUptime(tt.d))
		})
	}
}
