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
	"sync"
	"time"

	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/alertsender/systray"
	"golang.org/x/sys/windows/registry"
)

const (
	// stateKey is the per-user registry key that persists the notification
	// choices, so they survive a logoff. The helper runs unprivileged,
	// and HKCU is writable without elevation.
	stateKey = `Software\Fibratus\Systray`

	valueNotifications = "Notifications"
	valueMinSeverity   = "MinSeverity"

	// maxPending bounds the notifications waiting for the UI thread. The oldest
	// are dropped first, so a flood of alerts can't grow the queue without limit.
	maxPending = 32
)

// TrayState is the state behind the notification icon. The pipe reader updates it
// and the UI thread reads it to build the context menu and to show the balloons.
// It is safe for concurrent use.
//
// Notifications are off until the user turns them on, because a security sensor
// popping up balloons on a workstation is something the user has to opt in to.
type TrayState struct {
	key string

	mu          sync.Mutex
	connected   bool
	settings    systray.Settings
	status      systray.Status
	pending     []systray.Notification
	enabled     bool
	minSeverity alertsender.Severity
}

// NewTrayState creates the state and restores the persisted choices from the registry
// key. If they can't be read, the defaults apply (notifications off, all severities).
func NewTrayState(key string) *TrayState {
	s := &TrayState{key: key, minSeverity: alertsender.Normal}

	k, err := registry.OpenKey(registry.CURRENT_USER, key, registry.QUERY_VALUE)
	if err != nil {
		return s
	}
	defer k.Close()

	if v, _, err := k.GetIntegerValue(valueNotifications); err == nil {
		s.enabled = v != 0
	}
	// a tampered value must not end up as an out-of-range severity
	if v, _, err := k.GetIntegerValue(valueMinSeverity); err == nil && v <= uint64(alertsender.Critical) {
		s.minSeverity = alertsender.Severity(v)
	}
	return s
}

// SetConnected records whether the pipe to Fibratus is up.
func (s *TrayState) SetConnected(connected bool) {
	s.mu.Lock()
	s.connected = connected
	s.mu.Unlock()
}

// SetSettings stores the presentation options pushed by the sender.
func (s *TrayState) SetSettings(settings systray.Settings) {
	s.mu.Lock()
	s.settings = settings
	s.mu.Unlock()
}

// SetStatus stores the sender status pushed by the sender.
func (s *TrayState) SetStatus(status systray.Status) {
	s.mu.Lock()
	s.status = status
	s.mu.Unlock()
}

// Enqueue queues the notification for the UI thread. It returns false if the notification
// was filtered out, so there is nothing to wake the UI thread for.
func (s *TrayState) Enqueue(n systray.Notification) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.enabled || n.Severity < s.minSeverity {
		return false
	}
	if len(s.pending) >= maxPending {
		s.pending = append(s.pending[:0], s.pending[1:]...)
	}
	s.pending = append(s.pending, n)
	return true
}

// Drain returns the queued notifications along with the settings to show them with.
func (s *TrayState) Drain() ([]systray.Notification, systray.Settings) {
	s.mu.Lock()
	defer s.mu.Unlock()

	pending := s.pending
	s.pending = nil
	return pending, s.settings
}

// Notifications indicates if the balloons are shown.
func (s *TrayState) Notifications() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabled
}

// SetNotifications turns the balloons on or off and persists the choice.
func (s *TrayState) SetNotifications(enabled bool) error {
	s.mu.Lock()
	s.enabled = enabled
	if !enabled {
		s.pending = nil
	}
	s.mu.Unlock()

	var v uint32
	if enabled {
		v = 1
	}
	return s.persist(valueNotifications, v)
}

// MinSeverity returns the lowest severity that is shown in a balloon.
func (s *TrayState) MinSeverity() alertsender.Severity {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.minSeverity
}

// SetMinSeverity sets the lowest severity that is shown in a balloon and persists the choice.
func (s *TrayState) SetMinSeverity(sev alertsender.Severity) error {
	if sev > alertsender.Critical {
		return fmt.Errorf("invalid severity %d", sev)
	}
	s.mu.Lock()
	s.minSeverity = sev
	s.mu.Unlock()

	return s.persist(valueMinSeverity, uint32(sev))
}

func (s *TrayState) persist(name string, v uint32) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, s.key, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetDWordValue(name, v)
}

// StatusLabel is the text of the first menu item.
func (s *TrayState) StatusLabel(now time.Time) string {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.connected {
		return "● Not running"
	}

	var details []string
	if v := s.status.Version; v != "" {
		// dev builds report "dev" instead of a number
		if v[0] >= '0' && v[0] <= '9' {
			v = "v" + v
		}
		details = append(details, v)
	}
	if s.status.StartedAt > 0 {
		details = append(details, "uptime "+formatUptime(now.Sub(time.Unix(s.status.StartedAt, 0))))
	}

	switch len(details) {
	case 0:
		return "● Running"
	case 1:
		return fmt.Sprintf("● Running (%s)", details[0])
	default:
		return fmt.Sprintf("● Running (%s, %s)", details[0], details[1])
	}
}

// ThreatsLabel is the text of the second menu item.
func (s *TrayState) ThreatsLabel() string {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.status.Critical == 0 {
		return fmt.Sprintf("Threats detected: %d", s.status.Threats)
	}
	return fmt.Sprintf("Threats detected: %d (%d critical)", s.status.Threats, s.status.Critical)
}

// formatUptime renders the duration without the leading units that are zero, e.g. 3d 4h 20m
// or 12m 5s. Seconds are only shown below an hour, where they are not noise.
func formatUptime(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	days := int(d / (24 * time.Hour))
	hours := int(d/time.Hour) % 24
	mins := int(d/time.Minute) % 60
	secs := int(d/time.Second) % 60

	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh %dm", days, hours, mins)
	case hours > 0:
		return fmt.Sprintf("%dh %dm", hours, mins)
	case mins > 0:
		return fmt.Sprintf("%dm %ds", mins, secs)
	default:
		return fmt.Sprintf("%ds", secs)
	}
}
