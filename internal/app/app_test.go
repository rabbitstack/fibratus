/*
 * Copyright 2021-2026 by Nedim Sabic Sabic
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

package app

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func init() {
	alertsender.Register(alertsender.Noop, func(alertsender.Config) (alertsender.Sender, error) {
		return &fakeSender{unblock: make(chan struct{})}, nil
	})
}

// fakeSender delivers the alerts once unblocked and
// fails when it is used after the shutdown.
type fakeSender struct {
	unblock chan struct{}

	mu       sync.Mutex
	closed   bool
	sent     int
	rejected int
}

func (s *fakeSender) Send(alertsender.Alert) error {
	<-s.unblock
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		s.rejected++
		return errors.New("sender is closed")
	}
	s.sent++
	return nil
}
func (s *fakeSender) Type() alertsender.Type { return alertsender.Noop }
func (s *fakeSender) SupportsMarkdown() bool { return true }
func (s *fakeSender) Shutdown() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

func TestSingleInstance(t *testing.T) {
	first, err := singleInstance()
	require.NoError(t, err)

	_, err = singleInstance()
	require.ErrorIs(t, err, ErrAlreadyRunning)

	// closing the lock lets the next instance start
	require.NoError(t, first.Close())
	second, err := singleInstance()
	require.NoError(t, err)
	require.NoError(t, second.Close())
}

func TestCloseWithoutComponents(t *testing.T) {
	a := &App{}
	require.Empty(t, a.close())
	a.stop()
	a.Wait()
}

func TestCloseDeliversQueuedAlerts(t *testing.T) {
	require.NoError(t, alertsender.LoadAll([]alertsender.Config{{Type: alertsender.Noop}}))
	sender := alertsender.Find(alertsender.Noop).(*fakeSender)

	a := &App{alerts: alertsender.NewClient()}
	a.alerts.Start()
	for range 5 {
		a.alerts.SendAlert(alertsender.Alert{Title: "Suspicious script"})
	}
	// the alerts are still queued when the shutdown starts
	time.AfterFunc(50*time.Millisecond, func() { close(sender.unblock) })
	require.Empty(t, a.close())

	assert.True(t, sender.closed)
	assert.Equal(t, 5, sender.sent)
	assert.Zero(t, sender.rejected)
}
