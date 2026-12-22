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

package alertsender

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeSender struct {
	mu       sync.Mutex
	alerts   []Alert
	markdown bool
	err      error
	block    chan struct{}
}

func (s *fakeSender) Send(a Alert) error {
	if s.block != nil {
		<-s.block
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alerts = append(s.alerts, a)
	return s.err
}
func (s *fakeSender) Type() Type             { return Noop }
func (s *fakeSender) Shutdown() error        { return nil }
func (s *fakeSender) SupportsMarkdown() bool { return s.markdown }

func (s *fakeSender) sent() []Alert {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Alert(nil), s.alerts...)
}

func TestClientSendAlert(t *testing.T) {
	md := &fakeSender{markdown: true}
	plain := &fakeSender{err: errors.New("smtp")}
	c := NewClient(WithSenders(func() []Sender { return []Sender{plain, md} }))
	c.Start()

	evt := &event.Event{Num: 1, PID: 10}
	c.SendAlert(Alert{Title: "t", Text: "**bold**", Events: []*event.Event{evt}})
	// the caller recycles the event once the alert is sent
	evt.PID = 99
	c.Close()

	// the failing sender doesn't prevent the other one from being notified
	require.Len(t, plain.sent(), 1)
	require.Len(t, md.sent(), 1)
	assert.Equal(t, "bold", plain.sent()[0].Text)
	assert.Equal(t, "**bold**", md.sent()[0].Text)
	// the events are copied
	require.Len(t, md.sent()[0].Events, 1)
	assert.Equal(t, uint32(10), md.sent()[0].Events[0].PID)
	assert.NotSame(t, evt, md.sent()[0].Events[0])

	// the alerts sent after close are dropped
	dropped := alertsDropped.Value()
	c.SendAlert(Alert{Title: "late"})
	assert.Equal(t, dropped+1, alertsDropped.Value())
	assert.Len(t, md.sent(), 1)
	c.Close()
}

func TestClientDropsWhenQueueIsFull(t *testing.T) {
	s := &fakeSender{block: make(chan struct{})}
	c := NewClient(WithQueueSize(1), WithSenders(func() []Sender { return []Sender{s} }))
	c.Start()

	dropped := alertsDropped.Value()
	// the first alert blocks the worker and the second fills the queue
	c.SendAlert(Alert{Title: "1"})
	require.Eventually(t, func() bool { return len(c.queue) == 0 }, time.Second, time.Millisecond)
	c.SendAlert(Alert{Title: "2"})
	c.SendAlert(Alert{Title: "3"})
	assert.Equal(t, dropped+1, alertsDropped.Value())

	close(s.block)
	c.Close()
	// the queued alert is delivered on close
	require.Len(t, s.sent(), 2)
	assert.Equal(t, "2", s.sent()[1].Title)
}

func TestClientWithoutSenders(t *testing.T) {
	c := NewClient(WithSenders(func() []Sender { return nil }))
	c.SendAlert(Alert{Title: "t"})
	assert.Empty(t, c.queue)
}
