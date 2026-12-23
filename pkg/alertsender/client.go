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
	"expvar"
	"sync"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/util/markdown"
	log "github.com/sirupsen/logrus"
)

const (
	// defaultQueueSize is the number of alerts that can wait for a sender.
	defaultQueueSize = 1024

	// defaultDrainTimeout bounds the delivery of the queued alerts on close.
	defaultDrainTimeout = 5 * time.Second
)

var (
	alertsSent    = expvar.NewInt("alertsender.client.alerts.sent")
	alertsDropped = expvar.NewInt("alertsender.client.alerts.dropped")
	alertErrors   = expvar.NewInt("alertsender.client.alert.errors")
)

// Client delivers the alerts through all the registered alert senders. The
// senders talk to the network, so each of them has its own queue and goroutine.
// The caller is never blocked, and a sender that stalls doesn't delay the others.
// When the queue of the sender is full, the alert is dropped and counted.
type Client struct {
	senders      func() []Sender
	queueSize    int
	drainTimeout time.Duration
	workers      []worker
	done         chan struct{}
	deadline     time.Time // set before done is closed
	wg           sync.WaitGroup
	once         sync.Once
}

// worker holds the alerts waiting for a single sender.
type worker struct {
	sender Sender
	queue  chan Alert
}

// ClientOption customizes the alert sender client.
type ClientOption func(*Client)

// WithQueueSize sets the maximum number of alerts waiting for each sender.
func WithQueueSize(size int) ClientOption {
	return func(c *Client) { c.queueSize = size }
}

// WithSenders sets the function that returns the senders the alerts are sent
// to. By default, these are the senders loaded from the configuration.
func WithSenders(senders func() []Sender) ClientOption {
	return func(c *Client) { c.senders = senders }
}

// NewClient creates the alert sender client. Call Start to begin delivering the alerts.
func NewClient(opts ...ClientOption) *Client {
	c := &Client{
		senders:      FindAll,
		queueSize:    defaultQueueSize,
		drainTimeout: defaultDrainTimeout,
		done:         make(chan struct{}),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Start starts delivering the alerts. Call it once the
// senders are loaded and before the first alert is sent.
func (c *Client) Start() {
	for _, s := range c.senders() {
		w := worker{sender: s, queue: make(chan Alert, c.queueSize)}
		c.workers = append(c.workers, w)
		c.wg.Go(func() { c.run(w) })
	}
}

// SendAlert queues the alert for delivery. The events of the alert are
// cloned, since the caller's events are recycled once it returns.
func (c *Client) SendAlert(alert Alert) {
	if len(c.workers) == 0 {
		return
	}
	if c.isClosed() {
		alertsDropped.Add(1)
		return
	}
	if len(alert.Events) > 0 {
		evts := make([]*event.Event, len(alert.Events))
		for i, evt := range alert.Events {
			evts[i] = evt.Clone()
		}
		alert.Events = evts
	}
	for _, w := range c.workers {
		select {
		case w.queue <- alert:
		default:
			alertsDropped.Add(1)
			log.Warnf("alert queue of [%s] sender is full. Dropping alert [%s]", w.sender.Type(), alert.Title)
		}
	}
}

// Close delivers the queued alerts and stops the client. The alerts sent after
// Close, and those that can't be delivered within the drain timeout are dropped.
func (c *Client) Close() {
	c.once.Do(func() {
		c.deadline = time.Now().Add(c.drainTimeout)
		close(c.done)
	})
	stopped := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(c.drainTimeout):
		log.Warnf("alerts are still being sent after %s. Not waiting for the delivery", c.drainTimeout)
	}
}

func (c *Client) isClosed() bool {
	select {
	case <-c.done:
		return true
	default:
		return false
	}
}

func (c *Client) run(w worker) {
	for !c.isClosed() {
		select {
		case alert := <-w.queue:
			w.send(alert)
		case <-c.done:
		}
	}
	c.drain(w)
}

// drain delivers the alerts left in the queue when the client is closed.
func (c *Client) drain(w worker) {
	for len(w.queue) > 0 {
		if time.Now().After(c.deadline) {
			alertsDropped.Add(int64(len(w.queue)))
			log.Warnf("dropping %d queued alert(s) of [%s] sender", len(w.queue), w.sender.Type())
			return
		}
		w.send(<-w.queue)
	}
}

func (w worker) send(alert Alert) {
	if !w.sender.SupportsMarkdown() {
		alert.Text = markdown.Strip(alert.Text)
	}
	if err := w.sender.Send(alert); err != nil {
		alertErrors.Add(1)
		log.Errorf("unable to send alert [%s] via [%s] sender: %v", alert.Title, w.sender.Type(), err)
		return
	}
	alertsSent.Add(1)
}
