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

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/util/markdown"
	log "github.com/sirupsen/logrus"
)

// defaultQueueSize is the number of alerts that can wait for delivery.
const defaultQueueSize = 1024

var (
	alertsSent    = expvar.NewInt("alertsender.client.alerts.sent")
	alertsDropped = expvar.NewInt("alertsender.client.alerts.dropped")
	alertErrors   = expvar.NewInt("alertsender.client.alert.errors")
)

// Client delivers the alerts through all the registered alert senders. The
// senders talk to the network, so the alerts are queued and sent from a
// dedicated goroutine. The caller is never blocked. When the queue is full,
// the alert is dropped and counted.
type Client struct {
	senders func() []Sender
	queue   chan Alert
	done    chan struct{}
	wg      sync.WaitGroup
	once    sync.Once
}

// ClientOption customizes the alert sender client.
type ClientOption func(*Client)

// WithQueueSize sets the maximum number of alerts waiting for delivery.
func WithQueueSize(size int) ClientOption {
	return func(c *Client) { c.queue = make(chan Alert, size) }
}

// WithSenders sets the function that returns the senders the alerts are sent
// to. By default, these are the senders loaded from the configuration.
func WithSenders(senders func() []Sender) ClientOption {
	return func(c *Client) { c.senders = senders }
}

// NewClient creates the alert sender client. Call Start to begin delivering the alerts.
func NewClient(opts ...ClientOption) *Client {
	c := &Client{
		senders: FindAll,
		queue:   make(chan Alert, defaultQueueSize),
		done:    make(chan struct{}),
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Start starts delivering the queued alerts.
func (c *Client) Start() {
	c.wg.Add(1)
	go c.run()
}

// SendAlert queues the alert for delivery. The events of the alert are
// cloned, since the caller's events are recycled once it returns.
func (c *Client) SendAlert(alert Alert) {
	if len(c.senders()) == 0 {
		return
	}
	select {
	case <-c.done:
		alertsDropped.Add(1)
		return
	default:
	}
	if len(alert.Events) > 0 {
		evts := make([]*event.Event, len(alert.Events))
		for i, evt := range alert.Events {
			evts[i] = evt.Clone()
		}
		alert.Events = evts
	}
	select {
	case c.queue <- alert:
	default:
		alertsDropped.Add(1)
		log.Warnf("alert queue is full. Dropping alert [%s]", alert.Title)
	}
}

// Close delivers the queued alerts and stops the client. The alerts sent
// after Close are dropped.
func (c *Client) Close() {
	c.once.Do(func() { close(c.done) })
	c.wg.Wait()
}

func (c *Client) run() {
	defer c.wg.Done()
	for {
		select {
		case alert := <-c.queue:
			c.send(alert)
		case <-c.done:
			for {
				select {
				case alert := <-c.queue:
					c.send(alert)
				default:
					return
				}
			}
		}
	}
}

// send delivers the alert through each sender. A failing sender doesn't
// prevent the others from being notified.
func (c *Client) send(alert Alert) {
	for _, sender := range c.senders() {
		a := alert
		if !sender.SupportsMarkdown() {
			a.Text = markdown.Strip(a.Text)
		}
		if err := sender.Send(a); err != nil {
			alertErrors.Add(1)
			log.Errorf("unable to send alert [%s] via [%s] sender: %v", alert.Title, sender.Type(), err)
			continue
		}
		alertsSent.Add(1)
	}
}
