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

package probe

import (
	"context"
	"fmt"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/rules"
	log "github.com/sirupsen/logrus"
)

const (
	defaultConsumerChanSize = 50

	// PipelineTimeout is how long the drainer may go without a round before
	// the sink is considered wedged.
	PipelineTimeout = time.Minute

	// panicLogInterval is the shortest time between two logged sink panics.
	// A handler that panics on every event would otherwise flood the log. The
	// pipeline counts every panic it recovers.
	panicLogInterval = 10 * time.Second
)

// EventConsumer defines a probe event consumer that receives and processes
// events asynchronously.
type EventConsumer struct {
	consumer     EventConsumerHandler
	eventCh      chan *event.Event
	eventDropped atomic.Int64
	eventSent    atomic.Uint64
}

// Start runs the consumer loop and handles incoming events.
func (p *EventConsumer) Start(ctx context.Context, wg *sync.WaitGroup) {
	wg.Add(1)
	handle := func(event *event.Event) {
		if err := p.consumer.HandleEvent(event); err != nil {
			log.Warnf("event consumer: %v", err)
		}
	}
	go func() {
		defer wg.Done()

		for {
			select {
			case <-ctx.Done():
				// Deliver what was queued before the shutdown. The count is taken
				// once, so a producer that is still active can't delay the exit.
				for range len(p.eventCh) {
					handle(<-p.eventCh)
				}
				return
			case event := <-p.eventCh:
				handle(event)
			}
		}
	}()
}

// PlatformProbe holds the handler and consumer registrations common to the probes
// of all platforms.
type PlatformProbe struct {
	consumers      []*EventConsumer
	eventHandlers  []EventHandler                       // listen all events
	eventConsumers [event.MaxEvent + 1][]*EventConsumer // listen specific events

	// rs is the rule set applied to the probe. It is nil unless the rule
	// engine runs. The reloads replace it while the trace goroutines read it,
	// so it is swapped atomically.
	rs atomic.Pointer[rules.RuleSet]

	// processKiller carries out the kill rule action
	processKiller *ProcessKiller

	config *config.Config

	supervisor *health.Supervisor

	// lastPanicLog is when onSinkPanic last logged. Only the goroutine that
	// delivers the pipeline events touches it.
	lastPanicLog time.Time
}

// onSinkPanic logs a panic the pipeline recovered from the sink, at most once
// per panicLogInterval. The event is dropped and the pipeline keeps running.
func (p *PlatformProbe) onSinkPanic(evt *event.Event, v any) {
	now := time.Now()
	if now.Sub(p.lastPanicLog) < panicLogInterval {
		return
	}
	p.lastPanicLog = now
	log.Errorf("panic while handling event %s: %v\n%s", evt.Type, v, debug.Stack())
}

// GetRuleSet returns the rule set applied to the probe, or nil if none is.
func (p *PlatformProbe) GetRuleSet() *rules.RuleSet { return p.rs.Load() }

// AddEventConsumer adds a new event consumer to the probe's consumers.
func (p *PlatformProbe) AddEventConsumer(consumer EventConsumerHandler) error {
	chanSize := consumer.ChanSize()
	if chanSize <= 0 {
		chanSize = defaultConsumerChanSize
	}

	pc := &EventConsumer{
		consumer: consumer,
		eventCh:  make(chan *event.Event, chanSize),
	}

	for _, eventType := range consumer.EventTypes() {
		if eventType >= event.MaxEvent {
			return fmt.Errorf("event type (%s) not allowed", eventType)
		}

		if eventType.OnlyState() && !p.config.IsCaptureSet() {
			continue
		}

		p.eventConsumers[eventType] = append(p.eventConsumers[eventType], pc)
	}

	p.consumers = append(p.consumers, pc)

	return nil
}

// AddEventHandler sets a probe event handler for any event type.
func (p *PlatformProbe) AddEventHandler(handler EventHandler) {
	p.eventHandlers = append(p.eventHandlers, handler)
}

// sendEventToHandlers invokes the handlers synchronously in registration order and
// returns the first error.
func (p *PlatformProbe) sendEventToHandlers(event *event.Event) error {
	for _, handler := range p.eventHandlers {
		if err := handler.HandleEvent(event); err != nil {
			return err
		}
	}

	return nil
}

// sendEventToConsumers enqueues a copy of the event to every consumer subscribed
// to its type. The send doesn't block. The event is dropped, and accounted for, if
// the consumer queue is full.
func (p *PlatformProbe) sendEventToConsumers(event *event.Event) error {
	if t := event.Type; int(t) >= len(p.eventConsumers) {
		return fmt.Errorf("invalid event for consumer routing: %s", t)
	}

	for _, pc := range p.eventConsumers[event.Type] {
		// The send value of a select is built even when the default case
		// wins, so a full queue would cost a clone only to drop it. The sink
		// is the only sender, so a queue with room takes the clone.
		if len(pc.eventCh) == cap(pc.eventCh) {
			pc.eventDropped.Add(1)
			continue
		}
		select {
		case pc.eventCh <- event.Clone():
			pc.eventSent.Add(1)
		default:
			pc.eventDropped.Add(1)
		}
	}

	return nil
}

// consumerLoad returns the cumulative number of events the consumers dropped
// and were offered. It feeds the pressure monitor of the pipeline watchdog.
func (p *PlatformProbe) consumerLoad() (dropped, offered uint64) {
	for _, pc := range p.consumers {
		d := uint64(pc.eventDropped.Load())
		dropped += d
		offered += d + pc.eventSent.Load()
	}
	return dropped, offered
}
