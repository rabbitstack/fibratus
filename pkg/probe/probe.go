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
	"expvar"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/pipeline"
	log "github.com/sirupsen/logrus"
)

const (
	defaultConsumerChanSize = 50

	// pipelineTimeout is how long the drainer may go without a round before
	// the sink is considered wedged.
	pipelineTimeout = time.Minute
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
	go func() {
		defer wg.Done()

		for {
			select {
			case <-ctx.Done():
				return
			case event := <-p.eventCh:
				if err := p.consumer.HandleEvent(event); err != nil {
					log.Warnf("event consumer: %v", err)
				}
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

	config *config.Config

	health  *health.Supervisor
	onFatal func(health.WatchdogID, string)
}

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

// healthOptions configures the pipeline watchdog. Sustained consumer drops
// degrade it. A restart doesn't cure a slow consumer, so it is only reported.
func (p *PlatformProbe) healthOptions() []health.Option {
	return []health.Option{health.WithPressure(health.PressureConfig{Counters: p.consumerLoad})}
}

// SetFatalHandler sets the function called once a watchdog fails for good. A
// source that can't be brought back or a wedged pipeline ends up there. It
// must be set before Start.
func (p *PlatformProbe) SetFatalHandler(fn func(id health.WatchdogID, reason string)) {
	p.onFatal = fn
}

// supervise registers the pipeline watchdog and the sources added by register,
// and starts the supervisor. The pipeline is not restartable. A wedged sink
// leaves the process state untrustworthy, so it fails and is reported.
func (p *PlatformProbe) supervise(ctx context.Context, pl *pipeline.Pipeline, register func(*health.Supervisor) error) error {
	s := health.NewSupervisor(health.Config{Logger: log.StandardLogger(), OnFatal: p.onFatal})
	if err := s.Register(pl, health.Options{Timeout: pipelineTimeout}); err != nil {
		return err
	}
	if register != nil {
		if err := register(s); err != nil {
			return err
		}
	}
	publishHealth(s)
	s.Start(ctx)
	p.health = s
	return nil
}

// stopSupervising stops the supervisor before the sources are shut down, so
// an intentional stop is never mistaken for a wedge.
func (p *PlatformProbe) stopSupervising() {
	if p.health != nil {
		p.health.Stop()
	}
}

var (
	healthOnce       sync.Once
	healthSupervisor atomic.Pointer[health.Supervisor]
)

// publishHealth exposes the watchdog reports of the latest supervisor under
// the health variable.
func publishHealth(s *health.Supervisor) {
	healthSupervisor.Store(s)
	healthOnce.Do(func() {
		expvar.Publish("health", expvar.Func(func() any {
			if s := healthSupervisor.Load(); s != nil {
				return s.Reports()
			}
			return nil
		}))
	})
}
