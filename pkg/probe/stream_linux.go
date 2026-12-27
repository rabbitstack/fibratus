//go:build linux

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
	"time"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/health"
	log "github.com/sirupsen/logrus"
)

const (
	// streamTimeout is how long the reader may go without a sign of life before it is
	// replaced. It gives one every 100 ms, even if there is nothing to read.
	streamTimeout = time.Minute
	// streamDelay bounds the age of the newest record. If it is older, the reader
	// is behind the programs.
	streamDelay = 30 * time.Second
	// beatInterval is how much event time passes between two beats of a busy reader.
	beatInterval = health.Resolution
)

// eventStream delivers the records of the eBPF programs to the probe.
//
// It is also the health watchdog of the ring buffer. The reader beats on the time of
// the records, and whenever it has read all of them. This tells a quiet host from a
// reader that is stuck, which is then replaced. The records the programs couldn't get
// rid of are the pressure of the stream.
type eventStream struct {
	health.Heartbeater

	ring    *ebpf.RingBuffer
	handler ebpf.EventRecordHandler
	clock   *ebpf.Clock
	stats   *StreamStats

	flow     health.FlowConfig
	newest   health.MaxStamp    // the records have been read up to this time since boot
	nextBeat uint64             // event-time deadline for the next beat. Reader goroutine only.
	records  uint64             // records read, published on every beat. Reader goroutine only.
	decoder  event.ParamDecoder // Reader goroutine only.
}

// newEventStream creates the stream that reads the ring buffer with the given name.
// The errors of the reader and of the handler are sent to errs.
//
// Losing records for a while is what a flood of events leads to. If it goes on, the
// sensor can't keep up. The loss of a record the process state depends on degrades the
// stream at once.
func newEventStream(name string, handler ebpf.EventRecordHandler, clock *ebpf.Clock, stats *StreamStats, errs chan<- error) *eventStream {
	s := &eventStream{
		handler: handler,
		clock:   clock,
		stats:   stats,
		flow:    health.FlowConfig{EventDelayTimeout: streamDelay},
	}
	s.ring = &ebpf.RingBuffer{
		Name: name,
		RingBufferOptions: ebpf.RingBufferOptions{
			RecordHandler:     s.handle,
			IdleHandler:       s.idle,
			ErrChan:           errs,
			SkipReaderStartup: true,
		},
	}
	s.InitHeartbeat(health.EventStream, health.WithPressure(health.PressureConfig{
		Counters: stats.load,
		Losses:   stats.StateLost.Load,
	}))
	return s
}

// Start launches the reader. The records that have gathered in the ring buffer come
// first.
func (s *eventStream) Start() error { return s.ring.Start() }

// handle passes the record on. It runs for every record, so it only touches the
// atomics once per beatInterval of event time.
func (s *eventStream) handle(rec *ebpf.EventRecord) error {
	s.records++
	if ts := rec.Header.Timestamp; ts >= s.nextBeat {
		s.beat(ts)
	}
	return s.handler(rec)
}

// parse populates the event from the record. Only the handler may call it, because the
// decoder belongs to the reader.
func (s *eventStream) parse(evt *event.Event, rec *ebpf.EventRecord) error {
	return evt.Parse(rec, &s.decoder, s.clock)
}

// idle is called by the reader when there are no more records.
func (s *eventStream) idle() { s.beat(s.clock.Estimate()) }

// beat records that the reader is alive, and has read everything up to the given time.
func (s *eventStream) beat(ts uint64) {
	s.nextBeat = ts + uint64(beatInterval)
	s.Heartbeat()
	s.newest.Observe(int64(ts))
	s.stats.Events.Store(s.records)
}

// IsHealthy reports the lost records, and a reader that is behind the programs.
func (s *eventStream) IsHealthy(age int64) (health.HealthReason, bool) {
	if reason, ok := s.Heartbeater.IsHealthy(age); !ok {
		return reason, false
	}
	return s.flow.Check(age, s.newest.Load(), time.Unix(0, int64(s.clock.Now())))
}

// restart replaces the reader. The programs stay attached, so their records gather in
// the ring buffer in the meantime. If the handler never returns, the new reader can't
// be started and the supervisor escalates.
func (s *eventStream) restart(context.Context) error {
	if s.IsTerminated() {
		return nil
	}
	if err := s.ring.Stop(); err != nil {
		log.Warnf("stopping the event stream: %v", err)
	}
	return s.ring.Start()
}
