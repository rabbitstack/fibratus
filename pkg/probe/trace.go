//go:build windows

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
	"errors"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	libetw "github.com/rabbitstack/fibratus/internal/etw"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/pipeline"
	"github.com/rabbitstack/fibratus/pkg/sys/etw"
	"github.com/rabbitstack/fibratus/pkg/util/filetime"
	log "github.com/sirupsen/logrus"
)

// Trace is a probe's wrapper around the native ETW trace API with
// an extra state and operations for decoding and publishing events
// to the pipeline.
//
// Trace is also the health watchdog of its session. The processing
// goroutine beats on the event time of the records, and the session
// is restarted when it stops or, with continuous flow, goes silent.
type Trace[T libetw.Trace] struct {
	health.Heartbeater

	lastEvent health.MaxStamp   // newest event timestamp of this source (ns)
	nextBeat  int64             // event-time deadline for the next beat. Callback goroutine only.
	events    uint64            // records seen, published on every beat. Callback goroutine only.
	flow      health.FlowConfig // zero when the session has no continuous flow
	stopped   atomic.Bool       // ProcessTrace returned while the trace was not terminated
	done      chan struct{}     // closed when the processing goroutine exits
	mu        sync.Mutex        // serializes restart and shutdown

	loggedLosses uint64    // lost events the log has reported. Statistics goroutine only.
	lastLossLog  time.Time // when the log reported them. Statistics goroutine only.

	stats   *TraceStats          // the probe stats of this session
	process libetw.EventCallback // handles every record of the session

	Trace T

	decoder *event.ParamDecoder

	probe *Probe

	id pipeline.SourceID
}

// TracePublisher turns event records into events and commits them to the
// pipeline.
type TracePublisher interface {
	// Publish builds the event from the record and publishes it. The record
	// is only guaranteed to be valid until the method returns.
	Publish(rec *etw.EventRecord, opts ...PubOption) error
}

// PubOpts customizes how the event is built before publishing.
type PubOpts struct {
	// MutateFunc amends the event after it has been built.
	MutateFunc func(*event.Event)
	// InitFunc builds the event in place of parsing the record.
	InitFunc func(*event.Event)
}

// PubOption sets a publishing option.
type PubOption func(o *PubOpts)

// WithMutateFunc amends the event right before it is published.
func WithMutateFunc(fn func(*event.Event)) PubOption {
	return func(o *PubOpts) {
		o.MutateFunc = fn
	}
}

// WithInitFunc replaces the record parsing with the given event initializer. It is
// used to synthesize events that have no record of their own.
func WithInitFunc(fn func(*event.Event)) PubOption {
	return func(o *PubOpts) {
		o.InitFunc = fn
	}
}

// newTrace wraps the trace, publishing its events to the pipeline as the given source.
//
// Events the session loses are its pressure. Sustained losses mean the
// processing can't keep up and degrade the watchdog. A lost real-time buffer
// may have carried state events, so it degrades the watchdog at once.
func newTrace[T libetw.Trace](t T, id pipeline.SourceID, watchdogID health.WatchdogID, probe *Probe) *Trace[T] {
	trace := &Trace[T]{Trace: t, id: id, probe: probe, decoder: &event.ParamDecoder{}}
	switch id {
	case pipeline.SourceUser:
		trace.stats = &probe.stats.UserSession
	case pipeline.SourceKernel:
		trace.stats = &probe.stats.KernelSession
	}
	trace.process = func(rec *etw.EventRecord) error { return probe.ProcessEvent(rec, trace) }
	trace.InitHeartbeat(watchdogID, health.WithPressure(health.PressureConfig{
		Counters: trace.stats.load,
		Losses:   trace.stats.BuffersLost.Load,
	}))
	return trace
}

// Run starts the tracing session, opens it for consumption, requests the state
// capture from the providers and starts the processing goroutine.
func (t *Trace[T]) Run(wg *sync.WaitGroup, errs chan error) error {
	if err := t.Trace.Start(); err != nil {
		return err
	}
	if err := t.Trace.Open(); err != nil {
		return err
	}
	if err := t.Trace.CaptureState(); err != nil {
		return err
	}

	t.processLoop(wg, errs)

	return nil
}

// shutdownWait bounds the wait for the processing goroutine to drain the
// records the session still had buffered when it was stopped.
const shutdownWait = 5 * time.Second

// errStillProcessing signals a callback that didn't return within shutdownWait.
var errStillProcessing = errors.New("processing did not stop")

// Shutdown marks the trace terminated, then flushes, closes, and stops the
// tracing session. All three operations are attempted and their errors are joined.
// It returns after the processing goroutine has exited, so no record is published
// once the caller closes the pipeline. A callback wedged past shutdownWait is left behind.
func (t *Trace[T]) Shutdown() error {
	t.MarkTerminated()
	t.mu.Lock()
	defer t.mu.Unlock()
	err := t.shutdown()
	if t.done != nil {
		select {
		case <-t.done:
		case <-time.After(shutdownWait):
			err = errors.Join(err, fmt.Errorf("trace [%s] %w within %s", t.Trace.Name(), errStillProcessing, shutdownWait))
		}
	}
	return err
}

func (t *Trace[T]) shutdown() error {
	var errs []error

	if err := t.Trace.Flush(); err != nil {
		errs = append(errs, err)
	}
	time.Sleep(time.Millisecond * 500)
	if err := t.Trace.Close(); err != nil {
		errs = append(errs, err)
	}

	return errors.Join(append(errs, t.Trace.Stop())...)
}

// SourceID returns the identifier of the pipeline source the trace publishes to.
func (t *Trace[T]) SourceID() pipeline.SourceID {
	return t.id
}

// Publish acquires an event from the pipeline pool, builds it from the record, and
// commits it to the pipeline. It returns pipeline.ErrClosed if the pipeline no
// longer accepts events.
func (t *Trace[T]) Publish(rec *etw.EventRecord, options ...PubOption) error {
	var opts PubOpts

	for _, opt := range options {
		opt(&opts)
	}

	evt := t.probe.pipeline.Acquire(t.id)
	if evt == nil {
		return pipeline.ErrClosed
	}

	if opts.InitFunc != nil {
		opts.InitFunc(evt)
	} else if err := evt.Parse(rec, t.decoder); err != nil {
		t.probe.pipeline.Release(t.id, evt)
		return err
	}

	if opts.MutateFunc != nil {
		opts.MutateFunc(evt)
	}

	t.probe.pipeline.Publish(t.id, evt)
	return nil
}

// beatInterval is how much event time passes between two beats of a session.
const beatInterval = health.Resolution

// beat records the liveness of the session. It runs for every record, so it
// costs one comparison and touches the atomics once per beatInterval of event
// time. The timestamp is stamped by ETW, not by the provider.
func (t *Trace[T]) beat(ts uint64) {
	t.events++
	ns := filetime.Nanoseconds(ts)
	if ns < t.nextBeat {
		return
	}
	t.nextBeat = ns + beatInterval
	t.Heartbeat()
	t.lastEvent.Observe(ns)
	t.stats.Events.Store(t.events)
}

// statsLoop mirrors the session statistics into the probe stats until ctx
// is done. The statistics channel outlives session restarts, so it is called
// once and not on every Run.
func (t *Trace[T]) statsLoop(ctx context.Context, wg *sync.WaitGroup) {
	ch := t.Trace.Stats()
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case stats := <-ch:
				t.stats.store(stats)
				t.logLosses(stats)
			}
		}
	}()
}

// lossLogInterval is the least time between two warnings about lost events.
const lossLogInterval = time.Minute

// logLosses warns about the events the session has lost since the last warning,
// at most once per lossLogInterval. The watchdog only reports sustained losses.
func (t *Trace[T]) logLosses(stats libetw.Stats) {
	now := time.Now()
	if stats.EventsLost == t.loggedLosses || now.Sub(t.lastLossLog) < lossLogInterval {
		return
	}
	log.Warnf("trace [%s] lost %d events, %d of %d buffers are free",
		t.Trace.Name(), stats.EventsLost-t.loggedLosses, stats.FreeBuffers, stats.NumberOfBuffers)
	t.loggedLosses, t.lastLossLog = stats.EventsLost, now
}

// processLoop spawns the goroutine that consumes the events and hands every record
// to trace publisher. The session must be running.
func (t *Trace[T]) processLoop(wg *sync.WaitGroup, errs chan error) {
	t.stopped.Store(false)
	t.nextBeat = 0
	done := make(chan struct{})
	t.done = done

	wg.Add(1)
	go func() {
		defer wg.Done()
		defer close(done)
		defer func() {
			if r := recover(); r != nil {
				buf := make([]byte, 1<<20)
				n := runtime.Stack(buf, true)
				log.Fatalf("panic in trace %s processing goroutine: %v\n%s", t.Trace.Name(), r, buf[:n])
			}
		}()

		log.Infof("starting trace [%s]", t.Trace.Name())

		t.Trace.Process(func(rec *etw.EventRecord) error {
			t.beat(rec.Header.Timestamp)
			return t.process(rec)
		}, errs)

		if !t.IsTerminated() {
			t.stopped.Store(true)
		}
	}()
}

// restart tears the session down, waits for the processing goroutine to exit,
// and brings the session back. A callback wedged in the pipeline never lets the
// goroutine exit. The wait then outlives ctx and the supervisor escalates.
func (t *Trace[T]) restart(ctx context.Context, wg *sync.WaitGroup, errs chan error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.IsTerminated() {
		return nil
	}

	if err := t.shutdown(); err != nil {
		if t.stopped.Load() {
			// the session is already gone, so the teardown calls are expected to fail
			log.Debugf("trace [%s] was stopped externally: %v", t.Trace.Name(), err)
		} else {
			log.Warnf("restarting trace [%s]: %v", t.Trace.Name(), err)
		}
	}
	select {
	case <-t.done:
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil || t.IsTerminated() {
		return err
	}

	t.lastEvent.Reset()
	if err := t.Run(wg, errs); err != nil {
		return err
	}
	return nil
}

// IsHealthy reports a stopped trace, then the lost events, then applies
// the event-flow rules.
func (t *Trace[T]) IsHealthy(age int64) (health.HealthReason, bool) {
	if t.stopped.Load() {
		return health.ReasonSourceStopped, false
	}
	if reason, ok := t.Heartbeater.IsHealthy(age); !ok {
		return reason, false
	}
	return t.flow.Check(age, t.lastEvent.Load(), time.Now())
}

// IsTimedout is true at once for a stopped session. A threat actor that stops
// the session must not get the whole heartbeat timeout for free.
func (t *Trace[T]) IsTimedout(lastHeartbeat, timeout, age int64) bool {
	return t.stopped.Load() || t.Heartbeater.IsTimedout(lastHeartbeat, timeout, age)
}

// IsTimeoutEnabled is false for a running session without continuous flow.
// A quiet host is otherwise indistinguishable from a wedged session.
func (t *Trace[T]) IsTimeoutEnabled() bool {
	return t.stopped.Load() || t.flow.NoEventsTimeout > 0
}
