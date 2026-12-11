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
	flow      health.FlowConfig // zero when the session has no continuous flow
	stopped   atomic.Bool       // ProcessTrace returned while the trace was not terminated
	done      chan struct{}     // closed when the processing goroutine exits
	mu        sync.Mutex        // serializes restart and shutdown

	Trace T

	decoder  *event.ParamDecoder
	pipeline *pipeline.Pipeline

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
func newTrace[T libetw.Trace](t T, id pipeline.SourceID, wid health.WatchdogID, pipeline *pipeline.Pipeline) *Trace[T] {
	tr := &Trace[T]{Trace: t, id: id, pipeline: pipeline, decoder: &event.ParamDecoder{}}
	tr.InitHeartbeat(wid)
	return tr
}

// Run starts the tracing session, opens it for consumption, and requests the state
// capture from the providers.
func (t *Trace[T]) Run() error {
	if err := t.Trace.Start(); err != nil {
		return err
	}
	if err := t.Trace.Open(); err != nil {
		return err
	}
	return t.Trace.CaptureState()
}

// shutdownWait bounds the wait for the processing goroutine to drain the
// records the session still had buffered when it was stopped.
const shutdownWait = 5 * time.Second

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
			err = errors.Join(err, fmt.Errorf("trace [%s] processing did not stop within %s", t.Trace.Name(), shutdownWait))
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

	evt := t.pipeline.Acquire(t.id)
	if evt == nil {
		return pipeline.ErrClosed
	}

	if opts.InitFunc != nil {
		opts.InitFunc(evt)
	} else if err := evt.Parse(rec, t.decoder); err != nil {
		t.pipeline.Release(t.id, evt)
		return err
	}

	if opts.MutateFunc != nil {
		opts.MutateFunc(evt)
	}

	t.pipeline.Publish(t.id, evt)
	return nil
}

// beatInterval is how much event time passes between two beats of a session.
const beatInterval = health.Resolution

// beat records the liveness of the session. It runs for every record, so it
// costs one comparison and touches the atomics once per beatInterval of event
// time. The timestamp is stamped by ETW, not by the provider.
func (t *Trace[T]) beat(ts uint64) {
	ns := filetime.Nanoseconds(ts)
	if ns < t.nextBeat {
		return
	}
	t.nextBeat = ns + beatInterval
	t.Heartbeat()
	t.lastEvent.Observe(ns)
}

// start spawns the goroutine that consumes the session and hands every record
// to fn. The session must be running.
func (t *Trace[T]) start(wg *sync.WaitGroup, fn libetw.EventCallback, errs chan error) {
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
				log.Fatalf("panic in trace processing goroutine: %v\n%s", r, buf[:n])
			}
		}()
		log.Infof("starting trace [%s]", t.Trace.Name())
		t.Trace.Process(func(rec *etw.EventRecord) error {
			t.beat(rec.Header.Timestamp)
			return fn(rec)
		}, errs)
		if !t.IsTerminated() {
			t.stopped.Store(true)
		}
	}()
}

// restart tears the session down, waits for the processing goroutine to exit,
// and brings the session back. A callback wedged in the pipeline never lets the
// goroutine exit. The wait then outlives ctx and the supervisor escalates.
func (t *Trace[T]) restart(ctx context.Context, wg *sync.WaitGroup, fn libetw.EventCallback, errs chan error) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.IsTerminated() {
		return nil
	}

	// the session is usually gone already, so errors are expected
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
	if err := t.Run(); err != nil {
		return err
	}
	t.start(wg, fn, errs)
	return nil
}

// IsHealthy reports a stopped trace, then applies the event-flow rules.
func (t *Trace[T]) IsHealthy(age int64) (health.HealthReason, bool) {
	if t.stopped.Load() {
		return health.ReasonSourceStopped, false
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
