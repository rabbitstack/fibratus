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
	"errors"
	"time"

	libetw "github.com/rabbitstack/fibratus/internal/etw"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/pipeline"
	"github.com/rabbitstack/fibratus/pkg/sys/etw"
)

// Trace is a probe's wrapper around the native ETW trace API with
// an extra state and operations for decoding and publishing events
// to the pipeline.
type Trace[T libetw.Trace] struct {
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
func newTrace[T libetw.Trace](t T, id pipeline.SourceID, pipeline *pipeline.Pipeline) *Trace[T] {
	return &Trace[T]{Trace: t, id: id, pipeline: pipeline, decoder: &event.ParamDecoder{}}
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

// Shutdown flushes, closes, and stops the tracing session. All three operations
// are attempted and their errors are joined.
func (t *Trace[T]) Shutdown() error {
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
