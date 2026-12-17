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

package filter

import (
	"errors"
	"fmt"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/probehandlers"
	"github.com/rabbitstack/fibratus/pkg/ps"
	"github.com/rabbitstack/fibratus/pkg/rulemodel"
)

var (
	// ErrEventFilteredOut is returned by the event handler to indicate that the event has been
	// filtered out by the CLI filter expression.
	ErrEventFilteredOut = errors.New("event filtered out")

	// ErrSequence signals that the filter expression is a sequence.
	ErrSequence = errors.New("sequences are not allowed in filter expressions")
)

// EvalEventHandler evaluates the filter expression against the event.
type EvalEventHandler struct {
	filter Filter
}

func NewEvalEventHandler(filter Filter) *EvalEventHandler {
	return &EvalEventHandler{filter: filter}
}

// HandleEvent evaluates the CLI filter expression against the event.
// If the expression matches, the event is fan out to downstream consumers.
// On the contrary, ErrEventFilteredOut is returned and the event in rejected.
func (e *EvalEventHandler) HandleEvent(evt *event.Event) error {
	if e.filter != nil && !e.filter.Eval(evt) {
		return ErrEventFilteredOut
	}
	return nil
}

func (EvalEventHandler) ID() probehandlers.ID { return probehandlers.Filter }

// Filter is the main interface for the filter implementors. It is built from
// a single filter expression that is typically supplied in the command line or
// by a filament. Filters are not rules, so sequences are not allowed. Rules are
// evaluated by the rule engine.
type Filter interface {
	// Eval evaluates the event against the filter expression. Returns true
	// if the filter has matched the event, or false otherwise. It is safe to
	// call it from multiple goroutines.
	Eval(evt *event.Event) bool
	// Program returns the compiled filter expression.
	Program() *eval.Program
}

type options struct {
	psnap ps.Snapshotter
}

// Option configures the filter.
type Option func(*options)

// WithPSnapshotter passes a process snapshotter reference to the filter, so the
// processes that aren't attached to the events can be resolved by their pid.
func WithPSnapshotter(psnap ps.Snapshotter) Option {
	return func(o *options) { o.psnap = psnap }
}

// defaultModel creates the evaluators of the fields of the filters that don't
// need the process snapshotter. The model is safe for concurrent use.
var defaultModel = rulemodel.New()

type filter struct {
	prog      *eval.Program
	predicate *eval.Predicate
}

// New parses the filter expression and returns the filter ready for evaluation.
func New(expr string, opts ...Option) (Filter, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	model := defaultModel
	if o.psnap != nil {
		model = rulemodel.New(rulemodel.WithProcessSnapshotter(o.psnap))
	}
	program, err := eval.NewProgram("filter", expr, eval.WithModel(model))
	if err != nil {
		return nil, err
	}
	if program.IsConditionSequence() {
		return nil, ErrSequence
	}
	if len(program.GetFields()) == 0 {
		return nil, errors.New("expected at least one field or operator but zero found")
	}
	return &filter{prog: program, predicate: program.GetPredicate()}, nil
}

// NewFromCLI builds the filter by joining all the command line arguments
// into the filter expression. It returns a nil filter if there are no arguments.
func NewFromCLI(args []string, opts ...Option) (Filter, error) {
	expr := strings.Join(args, " ")
	if expr == "" {
		return nil, nil
	}
	f, err := New(expr, opts...)
	if err != nil {
		return nil, fmt.Errorf("bad filter:\n%v", err)
	}
	return f, nil
}

func (f *filter) Program() *eval.Program { return f.prog }

func (f *filter) Eval(evt *event.Event) bool {
	ctx := eval.AcquireCtx()
	defer ctx.Release()
	return f.predicate.Eval(evt, ctx)
}
