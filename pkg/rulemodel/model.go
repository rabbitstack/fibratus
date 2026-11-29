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

package rulemodel

import (
	"fmt"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

// Model is the model of what the rules can see. It creates the evaluators that
// read the fields from the events and the state attached to them, and prepares
// what the evaluators of an expression need to know about the whole expression.
// A model is safe for concurrent use.
type Model struct {
	resolvers *Resolvers
}

// Option configures the model.
type Option func(*Model)

// WithResolvers replaces the resolvers of the expensive values, the signature
// store, the file metadata store and the reverse DNS among them, so a test can
// count the calls or avoid the real stores.
func WithResolvers(r *Resolvers) Option {
	return func(m *Model) { m.resolvers = r }
}

// New creates the model. By default, the expensive values are resolved
// by the stores of the agent.
func New(opts ...Option) *Model {
	m := &Model{resolvers: DefaultResolvers()}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// env is what the evaluators of an expression read from the evaluation
// context besides the event.
type env struct {
	resolvers *Resolvers
	// peOpts selects the PE directories the expression needs. They are derived
	// from the fields and the segments of the expression, and tell the PE
	// resolver what to parse.
	peOpts uint32
}

// envOf returns the environment of the evaluated expression.
func envOf(ctx *eval.EvalCtx) *env {
	if e, ok := ctx.Env.(*env); ok {
		return e
	}
	return &env{resolvers: DefaultResolvers()}
}

// Prepare derives the environment of the expression that references the fields
// and the segments.
func (m *Model) Prepare(flds eval.Fields, segs []eval.Segment) any {
	return &env{resolvers: m.resolvers, peOpts: peOptions(flds, segs)}
}

// GetEvaluator returns the evaluator of the field. The field is the one
// written in the expression, so the evaluators of the fields with an argument
// have it. The evaluator is created for the field and isn't shared. If there
// is no evaluator, eval.ErrNoEvaluator is returned.
func (m *Model) GetEvaluator(f eval.Field) (eval.Evaluator, error) {
	return getEvaluator(f)
}

func getEvaluator(f eval.Field) (eval.Evaluator, error) {
	ev := evaluatorFor(f)
	if ev == nil {
		return nil, fmt.Errorf("%w for the %s field", eval.ErrNoEvaluator, f.Name)
	}
	return ev, nil
}

// hasEvaluator reports whether the field has an evaluator.
func hasEvaluator(f fields.Field) bool {
	_, err := getEvaluator(eval.Field{Name: f, Value: string(f)})
	return err == nil
}

func evaluatorFor(f eval.Field) eval.Evaluator {
	ev := eventEvaluator(f)
	if ev == nil {
		ev = sharedProcessEvaluator(f)
	}
	if ev == nil {
		ev = platformEvaluator(f)
	}
	if ev == nil {
		return nil
	}
	// the field is read only if its source can serve the event
	if src := f.Name.Source(); src != fields.SourceNone && src != fields.SourceEvent {
		if s, ok := ev.(interface{ SetAccessible(func(*event.Event) bool) }); ok {
			s.SetAccessible(func(e *event.Event) bool { return servesEvent(src, e) })
		}
	}
	return ev
}

// always adapts the function that reads a field that always has a value.
func always[T any](get func(*event.Event) T) func(*eval.EvalCtx) (T, bool) {
	return func(ctx *eval.EvalCtx) (T, bool) { return get(ctx.Evt), true }
}

// optional adapts the function that reads a field that may have no value.
func optional[T any](get func(*event.Event) (T, bool)) func(*eval.EvalCtx) (T, bool) {
	return func(ctx *eval.EvalCtx) (T, bool) { return get(ctx.Evt) }
}

// fromParam adapts the plain read of an event parameter, e.g.
//
//	&Int64Evaluator{Field: f.Name, Get: fromParam(params.FD, event.Params.GetInt64ByName)}
//
// is all there is to a field that is a parameter of the event. The value is the
// zero value if the event doesn't have the parameter.
func fromParam[T any](name string, get func(event.Params, string) T) func(*eval.EvalCtx) (T, bool) {
	return always(func(e *event.Event) T { return param(e, name, get) })
}

// processOf tells the process whose state the field reads. A ps.* field is
// read from the process that generated the event, and a ps.parent.* field from
// its parent.
func processOf(f eval.Field) func(*event.Event) *pstypes.PS {
	if strings.HasPrefix(string(f.Name), "ps.parent.") {
		return getParentPs
	}
	return func(e *event.Event) *pstypes.PS { return e.PS }
}

// fromPS adapts the function that reads a property of the process state. The
// field has no value if the process state isn't known.
func fromPS[T any](ps func(*event.Event) *pstypes.PS, get func(*pstypes.PS) T) func(*eval.EvalCtx) (T, bool) {
	return func(ctx *eval.EvalCtx) (T, bool) {
		p := ps(ctx.Evt)
		if p == nil {
			var zero T
			return zero, false
		}
		return get(p), true
	}
}

// The evaluators of the fields that are a plain read of the event parameter.

// stringParam reads the parameter in its string form, whatever its type is.
func stringParam(f eval.Field, name string) eval.Evaluator {
	return &eval.StringEvaluator{Field: f.Name, Get: always(func(e *event.Event) string { return e.GetParamAsString(name) })}
}

func uint32Param(f eval.Field, name string) eval.Evaluator {
	return &eval.Uint32Evaluator{Field: f.Name, Get: fromParam(name, event.Params.GetUint32ByName)}
}

func uint64Param(f eval.Field, name string) eval.Evaluator {
	return &eval.Uint64Evaluator{Field: f.Name, Get: fromParam(name, event.Params.GetUint64ByName)}
}
