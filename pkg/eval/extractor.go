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

package eval

import (
	"sync"

	"github.com/rabbitstack/fibratus/pkg/event"
)

// extractor reads the values of the fields of a single expression from events.
//
// Every field is bound to its typed evaluator when the extractor is created,
// so nothing is looked up per event. What is still decided per event is whether
// the source of the field can serve the event at all, because that depends on
// the event itself: its category, the presence of the process state or the
// callstack. A field that has no evaluator, or whose source can't serve the
// event, evaluates to the default value of its type.
type extractor struct {
	// fields are the fields whose values come from the evaluated event, each
	// bound to its evaluator. Bound fields are skipped, since their values
	// originate from the events matched in the preceding sequence steps.
	fields []Field

	// index maps the string form of the field, which is the key of its value
	// in the evaluation context, to the field.
	index map[string]*Field

	// model creates the evaluators of the fields
	model Model

	// env is the environment the model prepared for the expression, which is
	// handed to the evaluators through the context
	env any

	// evaluators are the evaluators of the fields extracted on demand, e.g. the
	// ones of the bound variables, by the field as written in the expression.
	// An evaluator holds no state, so it is shared by all the goroutines.
	evaluators sync.Map
}

// newExtractor creates the extractor for an expression that references
// the given fields and segments. The bound fields (e.g. $e1.ps.pe.imphash)
// only tell which data the expression needs, e.g. which PE directories to
// parse. They are never extracted eagerly from the evaluated event, because
// their values come from the events of the previous sequence steps through
// ExtractField.
func newExtractor(model Model, flds []Field, segs []Segment) *extractor {
	extr := &extractor{model: model, env: model.Prepare(flds, segs)}
	for _, f := range flds {
		f.InitEvaluator(model)
	}
	// x.index = make(map[string]*boundField, len(x.fields))
	// for i := range x.fields {
	// 	x.index[x.fields[i].key] = &x.fields[i]
	// }
	return extr
}

// byKey returns the field whose value is stored under the key in the context,
// or nil if the extractor doesn't extract it, e.g. the bound variables.
func (x *extractor) byKey(key string) *Field {
	return x.index[key]
}

// extractAll puts the values of all the unbound fields from the
// event into the context, so they are available before the evaluation.
func (x *extractor) extractAll(evt *event.Event, ctx *EvalCtx) {
	ctx.Evt = evt
	for i := range x.fields {
		ctx.put(&x.fields[i], x)
	}
}

// Extract returns the value of the field in the event. The value comes from
// the typed evaluator of the field, provided the source of the field can
// serve the event. Otherwise, or if there is no value, the default value for
// the field is returned.
func (x *extractor) Extract(f Field, evt *event.Event) any {
	// the evaluators only read the event of the context, and the
	// context isn't used afterwards, so it doesn't have to be pooled
	ctx := EvalCtx{Evt: evt}
	return x.extract(f, x.evaluator(f), &ctx)
}

// evaluator returns the evaluator of the field, or nil if there is none. It is
// created the first time the field is asked for.
func (x *extractor) evaluator(f Field) Evaluator {
	key := f.String()
	if ev, ok := x.evaluators.Load(key); ok {
		if ev == noEval {
			return nil
		}
		return ev.(Evaluator)
	}
	ev, _ := x.model.GetEvaluator(f)
	if ev == nil {
		x.evaluators.Store(key, noEval)
		return nil
	}
	x.evaluators.Store(key, ev)
	return ev
}

// noEval marks a field that has no evaluator in the cache of the extractor.
var noEval Evaluator = &noEvaluator{}

type noEvaluator struct{}

func (*noEvaluator) Eval(*EvalCtx) any { return nil }

func (x *extractor) extract(f Field, ev Evaluator, ctx *EvalCtx) any {
	ctx.Env = x.env
	if ev != nil {
		if v := ev.Eval(ctx); v != nil {
			return v
		}
	}
	return defaultValue(f)
}

// lookup returns the value of the field in the event, or nil if the field has
// none. In contrast to Extract, it doesn't substitute the default value. The
// caller is only interested in what the evaluator really has.
func (x *extractor) lookup(f Field, evt *event.Event) any {
	ev := x.evaluator(f)
	if ev == nil {
		return nil
	}
	ctx := EvalCtx{Evt: evt, Env: x.env}
	return ev.Eval(&ctx)
}

// Extractor reads the values of the fields from the events the way the programs
// do: the value of the field comes from its evaluator, and the field that has no
// value gets the default value of its type. A program creates one for the fields
// of its expression. This one is for the code that reads the fields without a
// program, e.g. the tests of a model.
type Extractor struct {
	x *extractor
}

// NewExtractor returns the extractor for the fields. The evaluators of the
// fields are created by the model.
func NewExtractor(model Model, flds []Field) *Extractor {
	return &Extractor{newExtractor(model, flds, nil)}
}

// NewExtractorWith returns the extractor that reads the field with the given
// evaluator, no matter what the model says.
func NewExtractorWith(model Model, f Field, ev Evaluator) *Extractor {
	x := newExtractor(model, nil, nil)
	f.InitEvaluator(model)
	x.fields = []Field{f}
	//x.index = map[string]*boundField{x.fields[0].key: &x.fields[0]}
	x.evaluators.Store(f.String(), ev)
	return &Extractor{x}
}

// Extract returns the value of the field, or its default value.
func (e *Extractor) Extract(f Field, evt *event.Event) any { return e.x.Extract(f, evt) }

// ExtractAll puts the values of all the fields into the context.
func (e *Extractor) ExtractAll(evt *event.Event, ctx *EvalCtx) { e.x.extractAll(evt, ctx) }

// Lookup returns the value of the field, or nil if the field has none.
func (e *Extractor) Lookup(f Field, evt *event.Event) any { return e.x.lookup(f, evt) }

// Evaluator returns the evaluator of the field, or nil if there is none.
func (e *Extractor) Evaluator(f Field) Evaluator { return e.x.evaluator(f) }

// Fields returns the fields of the extractor.
func (e *Extractor) Fields() []Field {
	return e.Fields()
}

// Env returns the environment the model prepared for the fields.
func (e *Extractor) Env() any { return e.x.env }

// DefaultValue is the value of the field the event has no value for.
func DefaultValue(f Field) any { return defaultValue(f) }
