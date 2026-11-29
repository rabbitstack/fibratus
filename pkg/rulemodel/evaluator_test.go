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
	"github.com/rabbitstack/fibratus/pkg/eval"
	"reflect"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// extractorWith returns the extractor for the field whose value is read by the
// given evaluator in place of the one of the field.
func extractorWith(f eval.Field, ev eval.Evaluator) *eval.Extractor {
	return eval.NewExtractorWith(New(), f, ev)
}

// fieldOf returns the field the evaluator of a field reads.
func fieldOf(ev eval.Evaluator) fields.Field {
	return fields.Field(reflect.ValueOf(ev).Elem().FieldByName("Field").String())
}

func TestEvaluatorEval(t *testing.T) {
	ev := &eval.Uint32Evaluator{
		Field: "evt.test.pid",
		Get: optional(func(e *event.Event) (uint32, bool) {
			return e.PID, e.PID != 0
		}),
	}
	var _ eval.Evaluator = ev

	assert.Equal(t, uint32(1023), ev.Eval(&eval.EvalCtx{Evt: &event.Event{PID: 1023}}))
	// no value is nil, and not the zero value of the type
	assert.Nil(t, ev.Eval(&eval.EvalCtx{Evt: &event.Event{}}))

	assert.Equal(t, fields.Field("evt.test.pid"), fieldOf(ev))

	// a value that is the zero value of the type is still a value
	host := &eval.StringEvaluator{Get: always(func(e *event.Event) string { return e.Host })}
	v := host.Eval(&eval.EvalCtx{Evt: &event.Event{}})
	assert.NotNil(t, v)
	assert.Equal(t, "", v)
}

func TestGetEvaluator(t *testing.T) {
	ev, err := New().GetEvaluator(eval.Field{Name: fields.EvtPID, Value: "evt.pid"})
	require.NoError(t, err)
	assert.Equal(t, fields.EvtPID, fieldOf(ev))
	assert.IsType(t, &eval.Uint32Evaluator{}, ev)
	assert.Equal(t, uint32(1023), ev.Eval(&eval.EvalCtx{Evt: &event.Event{PID: 1023}}))

	_, err = New().GetEvaluator(eval.Field{Name: "evt.test.unknown", Value: "evt.test.unknown"})
	assert.ErrorIs(t, err, eval.ErrNoEvaluator)
	assert.False(t, hasEvaluator("evt.test.unknown"))
}

func TestGetEvaluatorBindsTheArgument(t *testing.T) {
	str := func(name, v string) event.Param { return event.NewParam(name, params.String, params.Str(v)) }
	evt := &event.Event{Params: event.ParamsOf(str("cmdline", "a"), str("other", "b"))}

	// the evaluators of the same field with a different argument read different parameters
	a, err := New().GetEvaluator(eval.NewField(fields.EvtArg, "evt.arg", "cmdline"))
	require.NoError(t, err)
	b, err := New().GetEvaluator(eval.NewField(fields.EvtArg, "evt.arg", "other"))
	require.NoError(t, err)
	assert.Equal(t, "a", a.Eval(&eval.EvalCtx{Evt: evt}))
	assert.Equal(t, "b", b.Eval(&eval.EvalCtx{Evt: evt}))

	// no such parameter, no value
	none, err := New().GetEvaluator(eval.NewField(fields.EvtArg, "evt.arg", "none"))
	require.NoError(t, err)
	assert.Nil(t, none.Eval(&eval.EvalCtx{Evt: evt}))
}

func TestExtractorUsesTypedEvaluator(t *testing.T) {
	f := eval.Field{Name: "evt.test.typed", Value: "evt.test.typed"}
	x := extractorWith(f, &eval.Uint32Evaluator{Field: f.Name, Get: optional(func(e *event.Event) (uint32, bool) {
		if e.Host != "kitty" {
			return 0, false
		}
		return e.PID, true
	})})

	// the value comes from the typed evaluator with its own type
	v := x.Extract(f, &event.Event{PID: 1023, Host: "kitty"})
	assert.Equal(t, uint32(1023), v)

	// no value means the default value of the field, as for every field
	v = x.Extract(f, &event.Event{PID: 1023, Host: "other"})
	assert.Equal(t, eval.DefaultValue(f), v)

	// and the values reach the valuer through the context
	ctx := &eval.EvalCtx{Values: make(map[string]any)}
	x.ExtractAll(&event.Event{PID: 7, Host: "kitty"}, ctx)
	assert.Equal(t, uint32(7), ctx.Values["evt.test.typed"])
}

func TestExtractorCachesTheEvaluatorOfTheField(t *testing.T) {
	x := eval.NewExtractor(New(), nil)
	f := eval.NewField(fields.EvtPID, "evt.pid", "")
	assert.Equal(t, uint32(7), x.Extract(f, &event.Event{PID: 7}))
	assert.Same(t, x.Evaluator(f), x.Evaluator(f))

	// a field nobody reads has no evaluator, and the extractor remembers that
	none := eval.Field{Name: "evt.test.unknown", Value: "evt.test.unknown"}
	assert.Nil(t, x.Evaluator(none))
	assert.Nil(t, x.Evaluator(none))
	assert.Equal(t, eval.DefaultValue(none), x.Extract(none, &event.Event{}))
}

// TestEvaluatorsAreConsistent checks every field of the platform that has an
// evaluator: it reads the field it is created for.
func TestEvaluatorsAreConsistent(t *testing.T) {
	for _, def := range fields.Get() {
		t.Run(string(def.Field), func(t *testing.T) {
			f := eval.NewField(def.Field, string(def.Field), "")
			if def.Argument != nil && !def.Argument.Optional {
				f = eval.NewField(def.Field, string(def.Field), "1")
			}
			ev, err := New().GetEvaluator(f)
			if err != nil {
				assert.True(t, unserved[def.Field], "%s has no evaluator", def.Field)
				return
			}
			assert.Equal(t, def.Field, fieldOf(ev))
			assert.NotEqual(t, fields.SourceNone, def.Field.Source())
		})
	}
}

func TestInterpolationLookupReadsTheEvaluator(t *testing.T) {
	str := func(name, v string) event.Param { return event.NewParam(name, params.String, params.Str(v)) }
	evt := &event.Event{Params: event.ParamsOf(str("cmdline", "run"))}

	x := eval.NewExtractor(New(), nil)
	assert.Equal(t, "run", x.Lookup(eval.NewField(fields.EvtArg, "evt.arg", "cmdline"), evt))
	// nothing is substituted for a missing value, unlike in the extraction
	assert.Nil(t, x.Lookup(eval.NewField(fields.EvtArg, "evt.arg", "none"), evt))
}

func TestFieldEvaluatorDoesNotReadAFieldTheSourceCannotServe(t *testing.T) {
	// a field evaluator that GetEvaluator hands out reads its field only
	// if the source of the field serves the event
	ev, err := New().GetEvaluator(eval.NewField(fields.FileName, string(fields.FileName), ""))
	require.NoError(t, err)
	fe := ev.(*eval.StringEvaluator)
	fe.Get = always(func(*event.Event) string { return "boom" })
	assert.Nil(t, ev.Eval(&eval.EvalCtx{Evt: &event.Event{}}))

	// the one that is built by hand reads whatever Get returns
	hand := &eval.StringEvaluator{Field: fields.FileName, Get: fe.Get}
	assert.Equal(t, "boom", hand.Eval(&eval.EvalCtx{Evt: &event.Event{}}))
}
