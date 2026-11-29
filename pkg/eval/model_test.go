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
	"errors"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeModel is the model of a few fields, so the engine is tested without the
// fields of any platform. The evaluators are the ones it is told about, by the
// name of the field.
type fakeModel struct {
	evaluators map[fields.Field]func(Field) Evaluator
	env        any
	prepared   Fields
}

func (m *fakeModel) GetEvaluator(f Field) (Evaluator, error) {
	if mk, ok := m.evaluators[f.Name]; ok {
		return mk(f), nil
	}
	return nil, ErrNoEvaluator
}

func (m *fakeModel) Prepare(flds Fields, _ []Segment) any {
	m.prepared = flds
	return m.env
}

func newFakeModel() *fakeModel {
	return &fakeModel{
		evaluators: map[fields.Field]func(Field) Evaluator{
			fields.EvtPID: func(Field) Evaluator {
				return &Uint32Evaluator{Field: fields.EvtPID, Get: func(ctx *EvalCtx) (uint32, bool) {
					return ctx.Evt.PID, ctx.Evt.PID != 0
				}}
			},
			fields.EvtHost: func(Field) Evaluator {
				return &StringEvaluator{Field: fields.EvtHost, Get: func(ctx *EvalCtx) (string, bool) {
					return ctx.Evt.Host, true
				}}
			},
		},
	}
}

func TestProgramRequiresAModel(t *testing.T) {
	_, err := NewProgram("t", `evt.pid = 1`)
	assert.True(t, errors.Is(err, ErrNoModel))
}

func TestProgramEvaluatesTheFieldsOfTheModel(t *testing.T) {
	p, err := NewProgram("t", `evt.pid = 1023 and evt.host = 'kitty'`, WithModel(newFakeModel()))
	require.NoError(t, err)
	pred := p.GetPredicate()
	require.NotNil(t, pred)

	assert.True(t, pred.Eval(&event.Event{PID: 1023, Host: "kitty"}, AcquireEvalCtx()))
	assert.False(t, pred.Eval(&event.Event{PID: 1023, Host: "bunny"}, AcquireEvalCtx()))
	assert.False(t, pred.Eval(&event.Event{PID: 7, Host: "kitty"}, AcquireEvalCtx()))
}

// A field the model has no evaluator for reads as the default value of its type.
func TestProgramReadsTheFieldTheModelDoesNotServeAsTheDefaultValue(t *testing.T) {
	m := newFakeModel()
	delete(m.evaluators, fields.EvtHost)
	p, err := NewProgram("t", `evt.host = ''`, WithModel(m))
	require.NoError(t, err)
	assert.True(t, p.GetPredicate().Eval(&event.Event{Host: "kitty"}, AcquireEvalCtx()))
}

func TestFieldWithoutValueIsNotTheZeroValue(t *testing.T) {
	// the evaluator has no value for the pid 0, so the comparison with the
	// zero value of the type is about the default value, not the value
	m := newFakeModel()
	x := NewExtractor(m, []Field{NewField(fields.EvtPID, "evt.pid", "")})
	f := x.Fields()[0]

	assert.Equal(t, uint32(1023), x.Extract(f, &event.Event{PID: 1023}))
	assert.Nil(t, x.Lookup(f, &event.Event{}))
	assert.Equal(t, DefaultValue(f), x.Extract(f, &event.Event{}))
}

func TestModelPreparesTheEnvironmentOfTheProgram(t *testing.T) {
	m := newFakeModel()
	m.env = "env"
	_, err := NewProgram("t", `evt.pid = 1 and evt.host = 'a'`, WithModel(m))
	require.NoError(t, err)
	assert.Len(t, m.prepared, 2, "the model is told about the fields of the expression")

	// the environment reaches the evaluators through the context
	var seen any
	m.evaluators[fields.EvtPID] = func(Field) Evaluator {
		return &Uint32Evaluator{Field: fields.EvtPID, Get: func(ctx *EvalCtx) (uint32, bool) {
			seen = ctx.Env
			return 1, true
		}}
	}
	p, err := NewProgram("t", `evt.pid = 1`, WithModel(m))
	require.NoError(t, err)
	ctx := AcquireEvalCtx()
	ctx.Env = nil
	p.GetPredicate().Eval(&event.Event{}, ctx)
	assert.Equal(t, "env", seen)
}

func TestSequenceStepsAreEvaluatedWithTheFieldsOfTheModel(t *testing.T) {
	p, err := NewProgram("t", `sequence by evt.host
	|evt.pid = 1| as e1
	|evt.pid = 2 and evt.host = $e1.evt.host|`, WithModel(newFakeModel()))
	require.NoError(t, err)
	seq := p.GetSequence()
	require.NotNil(t, seq)
	require.Equal(t, 2, seq.Len())

	assert.True(t, seq.Step(0).Eval(&event.Event{PID: 1, Host: "kitty"}, AcquireEvalCtx()))
	assert.False(t, seq.Step(0).Eval(&event.Event{PID: 2, Host: "kitty"}, AcquireEvalCtx()))
	assert.True(t, seq.Step(1).HasBound())
	assert.True(t, seq.Step(1).HasLink())
}

func TestFieldEvaluatorGate(t *testing.T) {
	ev := &StringEvaluator{Get: func(*EvalCtx) (string, bool) { return "boom", true }}
	assert.Equal(t, "boom", ev.Eval(&EvalCtx{Evt: &event.Event{}}), "an evaluator built by hand reads whatever Get returns")

	ev.SetAccessible(func(e *event.Event) bool { return e.PID == 1 })
	assert.Nil(t, ev.Eval(&EvalCtx{Evt: &event.Event{PID: 2}}))
	assert.Equal(t, "boom", ev.Eval(&EvalCtx{Evt: &event.Event{PID: 1}}))
}

func TestExtractorCachesTheEvaluatorOfAFieldNobodyConfigured(t *testing.T) {
	m := newFakeModel()
	x := NewExtractor(m, nil)
	f := NewField(fields.EvtPID, "evt.pid", "")
	assert.Equal(t, uint32(7), x.Extract(f, &event.Event{PID: 7}))
	assert.Same(t, x.Evaluator(f), x.Evaluator(f))

	none := Field{Name: "no.such.field", Value: "no.such.field"}
	assert.Nil(t, x.Evaluator(none))
	assert.Equal(t, DefaultValue(none), x.Extract(none, &event.Event{}))
}

func TestExtractAllPutsTheValuesIntoTheContext(t *testing.T) {
	x := NewExtractor(newFakeModel(), []Field{
		NewField(fields.EvtPID, "evt.pid", ""), NewField(fields.EvtHost, "evt.host", ""),
	})
	ctx := &EvalCtx{Values: make(map[string]any)}
	x.ExtractAll(&event.Event{PID: 7, Host: "kitty"}, ctx)
	assert.Equal(t, uint32(7), ctx.Values["evt.pid"])
	assert.Equal(t, "kitty", ctx.Values["evt.host"])
}

func TestForeachOverAFieldThatTheModelServesAsAnIterator(t *testing.T) {
	m := newFakeModel()
	m.evaluators[fields.PsModules] = func(Field) Evaluator {
		return &IteratorEvaluator[string]{
			Iter: Iterated(func(ctx *EvalCtx) []string { return []string{ctx.Evt.Host, "b"} }),
			Self: func(_ *EvalCtx, s string) any { return s },
		}
	}
	p, err := NewProgram("t", `foreach(ps._modules, $m, $m = 'kitty')`, WithModel(m))
	require.NoError(t, err)
	assert.True(t, p.GetPredicate().Eval(&event.Event{Host: "kitty"}, AcquireEvalCtx()))
	assert.False(t, p.GetPredicate().Eval(&event.Event{Host: "bunny"}, AcquireEvalCtx()))
}
