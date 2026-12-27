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
	evaluators map[fields.Field]Evaluator
	resolvers  *Resolvers
	prepared   Fields
}

func (m *fakeModel) GetEvaluator(f fields.Field) (Evaluator, error) {
	if e, ok := m.evaluators[f]; ok {
		return e, nil
	}
	return nil, ErrNoEvaluator
}

func (m *fakeModel) GetEvaluatorWithArg(f fields.Field, arg string) (Evaluator, error) {
	if f != fields.EvtArg {
		return nil, nil
	}
	return &StringEvaluator{Field: f, Get: func(ctx *Context) string { return ctx.Evt.GetParamAsString(arg) }}, nil
}

func (m *fakeModel) Prepare(flds Fields, _ Segments) *Resolvers {
	m.prepared = flds
	return m.resolvers
}

func newFakeModel() *fakeModel {
	return &fakeModel{
		evaluators: map[fields.Field]Evaluator{
			fields.EvtPID: &Uint32Evaluator{Field: fields.EvtPID, Get: func(ctx *Context) uint32 {
				return ctx.Evt.PID
			}},
			fields.EvtDesc: &StringEvaluator{Field: fields.EvtDesc, Get: func(ctx *Context) string {
				return ctx.Evt.Tags["desc"]
			}},
		},
	}
}

func TestProgramRequiresAModel(t *testing.T) {
	_, err := NewProgram("t", `evt.pid = 1`)
	assert.True(t, errors.Is(err, ErrNoModel))
}

func TestProgramEvaluatesTheFieldsOfTheModel(t *testing.T) {
	p, err := NewProgram("t", `evt.pid = 1023 and evt.desc = 'rabbit'`, WithModel(newFakeModel()))
	require.NoError(t, err)
	pred := p.GetPredicate()
	require.NotNil(t, pred)

	assert.True(t, pred.Eval(&event.Event{PID: 1023, Tags: event.Tags{"desc": "rabbit"}}, AcquireCtx()))
	assert.False(t, pred.Eval(&event.Event{PID: 1023, Tags: event.Tags{"desc": "bunny"}}, AcquireCtx()))
	assert.False(t, pred.Eval(&event.Event{PID: 7, Tags: event.Tags{"desc": "kitty"}}, AcquireCtx()))
}

func TestProgramReadsTheFieldTheModelDoesNotServe(t *testing.T) {
	m := newFakeModel()
	delete(m.evaluators, fields.EvtDesc)
	p, err := NewProgram("t", `evt.desc = ''`, WithModel(m))
	require.NoError(t, err)
	assert.True(t, p.GetPredicate().Eval(&event.Event{Tags: event.Tags{"desc": "rabbit"}}, AcquireCtx()))
}

func TestModelPreparesResolversOfTheProgram(t *testing.T) {
	m := newFakeModel()
	_, err := NewProgram("t", `evt.pid = 1 and evt.desc = 'a'`, WithModel(m))
	require.NoError(t, err)
	assert.Len(t, m.prepared, 2, "the model is told about the fields of the expression")

	// the resolvers of the model reach the evaluators through the context
	var seen *Resolvers
	m.resolvers = &Resolvers{}
	m.evaluators[fields.EvtPID] = &Uint32Evaluator{Field: fields.EvtPID, Get: func(ctx *Context) uint32 {
		seen = ctx.Resolvers
		return 1
	}}
	p, err := NewProgram("t", `evt.pid = 1`, WithModel(m))
	require.NoError(t, err)
	assert.True(t, p.GetPredicate().Eval(&event.Event{}, AcquireCtx()))
	assert.Same(t, m.resolvers, seen)
}

func TestSequenceStepsAreEvaluatedWithTheFieldsOfTheModel(t *testing.T) {
	p, err := NewProgram("t", `sequence by evt.desc
	|evt.pid = 1| as e1
	|evt.pid = 2 and evt.desc = $e1.evt.desc|`, WithModel(newFakeModel()))
	require.NoError(t, err)
	seq := p.GetSequence()
	require.NotNil(t, seq)
	require.Equal(t, 2, seq.Len())

	assert.True(t, seq.Step(0).Eval(&event.Event{PID: 1, Tags: event.Tags{"desc": "rabbit"}}, AcquireCtx()))
	assert.False(t, seq.Step(0).Eval(&event.Event{PID: 2, Tags: event.Tags{"desc": "rabbit"}}, AcquireCtx()))
	assert.True(t, seq.Step(1).HasBound())
	assert.True(t, seq.Step(1).HasLink())
}

func TestFieldEvaluatorGate(t *testing.T) {
	ev := &StringEvaluator{Get: func(*Context) string { return "boom" }}
	assert.Equal(t, "boom", ev.Eval(&Context{Evt: &event.Event{}}), "an evaluator built by hand reads whatever Get returns")

	ev.SetAccessible(func(e *event.Event) bool { return e.PID == 1 })
	assert.Equal(t, "", ev.Eval(&Context{Evt: &event.Event{PID: 2}}), "the field that isn't accessible has the default value")
	assert.Equal(t, "boom", ev.Eval(&Context{Evt: &event.Event{PID: 1}}))
}

func TestForeachOverAFieldThatTheModelServesAsAnIterator(t *testing.T) {
	m := newFakeModel()
	m.evaluators[fields.PsModules] = &IteratorEvaluator[string]{
		Iter: Iterated(func(ctx *Context) []string { return []string{ctx.Evt.Tags["desc"], "b"} }),
		Self: func(_ *Context, s string) any { return s },
	}
	p, err := NewProgram("t", `foreach(ps._modules, $m, $m = 'kitty')`, WithModel(m))
	require.NoError(t, err)
	assert.True(t, p.GetPredicate().Eval(&event.Event{Tags: event.Tags{"desc": "kitty"}}, AcquireCtx()))
	assert.False(t, p.GetPredicate().Eval(&event.Event{Tags: event.Tags{"desc": "bunny"}}, AcquireCtx()))
}
