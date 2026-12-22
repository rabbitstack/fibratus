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
	"time"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func compileSequence(t testing.TB, m Model, expr string) *Sequence {
	t.Helper()
	p, err := NewProgram("seq", expr, WithModel(m))
	require.NoError(t, err)
	seq := p.GetSequence()
	require.NotNil(t, seq)
	return seq
}

func TestCompileSequence(t *testing.T) {
	var tests = []struct {
		name    string
		expr    string
		maxSpan time.Duration
		links   []bool
		bound   []bool
		unique  bool
	}{
		{
			"global link",
			`sequence maxspan 5m by evt.desc |evt.pid = 1| |evt.pid = 2|`,
			5 * time.Minute, []bool{true, true}, []bool{false, false}, false,
		},
		{
			"step links",
			`sequence |evt.pid = 1| by evt.desc |evt.pid = 2| by evt.desc`,
			0, []bool{true, true}, []bool{false, false}, false,
		},
		{
			"bound fields with the link",
			`sequence by evt.desc |evt.pid = 1| as e1 |evt.tid = $e1.evt.tid|`,
			0, []bool{true, true}, []bool{false, true}, false,
		},
		{
			"bound fields without the link",
			`sequence maxspan 1h |evt.pid = 1| as e1 |evt.desc = $e1.evt.desc|`,
			time.Hour, []bool{false, false}, []bool{false, true}, true,
		},
		{
			"neither link nor bound fields",
			`sequence |evt.pid = 1| |evt.pid = 2| |evt.pid = 3|`,
			0, []bool{false, false, false}, []bool{false, false, false}, false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			seq := compileSequence(t, newTreeModel(), tt.expr)
			assert.Equal(t, "SEQUENCE", seq.String())
			assert.Equal(t, tt.maxSpan, seq.MaxSpan())
			assert.Equal(t, tt.unique, seq.Unique())
			require.Equal(t, len(tt.links), seq.Len())
			for i := range seq.Len() {
				step := seq.Step(i)
				assert.Equal(t, i, step.Pos())
				assert.Equal(t, tt.links[i], step.HasLink(), "link of step %d", i)
				assert.Equal(t, tt.bound[i], step.HasBound(), "bound fields of step %d", i)
			}
		})
	}
}

func TestCompileSequenceBoundRefs(t *testing.T) {
	seq := compileSequence(t, newTreeModel(), `sequence
	|evt.pid = 1| as e1
	|evt.pid = 2 and evt.desc = $e1.evt.desc| as e2
	|evt.desc = $e1.evt.desc and evt.tid = $e2.evt.tid and evt.cpu != $e2.evt.tid|`)

	// the field referenced twice is read once
	refs := seq.Step(2).bound
	require.Len(t, refs, 2)
	stages := map[string]int{}
	for _, ref := range refs {
		require.NotNil(t, ref.eval)
		stages[ref.key] = ref.stage
	}
	assert.Equal(t, map[string]int{"$e1.evt.desc": 0, "$e2.evt.tid": 1}, stages)
}

func TestCompileSequenceErrors(t *testing.T) {
	var tests = []struct {
		name  string
		model *treeModel
		expr  string
		err   string
	}{
		{
			"unknown alias",
			newTreeModel(),
			`sequence |evt.pid = 1| as e1 |evt.desc = $e3.evt.desc|`,
			"unknown or a later sequence alias $e3",
		},
		{
			"later alias",
			newTreeModel(),
			`sequence |evt.desc = $e2.evt.desc| as e1 |evt.pid = 1| as e2`,
			"unknown or a later sequence alias $e2",
		},
		{
			"duplicate alias",
			newTreeModel(),
			`sequence |evt.pid = 1| as e1 |evt.pid = 2| as e1`,
			"duplicate alias $e1",
		},
		{
			"bare field step",
			newTreeModel(),
			`sequence |evt.pid = 1| |evt.desc|`,
			"evt.desc is not a boolean field",
		},
		{
			"model error",
			&treeModel{err: errors.New("boom")},
			`sequence by evt.desc |evt.pid = 1| |evt.pid = 2|`,
			"boom",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewProgram("seq", tt.expr, WithModel(tt.model))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.err)
		})
	}
}

func TestStepLinkID(t *testing.T) {
	ctx := AcquireCtx()
	defer ctx.Release()

	seq := compileSequence(t, newTreeModel(), `sequence |evt.pid = 1| |evt.pid = 2|`)
	assert.Equal(t, LinkKey{}, seq.Step(0).LinkID(treeEvent(), ctx), "the step without the link has no join key")

	seq = compileSequence(t, newTreeModel(), `sequence by evt.desc |evt.pid = 1| |evt.pid = 2|`)
	assert.Equal(t, linkKeyOf("archrabbit"), seq.Step(0).LinkID(treeEvent(), ctx))

	seq = compileSequence(t, newTreeModel(), `sequence by evt.tid |evt.pid = 1| |evt.pid = 2|`)
	assert.Equal(t, linkKeyOf(uint32(2484)), seq.Step(0).LinkID(treeEvent(), ctx))

	seq = compileSequence(t, newTreeModel(), `sequence by evt.num |evt.pid = 1| |evt.pid = 2|`)
	assert.Equal(t, linkKeyOf(uint64(2)), seq.Step(0).LinkID(treeEvent(), ctx))

	seq = compileSequence(t, newTreeModel(), `sequence by evt.desc, evt.tid |evt.pid = 1| |evt.pid = 2|`)
	e1, e2 := treeEvent(), treeEvent()
	e2.PID = 4 // the link doesn't read the pid
	id := seq.Step(0).LinkID(e1, ctx)
	assert.Equal(t, LinkKey{s: makeLinkID([]any{"archrabbit", uint32(2484)}), kind: linkCompound}, id)
	assert.Equal(t, id, seq.Step(1).LinkID(e2, ctx), "events with the same link fields are joined")
	e2.Tid = 2485
	assert.NotEqual(t, id, seq.Step(1).LinkID(e2, ctx))

	// the link is extracted even if the step expression doesn't match
	m := newTreeModel()
	seq = compileSequence(t, m, `sequence by evt.desc |evt.pid = 1| |evt.pid = 2|`)
	assert.False(t, seq.Step(0).Eval(treeEvent(), ctx))
	assert.Equal(t, linkKeyOf("archrabbit"), seq.Step(0).LinkID(treeEvent(), ctx))
}

func TestStepLinkIDDoesNotAllocate(t *testing.T) {
	ctx := AcquireCtx()
	defer ctx.Release()
	for _, link := range []string{"evt.num", "evt.tid", "evt.desc"} {
		t.Run(link, func(t *testing.T) {
			step := compileSequence(t, newTreeModel(), `sequence by `+link+` |evt.pid = 1| |evt.pid = 2|`).Step(1)
			evt := treeEvent()
			evt.Num = 1 << 40
			assert.Zero(t, testing.AllocsPerRun(100, func() { step.LinkID(evt, ctx) }))
		})
	}
}

func TestStepEvalBound(t *testing.T) {
	seq := compileSequence(t, newTreeModel(), `sequence
	|evt.pid = 1| as e1
	|evt.pid = 2 and evt.desc = $e1.evt.desc and evt.tid != $e1.evt.tid|`)
	step := seq.Step(1)

	first := &event.Event{PID: 1, Tid: 10, Tags: event.Tags{"desc": "archrabbit"}}
	var tests = []struct {
		name    string
		evt     *event.Event
		chain   []*event.Event
		matches bool
	}{
		{"bound fields match", &event.Event{PID: 2, Tid: 11, Tags: event.Tags{"desc": "archrabbit"}}, []*event.Event{first}, true},
		{"bound field differs", &event.Event{PID: 2, Tid: 11, Tags: event.Tags{"desc": "bunny"}}, []*event.Event{first}, false},
		{"negated bound field", &event.Event{PID: 2, Tid: 10, Tags: event.Tags{"desc": "archrabbit"}}, []*event.Event{first}, false},
		{"step expression fails", &event.Event{PID: 3, Tid: 11, Tags: event.Tags{"desc": "archrabbit"}}, []*event.Event{first}, false},
		{"chain without the bound event", &event.Event{PID: 2, Tid: 11, Tags: event.Tags{"desc": "archrabbit"}}, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := AcquireCtx()
			defer ctx.Release()
			assert.Equal(t, tt.matches, step.EvalBound(tt.evt, tt.chain, ctx))
			for _, ref := range step.bound {
				assert.NotContains(t, ctx.Values, ref.key, "the bound values don't outlive the evaluation")
			}
		})
	}
}

func BenchmarkStepLinkID(b *testing.B) {
	for _, tt := range []struct{ name, expr string }{
		{"uint64", `sequence by evt.num |evt.pid = 1| |evt.pid = 2|`},
		{"uint32", `sequence by evt.tid |evt.pid = 1| |evt.pid = 2|`},
		{"string", `sequence by evt.desc |evt.pid = 1| |evt.pid = 2|`},
		{"compound", `sequence by evt.desc, evt.tid |evt.pid = 1| |evt.pid = 2|`},
	} {
		b.Run(tt.name, func(b *testing.B) {
			step, evt := compileSequence(b, newTreeModel(), tt.expr).Step(1), treeEvent()
			evt.Num = 1 << 40
			ctx := AcquireCtx()
			defer ctx.Release()
			b.ReportAllocs()
			for b.Loop() {
				step.LinkID(evt, ctx)
			}
		})
	}
}

func BenchmarkStepEvalBound(b *testing.B) {
	seq := compileSequence(b, newTreeModel(), `sequence
	|evt.pid = 1| as e1
	|evt.pid = 859 and evt.desc = $e1.evt.desc|`)
	step := seq.Step(1)
	evt, chain := treeEvent(), []*event.Event{treeEvent()}
	ctx := AcquireCtx()
	defer ctx.Release()
	b.ReportAllocs()
	for b.Loop() {
		if !step.EvalBound(evt, chain, ctx) {
			b.Fatal("no match")
		}
	}
}

// The conjuncts that don't reference the chain are evaluated once per event,
// and only the rest is evaluated per chain.
func TestStepAcceptsAndEvalChain(t *testing.T) {
	m := newTreeModel()
	seq := compileSequence(t, m, `sequence
	|evt.pid = 1| as e1
	|evt.pid = 2 and evt.desc = $e1.evt.desc and evt.tid != $e1.evt.tid|`)
	step := seq.Step(1)
	require.NotNil(t, step.pre)
	require.NotNil(t, step.rest)

	first := &event.Event{PID: 1, Tid: 10, Tags: event.Tags{"desc": "archrabbit"}}
	ctx := AcquireCtx()
	defer ctx.Release()

	assert.False(t, step.Accepts(&event.Event{PID: 3, Tid: 11, Tags: event.Tags{"desc": "archrabbit"}}, ctx))
	assert.Zero(t, m.calls[fields.EvtDesc], "the bound conjuncts aren't evaluated for the rejected event")

	evt := &event.Event{PID: 2, Tid: 11, Tags: event.Tags{"desc": "archrabbit"}}
	require.True(t, step.Accepts(evt, ctx))
	assert.True(t, step.EvalChain(evt, step.BoundValues([]*event.Event{first}), ctx))
	assert.False(t, step.EvalChain(&event.Event{PID: 2, Tid: 11, Tags: event.Tags{"desc": "bunny"}}, step.BoundValues([]*event.Event{first}), ctx))
}

func TestStepWithoutSplit(t *testing.T) {
	m := newTreeModel()
	// every conjunct references the chain, so there is nothing to evaluate early
	seq := compileSequence(t, m, `sequence
	|evt.pid = 1| as e1
	|evt.desc = $e1.evt.desc and evt.tid != $e1.evt.tid|`)
	step := seq.Step(1)
	assert.Nil(t, step.pre)
	assert.Nil(t, step.rest)

	first := &event.Event{PID: 1, Tid: 10, Tags: event.Tags{"desc": "archrabbit"}}
	ctx := AcquireCtx()
	defer ctx.Release()

	evt := &event.Event{PID: 2, Tid: 11, Tags: event.Tags{"desc": "archrabbit"}}
	assert.True(t, step.Accepts(evt, ctx))
	assert.True(t, step.EvalChain(evt, step.BoundValues([]*event.Event{first}), ctx))
}

func TestStepBoundValues(t *testing.T) {
	seq := compileSequence(t, newTreeModel(), `sequence
	|evt.pid = 1| as e1
	|evt.pid = 2 and evt.desc = $e1.evt.desc and evt.tid != $e1.evt.tid|`)
	step := seq.Step(1)

	first := &event.Event{PID: 1, Tid: 10, Tags: event.Tags{"desc": "archrabbit"}}
	assert.Equal(t, []any{"archrabbit", uint32(10)}, step.BoundValues([]*event.Event{first}))

	// the event the field refers to isn't in the chain, so the field is left out
	vals := step.BoundValues(nil)
	require.Len(t, vals, 2)
	ctx := AcquireCtx()
	defer ctx.Release()
	assert.False(t, step.EvalChain(&event.Event{PID: 2, Tid: 11, Tags: event.Tags{"desc": "archrabbit"}}, vals, ctx))
	assert.Empty(t, ctx.Values)
}
