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

package rules

import (
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/compiler/macro"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/rulemodel"
	"github.com/rabbitstack/fibratus/pkg/util/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewRuleAddsBuiltinLogAction(t *testing.T) {
	kill := policy.ActionDefinition{Kill: &policy.KillAction{}}
	custom := policy.ActionDefinition{Log: &policy.LogAction{Level: "warn", Message: "hit"}}

	var tests = []struct {
		name    string
		actions []policy.ActionDefinition
		want    []policy.ActionDefinition
	}{
		{"no actions", nil, []policy.ActionDefinition{{Log: &policy.LogAction{}}}},
		{"declared actions keep their position", []policy.ActionDefinition{kill}, []policy.ActionDefinition{kill, {Log: &policy.LogAction{}}}},
		{"declared log action replaces the default", []policy.ActionDefinition{custom, kill}, []policy.ActionDefinition{custom, kill}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			def := &policy.RuleDef{ID: "x", Name: "x", Condition: "evt.name = 'CreateFile'", Action: tt.actions}
			r, err := NewRule(def, nil, rulemodel.New())
			require.NoError(t, err)
			assert.Equal(t, tt.want, r.Action)
			// the policy definition is not modified, so reloading the rule doesn't stack the defaults
			assert.Equal(t, tt.actions, def.Action)
		})
	}
}

func evalRule(r *Rule, evt *event.Event) ([]*event.Event, bool) {
	ctx := eval.AcquireCtx()
	defer ctx.Release()
	return r.Evaluate(evt, ctx)
}

func TestRuleEvaluatePredicate(t *testing.T) {
	r, err := NewRule(&policy.RuleDef{ID: "x", Name: "x", Condition: "evt.name = 'CreateFile'"}, nil, rulemodel.New())
	require.NoError(t, err)

	assert.IsType(t, &PredicateEvaluator{}, r.evaluator)
	assert.False(t, r.IsSequence())

	evt := makeEvent(event.CreateFile, 1)
	evts, ok := evalRule(r, evt)
	require.True(t, ok)
	assert.Equal(t, []*event.Event{evt}, evts)

	evts, ok = evalRule(r, makeEvent(event.CreateProcess, 1))
	assert.False(t, ok)
	assert.Nil(t, evts)
}

func TestRuleEvaluateSequence(t *testing.T) {
	r, err := NewRule(&policy.RuleDef{
		ID:   "x",
		Name: "x",
		Condition: `sequence maxspan 1s
			|evt.name = 'CreateProcess'|
			|evt.name = 'CreateFile'|`,
	}, nil, rulemodel.New())
	require.NoError(t, err)

	assert.IsType(t, &SequenceEvaluator{}, r.evaluator)
	assert.True(t, r.IsSequence())

	e1 := makeEvent(event.CreateProcess, 1)
	e2 := makeEvent(event.CreateFile, 1, testutil.WithOffset(10*time.Millisecond))

	_, ok := evalRule(r, e1)
	assert.False(t, ok)
	evts, ok := evalRule(r, e2)
	require.True(t, ok)
	// the sequence returns copies of the matched events, ordered by step
	require.Len(t, evts, 2)
	assert.Equal(t, e1.Type, evts[0].Type)
	assert.Equal(t, e2.Type, evts[1].Type)
	assert.Equal(t, e1.Timestamp, evts[0].Timestamp)
	assert.Equal(t, e2.Timestamp, evts[1].Timestamp)
}

func TestRuleGetEventTypes(t *testing.T) {
	var tests = []struct {
		name string
		cond string
		want []event.Type
	}{
		{"single event", "evt.name = 'CreateFile'", []event.Type{event.CreateFile}},
		{"sequence steps", `sequence maxspan 1s |evt.name = 'CreateProcess'| |evt.name = 'Connect'|`, []event.Type{event.CreateProcess, event.Connect}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := NewRule(&policy.RuleDef{ID: "x", Name: "x", Condition: tt.cond}, nil, rulemodel.New())
			require.NoError(t, err)
			assert.ElementsMatch(t, tt.want, r.GetEventTypes())
		})
	}
}

func TestNewRuleProgram(t *testing.T) {
	r, err := NewRule(&policy.RuleDef{ID: "x", Name: "x", Condition: "evt.name = 'CreateFile'"}, nil, rulemodel.New())
	require.NoError(t, err)
	require.NotNil(t, r.Program())
	assert.Same(t, r.prog, r.Program())
}

func TestNewRuleExpandsMacros(t *testing.T) {
	store, err := macro.NewStore(&policy.MacroDef{ID: "create_file", Expression: "evt.name = 'CreateFile'"})
	require.NoError(t, err)

	def := &policy.RuleDef{ID: "x", Name: "x", Condition: "create_file and ps.pid = 7"}
	r, err := NewRule(def, store, rulemodel.New())
	require.NoError(t, err)
	assert.Equal(t, []event.Type{event.CreateFile}, r.GetEventTypes())

	_, ok := evalRule(r, makeEvent(event.CreateFile, 7))
	assert.True(t, ok)
	_, ok = evalRule(r, makeEvent(event.CreateFile, 8))
	assert.False(t, ok)

	// the rule keeps the original condition text
	assert.Equal(t, "create_file and ps.pid = 7", r.Condition)

	// without the store the macro reference can't be resolved
	_, err = NewRule(def, nil, rulemodel.New())
	require.Error(t, err)
}

func TestNewRuleErrors(t *testing.T) {
	var tests = []struct {
		name string
		def  *policy.RuleDef
	}{
		{"syntax error", &policy.RuleDef{ID: "x", Name: "x", Condition: "evt.name = "}},
		{"unknown field", &policy.RuleDef{ID: "x", Name: "x", Condition: "evt.nonexistent = 'a'"}},
		{"unknown output field", &policy.RuleDef{ID: "x", Name: "x", Condition: "evt.name = 'CreateFile'", Output: "%nonexistent.field"}},
		{"invalid sequence", &policy.RuleDef{ID: "x", Name: "x", Condition: `sequence maxspan 1m |evt.name = 'CreateProcess'| as e1 |evt.name = 'CreateFile' and ps.sid = $e2.ps.sid|`}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := NewRule(tt.def, nil, rulemodel.New())
			require.Error(t, err)
			assert.Nil(t, r)
		})
	}
}

func TestNewRuleOutputInterpolation(t *testing.T) {
	def := &policy.RuleDef{ID: "x", Name: "x", Condition: "evt.name = 'CreateFile'", Output: "pid %ps.pid"}
	r, err := NewRule(def, nil, rulemodel.New())
	require.NoError(t, err)
	assert.Equal(t, "pid 5", r.Program().InterpolateFields([]*event.Event{makeEvent(event.CreateFile, 5)}))
}

func TestNewRuleKeepsRuleDef(t *testing.T) {
	def := &policy.RuleDef{ID: "id-1", Name: "rule name", Description: "desc", Version: "1.0.0", Condition: "evt.name = 'CreateFile'"}
	r, err := NewRule(def, nil, rulemodel.New())
	require.NoError(t, err)
	assert.Equal(t, def.ID, r.ID)
	assert.Equal(t, def.Name, r.Name)
	assert.Equal(t, def.Description, r.Description)
	assert.Equal(t, def.Version, r.Version)
	assert.NotSame(t, def, r.RuleDef)
}

func TestWithBuiltinActionsKeepsDefinitionWhenLogDeclared(t *testing.T) {
	def := &policy.RuleDef{Action: []policy.ActionDefinition{{Log: &policy.LogAction{Level: "warn"}}}}
	assert.Same(t, def, withBuiltinActions(def))
}

func TestWithBuiltinActionsDoesNotAliasActions(t *testing.T) {
	actions := make([]policy.ActionDefinition, 1, 4)
	actions[0] = policy.ActionDefinition{Kill: &policy.KillAction{}}
	def := &policy.RuleDef{Action: actions}

	got := withBuiltinActions(def)
	require.Len(t, got.Action, 2)
	assert.Len(t, def.Action, 1)
	// the appended log action must not leak into the spare capacity of the original slice
	assert.Nil(t, actions[:2][1].Log)
}
