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
	"testing"

	"github.com/google/uuid"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/compiler/macro"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/util/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type progModel struct {
	evaluators map[fields.Field]Evaluator
	resolvers  *Resolvers
	prepared   Fields
}

func (m *progModel) GetEvaluator(f fields.Field) (Evaluator, error) {
	if e, ok := m.evaluators[f]; ok {
		return e, nil
	}
	return nil, ErrNoEvaluator
}

func (m *progModel) GetEvaluatorWithArg(f fields.Field, arg string) (Evaluator, error) {
	if f != fields.EvtArg {
		return nil, nil
	}
	return &StringEvaluator{Field: f, Get: func(ctx *Context) string {
		return ctx.Evt.GetParamAsString(arg)
	}}, nil
}

func (m *progModel) Prepare(flds Fields, _ Segments) *Resolvers {
	m.prepared = flds
	return m.resolvers
}

func newProgModel() *progModel {
	return &progModel{
		evaluators: map[fields.Field]Evaluator{
			fields.EvtPID: &Uint32Evaluator{Field: fields.EvtPID, Get: func(ctx *Context) uint32 {
				return ctx.Evt.PID
			}},
			fields.PsName: &StringEvaluator{Field: fields.PsName, Get: func(ctx *Context) string {
				if ctx.Evt.PS == nil {
					return ""
				}
				return ctx.Evt.PS.Name
			}},
			fields.PsSID: &StringEvaluator{Field: fields.PsSID, Get: func(ctx *Context) string {
				if ctx.Evt.PS == nil {
					return ""
				}
				return ctx.Evt.PS.SID
			}},
			fields.ThreadStartAddressModule: &StringEvaluator{Field: fields.ThreadStartAddressModule, Get: func(ctx *Context) string {
				return ctx.Evt.GetParamAsString(params.StartAddressModule)
			}},
			fields.PsUUID: &Uint64Evaluator{Field: fields.PsUUID, Get: func(ctx *Context) uint64 {
				return ctx.Evt.PS.UUID()
			}},
			fields.FilePath: &StringEvaluator{Field: fields.FilePath, Get: func(ctx *Context) string {
				if path := ctx.Evt.GetMetaAsString(params.FilePath); path != "" {
					return path
				}
				return ctx.Evt.GetParamAsString(params.FilePath)
			}},
			fields.FileObject: &Uint64Evaluator{Field: fields.FileObject, Get: func(ctx *Context) uint64 {
				return ctx.Evt.Params.GetUint64(0)
			}},
			fields.EvtName: &StringEvaluator{Field: fields.EvtName, Get: func(ctx *Context) string {
				return ctx.Evt.Name()
			}},
		},
	}
}

func TestWalkSequenceExpr(t *testing.T) {
	var tests = []struct {
		expression string
		assertions func(*testing.T, *Program)
	}{
		{`sequence 
	maxspan 2s
	by ps.uuid
	|evt.name = 'CreateProcess'|
	|evt.name = 'CreateFile'|`, func(tt *testing.T, prog *Program) {
			assert.Len(t, prog.GetFields(), 2)
		}},
		{`sequence 
	maxspan 2s
	by ps.uuid, file.object
	|evt.name = 'CreateProcess' and ps.name = 'explorer.exe'|
	|evt.name = 'CreateFile'|`, func(tt *testing.T, prog *Program) {
			assert.Len(t, prog.GetFields(), 4)
		}},
		{`sequence 
	maxspan 2s
	|evt.name = 'CreateProcess'| by ps.exe
	|evt.name = 'CreateFile'| by file.path`, func(tt *testing.T, prog *Program) {
			assert.Len(t, prog.GetFields(), 3)
		}},
	}

	for _, tt := range tests {
		t.Run(tt.expression, func(t *testing.T) {
			prog, err := NewProgram(uuid.New().String(), tt.expression, WithModel(newProgModel()))
			require.NoError(t, err)
			tt.assertions(t, prog)
		})
	}
}

func fieldNames(prog *Program) []string {
	names := make([]string, 0)
	for _, f := range prog.GetFields() {
		names = append(names, f.String())
	}
	return names
}

func TestProgramEval(t *testing.T) {
	var tests = []struct {
		name     string
		expr     string
		evt      *event.Event
		expected bool
	}{
		{
			"match",
			"evt.name = 'CreateProcess' and ps.name = 'cmd.exe'",
			testutil.MakeEvent(event.CreateProcess, testutil.WithPS(testutil.MakePS(1, "cmd.exe"))),
			true,
		},
		{
			"process name mismatch",
			"evt.name = 'CreateProcess' and ps.name = 'cmd.exe'",
			testutil.MakeEvent(event.CreateProcess, testutil.WithPS(testutil.MakePS(1, "pwsh.exe"))),
			false,
		},
		{
			"event name mismatch",
			"evt.name = 'CreateProcess' and ps.name = 'cmd.exe'",
			testutil.MakeEvent(event.CreateFile, testutil.WithPS(testutil.MakePS(1, "cmd.exe"))),
			false,
		},
		{
			"list operand",
			"evt.name = 'CreateProcess' and ps.name in ('cmd.exe', 'pwsh.exe')",
			testutil.MakeEvent(event.CreateProcess, testutil.WithPS(testutil.MakePS(1, "pwsh.exe"))),
			true,
		},
		{
			"negation",
			"evt.name = 'CreateProcess' and ps.name != 'cmd.exe'",
			testutil.MakeEvent(event.CreateProcess, testutil.WithPS(testutil.MakePS(1, "pwsh.exe"))),
			true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prog, err := NewProgram(uuid.New().String(), tt.expr, WithModel(newProgModel()))
			require.NoError(t, err)

			evalCtx := AcquireCtx()
			defer evalCtx.Release()
			assert.Equal(t, tt.expected, prog.GetPredicate().Eval(tt.evt, evalCtx))
		})
	}
}

func TestProgramWithMacros(t *testing.T) {
	store, err := macro.NewStore(
		&policy.MacroDef{ID: "spawn_process", Expression: "evt.name = 'CreateProcess'"},
		&policy.MacroDef{ID: "shells", Values: []string{"cmd.exe", "pwsh.exe"}},
	)
	require.NoError(t, err)

	prog, err := NewProgram(uuid.New().String(), "spawn_process and ps.name in shells", WithMacros(store), WithModel(newProgModel()))
	require.NoError(t, err)

	// fields from the expanded macro body are collected
	assert.ElementsMatch(t, []string{"evt.name", "ps.name"}, fieldNames(prog))
	assert.Nil(t, prog.GetSequence())

	evalCtx := AcquireCtx()
	assert.True(t, prog.GetPredicate().Eval(testutil.MakeEvent(event.CreateProcess, testutil.WithPS(testutil.MakePS(1, "cmd.exe"))), evalCtx))
	evalCtx.Release()

	evalCtx = AcquireCtx()
	assert.False(t, prog.GetPredicate().Eval(testutil.MakeEvent(event.CreateProcess, testutil.WithPS(testutil.MakePS(1, "notepad.exe"))), evalCtx))
	evalCtx.Release()

	// macros are not available without the store
	_, err = NewProgram(uuid.New().String(), "spawn_process and ps.name in shells", WithModel(newProgModel()))
	require.Error(t, err)

	// the macro store in sequence steps
	prog, err = NewProgram(uuid.New().String(), `sequence
		maxspan 1s
		|spawn_process|
		|evt.name = 'CreateFile'|
	`, WithMacros(store), WithModel(newProgModel()))
	require.NoError(t, err)
	assert.NotNil(t, prog.GetSequence())
}

func TestProgramBooleanFields(t *testing.T) {
	prog, err := NewProgram(uuid.New().String(), "evt.name = 'CreateFile' and not file.is_exec", WithModel(newProgModel()))
	require.NoError(t, err)
	assert.Contains(t, fieldNames(prog), "file.is_exec")
}
