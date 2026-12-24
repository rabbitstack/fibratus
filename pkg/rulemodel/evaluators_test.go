//go:build !integration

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
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// unserved are the declared fields that no source ever served. They always
// evaluate to the default value of their type.
var unserved = map[fields.Field]bool{
	fields.PsDTB:         true,
	fields.PsParentDTB:   true,
	fields.PeTimestamp:   true,
	fields.PsPeTimestamp: true,
}

// TestEveryDeclaredFieldIsServed checks the registrations are complete on the
// platform the test runs on: all the declared fields have an evaluator, so a
// field that is added to the declarations can't be forgotten.
func TestEveryDeclaredFieldIsServed(t *testing.T) {
	for _, def := range fields.Get() {
		if unserved[def.Field] {
			continue
		}
		assert.True(t, HasEvaluator(def.Field), "%s is declared, but has no evaluator", def.Field)
	}
}

func TestGetEvaluator(t *testing.T) {
	ev, err := GetEvaluator(fields.EvtPID)
	require.NoError(t, err)
	same, _ := GetEvaluator(fields.EvtPID)
	assert.Same(t, ev, same, "the evaluator of a field without the argument is shared")

	_, err = GetEvaluator("no.such.field")
	assert.ErrorIs(t, err, eval.ErrNoEvaluator)

	// the field with the optional argument that is written without it
	// is looked up with the argument evaluators
	m := New()
	ev, err = m.GetEvaluatorWithArg(fields.PsEnvs, "")
	require.NoError(t, err)
	require.NotNil(t, ev)
}

func TestGetEvaluatorWithArgIsCreatedPerCall(t *testing.T) {
	a, err := GetEvaluatorWithArg(fields.EvtArg, "cmdline")
	require.NoError(t, err)
	b, err := GetEvaluatorWithArg(fields.EvtArg, "name")
	require.NoError(t, err)
	assert.NotSame(t, a, b)

	evt := &event.Event{Params: event.ParamsOf(
		event.NewParam("cmdline", params.String, params.Str("cmd.exe /c")),
		event.NewParam("name", params.String, params.Str("cmd.exe")),
		event.NewParam("pid", params.Uint32, params.U32(7)),
	)}
	ctx := eval.AcquireCtx()
	defer ctx.Release()
	ctx.Evt = evt
	assert.Equal(t, "cmd.exe /c", a.Eval(ctx))
	assert.Equal(t, "cmd.exe", b.Eval(ctx))

	c, err := GetEvaluatorWithArg(fields.EvtArg, "pid")
	require.NoError(t, err)
	assert.Equal(t, uint32(7), c.Eval(ctx))
	d, err := GetEvaluatorWithArg(fields.EvtArg, "missing")
	require.NoError(t, err)
	assert.Nil(t, d.Eval(ctx))
}

func noopArg(string) (eval.Evaluator, error) { return nil, nil }

func TestRegisterPanicsOnDuplicates(t *testing.T) {
	assert.Panics(t, func() {
		RegisterEvaluator(&eval.StringEvaluator{Field: fields.EvtName, Get: func(*eval.Context) string { return "" }})
	})
	assert.Panics(t, func() {
		RegisterEvaluator(&eval.StringEvaluator{Field: "evt.test.alias", Get: func(*eval.Context) string { return "" }}, fields.EvtDesc)
	})
	assert.Panics(t, func() {
		RegisterArgEvaluator(fields.EvtArg, noopArg)
	})
	// the field is either read with the argument or without it
	assert.Panics(t, func() {
		RegisterArgEvaluator(fields.EvtName, noopArg)
	})
	_, ok := evaluators["evt.test.alias"]
	assert.False(t, ok, "the registration that fails doesn't leave anything behind")
}

func TestEvaluatorOfTheFieldTheEventCannotServeHasTheDefaultValue(t *testing.T) {
	ev, err := GetEvaluator(fields.PsName)
	require.NoError(t, err)
	ctx := eval.AcquireCtx()
	defer ctx.Release()

	ctx.Evt = &event.Event{PS: &pstypes.PS{Name: "cmd.exe"}}
	assert.Equal(t, "cmd.exe", ev.Eval(ctx))
	ctx.Evt = &event.Event{}
	assert.Equal(t, "", ev.Eval(ctx))
}

func TestParentProcessIsResolvedOncePerEvent(t *testing.T) {
	parent := &pstypes.PS{PID: 700, Name: "services.exe"}
	var lookups int
	r := &eval.Resolvers{Parent: eval.NewResolver("parent_process", func(proc *pstypes.PS) *pstypes.PS {
		lookups++
		if proc.Ppid == 700 {
			return parent
		}
		return nil
	})}
	p, err := eval.NewProgram("t", `ps.parent.name = 'services.exe' and ps.parent.pid = 700`, eval.WithModel(New(WithResolvers(r))))
	require.NoError(t, err)

	evt := &event.Event{PS: &pstypes.PS{PID: 1000, Ppid: 700, Name: "cmd.exe"}}
	assert.True(t, p.GetPredicate().Eval(evt, eval.AcquireCtx()))
	assert.Equal(t, 1, lookups, "the parent is resolved once per event")

	// the state attached to the process takes precedence
	evt = &event.Event{PS: &pstypes.PS{PID: 1000, Ppid: 1, Parent: parent}}
	assert.True(t, p.GetPredicate().Eval(evt, eval.AcquireCtx()))
	assert.Equal(t, 1, lookups)

	evt = &event.Event{PS: &pstypes.PS{PID: 1000, Ppid: 9}}
	assert.False(t, p.GetPredicate().Eval(evt, eval.AcquireCtx()))
}

func TestEnvsEvaluators(t *testing.T) {
	evt := &event.Event{PS: &pstypes.PS{Envs: map[string]string{"winroot": `C:\Windows`}}}
	p, err := eval.NewProgram("t", `ps.envs[winr] = 'C:\\Windows' and ps.envs in ('winroot:C:\\Windows')`, eval.WithModel(New()))
	require.NoError(t, err)
	assert.True(t, p.GetPredicate().Eval(evt, eval.AcquireCtx()))
}

func BenchmarkEvaluate(b *testing.B) {
	p, err := eval.NewProgram("t", `evt.pid = 1024 and ps.name imatches 'cmd.exe' and ps.pid > 10`, eval.WithModel(New()))
	require.NoError(b, err)
	evt := &event.Event{PID: 1024, PS: &pstypes.PS{Name: "cmd.exe"}}

	b.ReportAllocs()
	for b.Loop() {
		ctx := eval.AcquireCtx()
		p.GetPredicate().Eval(evt, ctx)
		ctx.Release()
	}
}

// fieldTest is the expression and the expected outcome of evaluating it.
type fieldTest struct {
	expr    string
	matches bool
}

// evalExpr compiles the expression with the model built from the options
// and evaluates it against the event.
func evalExpr(t testing.TB, expr string, evt *event.Event, opts ...Option) bool {
	t.Helper()
	p, err := eval.NewProgram("test", expr, eval.WithModel(New(opts...)))
	require.NoError(t, err, expr)
	ctx := eval.AcquireCtx()
	defer ctx.Release()
	return p.GetPredicate().Eval(evt, ctx)
}

func runFieldTests(t *testing.T, evt *event.Event, tests []fieldTest, opts ...Option) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			assert.Equal(t, tt.matches, evalExpr(t, tt.expr, evt, opts...))
		})
	}
}

// testProcess builds the process with the state both platforms keep.
func testProcess() *pstypes.PS {
	return &pstypes.PS{
		Name:     "svchost",
		Cmdline:  "svchost -k DcomLaunch -p -s LSM",
		Exe:      "svchost",
		PID:      1234,
		Ppid:     345,
		Username: "SYSTEM",
		Args:     []string{"-k", "DcomLaunch", "-p", "-s", "LSM"},
		Envs:     map[string]string{"ALLUSERSPROFILE": "C:\\ProgramData", "OS": "Windows_NT", "ProgramFiles(x86)": "C:\\Program Files (x86)"},
		Parent: &pstypes.PS{
			Name:     "svchost",
			Cmdline:  "svchost -k RPCSS",
			Username: "SYSTEM",
			PID:      5042,
			Parent: &pstypes.PS{
				Name:     "services",
				Username: "SYSTEM",
				PID:      2034,
				Parent:   &pstypes.PS{Name: "csrss"},
			},
		},
	}
}

func TestEventFieldEvaluators(t *testing.T) {
	evt := &event.Event{
		Type: processEventType,
		Tid:  2484,
		PID:  859,
		CPU:  1,
		Num:  2,
		Params: event.ParamsOf(
			event.NewParam("pid", params.Uint32, params.U32(3434)),
			event.NewParam("type", params.String, params.Str("file")),
		),
	}
	evt.Timestamp = time.Date(2011, 5, 3, 15, 4, 5, 323e6, time.Local).UnixNano()
	evt.PS = &pstypes.PS{Name: "archrabbit"}

	runFieldTests(t, evt, []fieldTest{
		{`evt.num = 2`, true},
		{`evt.seq = 2`, true},
		{`evt.pid = 859`, true},
		{`evt.tid = 2484`, true},
		{`evt.cpu = 1`, true},
		{`evt.name = '` + processEventType.String() + `'`, true},
		{`evt.name = 'Other'`, false},
		{`evt.category = 'process'`, true},
		{`evt.nparams = 2`, true},
		{`evt.arg[type] = 'file'`, true},
		{`evt.arg[pid] = 3434`, true},
		{`evt.arg[missing] = ''`, false},
		{`evt.date.d = 3 and evt.date.m = 5 and evt.time.s = 5 and evt.time.m = 4 and evt.time.h = 15`, true},
		{`evt.time = '15:04:05'`, true},
		{`concat(evt.name, evt.category, evt.nparams) = '` + processEventType.String() + `process2'`, true},
		{`ltrim(ps.name, 'arch') = 'rabbit'`, true},
		{`replace(ps.name, 'rabbit', '_bunny') = 'arch_bunny'`, true},
		{`replace(ps.name, 'rabbit', '_bunny', '_bunny', 'bunny') = 'archbunny'`, true},
	})
}

func TestProcessFieldEvaluators(t *testing.T) {
	evt := &event.Event{Type: processEventType, PID: 1234, PS: testProcess()}

	runFieldTests(t, evt, []fieldTest{
		{`ps.name = 'svchost'`, true},
		{`ps.name = 'svchot'`, false},
		{`ps.name = 'csrss' or ps.name contains 'svc'`, true},
		{`ps.name ~= 'SVCHOST'`, true},
		{`ps.cmdline = 'svchost -k DcomLaunch -p -s LSM'`, true},
		{`ps.exe = 'svchost'`, true},
		{`ps.username = 'SYSTEM'`, true},
		{`ps.pid = 1234`, true},
		{`ps.ppid = 345`, true},
		{`ps.uuid > 0`, true},
		{`evt.pid != ps.ppid`, true},

		{`ps.parent.name = 'svchost'`, true},
		{`ps.parent.cmdline = 'svchost -k RPCSS'`, true},
		{`ps.parent.pid = 5042`, true},
		{`ps.parent.username = 'SYSTEM'`, true},

		{`ps.envs[ALLUSERSPROFILE] = 'C:\\ProgramData'`, true},
		{`ps.envs[ALLUSER] = 'C:\\ProgramData'`, true},
		{`ps.envs[ProgramFiles] = 'C:\\Program Files (x86)'`, true},
		{`ps.envs[windir] = 'C:\\WINDOWS'`, false},
		{`ps.envs in ('ALLUSERSPROFILE:C:\\ProgramData')`, true},
		{`foreach(ps.envs, $env, substr($env, 0, indexof($env, ':')) = 'OS')`, true},

		{`ps.args intersects ('-k', 'DcomLaunch')`, true},
		{`ps.args intersects ('-w', 'DcomLaunch')`, false},
		{`ps.args iintersects ('-K', 'DComLaunch')`, true},
		{`ps.args iintersects ('-W', 'DcomLaunch')`, false},
	})

	// the event without the process state
	runFieldTests(t, &event.Event{Type: processEventType, PID: 1023}, []fieldTest{
		{`ps.exe = ''`, true},
		{`ps.name = 'svchost'`, false},
		{`ps.parent.name = ''`, true},
	})
}
