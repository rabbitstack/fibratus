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
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/compiler/lexer"
	"github.com/rabbitstack/fibratus/pkg/event"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// treeModel serves the fields of the compilation tests. The values come
// from the event, and the evaluations of each field are counted, so the
// tests can tell which operands were evaluated.
type treeModel struct {
	evaluators map[fields.Field]Evaluator
	calls      map[fields.Field]int
	err        error
}

func newTreeModel() *treeModel {
	m := &treeModel{calls: make(map[fields.Field]int)}
	m.evaluators = map[fields.Field]Evaluator{
		fields.EvtPID: &Uint32Evaluator{Field: fields.EvtPID, Get: func(ctx *Context) uint32 {
			m.calls[fields.EvtPID]++
			return ctx.Evt.PID
		}},
		fields.EvtTID: &Uint32Evaluator{Field: fields.EvtTID, Get: func(ctx *Context) uint32 {
			m.calls[fields.EvtTID]++
			return ctx.Evt.Tid
		}},
		fields.EvtNum: &Uint64Evaluator{Field: fields.EvtNum, Get: func(ctx *Context) uint64 { return ctx.Evt.Num }},
		fields.EvtCPU: &Uint16Evaluator{Field: fields.EvtCPU, Get: func(ctx *Context) uint16 { return ctx.Evt.CPU }},
		fields.PsPid:  &Int64Evaluator{Field: fields.PsPid, Get: func(ctx *Context) int64 { return -int64(ctx.Evt.PID) }},
		fields.PsPpid: &Int64Evaluator{Field: fields.PsPpid, Get: func(ctx *Context) int64 { return int64(ctx.Evt.PID) }},
		fields.EvtDesc: &StringEvaluator{Field: fields.EvtDesc, Get: func(ctx *Context) string {
			m.calls[fields.EvtDesc]++
			return ctx.Evt.Tags["desc"]
		}},
		fields.PsArgs: &StringSliceEvaluator{Field: fields.PsArgs, Get: func(ctx *Context) []string {
			if ctx.Evt.PS == nil {
				return nil
			}
			return ctx.Evt.PS.Args
		}},
		fields.NetDIP: &FieldEvaluator[net.IP]{Field: fields.NetDIP, Get: func(*Context) net.IP { return net.ParseIP("10.0.0.1") }},
	}
	return m
}

func (m *treeModel) GetEvaluator(f fields.Field) (Evaluator, error) {
	if m.err != nil {
		return nil, m.err
	}
	if e, ok := m.evaluators[f]; ok {
		return e, nil
	}
	return nil, ErrNoEvaluator
}

func (m *treeModel) GetEvaluatorWithArg(fields.Field, string) (Evaluator, error) {
	return nil, ErrNoEvaluator
}

func (m *treeModel) Prepare(Fields, Segments) *Resolvers { return nil }

func treeEvent() *event.Event {
	return &event.Event{
		PID: 859,
		Tid: 2484,
		Num: 2,
		CPU: 1,
		// evt.desc is served from the tags to give each test its own value
		Tags: event.Tags{"desc": "archrabbit"},
		PS:   &pstypes.PS{Args: []string{"-k", "DcomLaunch", "-p"}},
	}
}

func evalTree(t *testing.T, m Model, expr string, evt *event.Event, opts ...Option) bool {
	t.Helper()
	p, err := NewProgram("tree", expr, append([]Option{WithModel(m)}, opts...)...)
	require.NoError(t, err, expr)
	ctx := AcquireCtx()
	defer ctx.Release()
	return p.GetPredicate().Eval(evt, ctx)
}

func TestCompileExpressions(t *testing.T) {
	tests := []struct {
		expr    string
		matches bool
	}{
		// logical operators and the precedence
		{`evt.pid = 859 and evt.desc = 'archrabbit'`, true},
		{`evt.pid = 859 and evt.desc = 'kitty'`, false},
		{`evt.pid = 1 or evt.desc = 'archrabbit'`, true},
		{`evt.pid = 1 or evt.desc = 'kitty'`, false},
		{`evt.pid = 1 and evt.tid = 1 or evt.desc = 'archrabbit'`, true},
		{`evt.pid = 1 and (evt.tid = 1 or evt.desc = 'archrabbit')`, false},
		{`((evt.pid = 859))`, true},
		{`not (evt.pid = 859)`, false},
		{`not (evt.pid = 1 or evt.tid = 1)`, true},
		{`evt.pid = 859 and not (evt.desc = 'kitty')`, true},
		{`true`, true},
		{`false`, false},

		// numbers of different types compare by value
		{`evt.pid = 859`, true},
		{`evt.pid != 859`, false},
		{`evt.pid > 858 and evt.pid >= 859 and evt.pid < 860 and evt.pid <= 859`, true},
		{`evt.pid = evt.pid`, true},
		{`evt.pid != evt.tid`, true},
		{`evt.num = 2 and evt.cpu = 1`, true},
		{`evt.pid = 'kitty'`, false},

		// strings
		{`evt.desc = 'archrabbit'`, true},
		{`evt.desc = 'ARCHRABBIT'`, false},
		{`evt.desc ~= 'ARCHRABBIT'`, true},
		{`evt.desc != 'kitty'`, true},
		{`evt.desc in ('kitty', 'archrabbit')`, true},
		{`evt.desc in ('kitty', 'ARCHRABBIT')`, false},
		{`evt.desc iin ('kitty', 'ARCHRABBIT')`, true},
		{`evt.desc contains 'rabb'`, true},
		{`evt.desc contains ('kitty', 'rabb')`, true},
		{`evt.desc icontains 'RABB'`, true},
		{`evt.desc startswith 'arch'`, true},
		{`evt.desc istartswith 'ARCH'`, true},
		{`evt.desc endswith 'bit'`, true},
		{`evt.desc iendswith 'BIT'`, true},
		{`evt.desc matches 'arch*'`, true},
		{`evt.desc matches 'Arch*'`, false},
		{`evt.desc imatches 'ARCH?ABBIT'`, true},
		{`evt.desc fuzzy 'archbt'`, true},
		{`evt.desc ifuzzy 'ARCHBT'`, true},
		{`evt.desc not contains 'kitty'`, true},
		{`evt.desc = 1`, false},

		// string slices match if any element does
		{`ps.args in ('-k', '-x')`, true},
		{`ps.args in ('-K')`, false},
		{`ps.args iin ('-K')`, true},
		{`ps.args intersects ('-k', '-p')`, true},
		{`ps.args intersects ('-k', '-x')`, false},
		{`ps.args iintersects ('-K', '-P')`, true},
		{`ps.args contains ('Dcom')`, true},
		{`ps.args startswith 'Dcom'`, true},
		{`ps.args istartswith 'dcom'`, true},
		{`ps.args endswith 'Launch'`, true},
		{`ps.args matches '*Launch'`, true},
		{`ps.args imatches '*LAUNCH'`, true},
		{`ps.args = '-k'`, false},

		// IP addresses
		{`net.dip = 10.0.0.1`, true},
		{`net.dip != 10.0.0.1`, false},
		{`net.dip != 10.0.0.2`, true},
		{`net.dip in (10.0.0.2, 10.0.0.1)`, true},
		{`net.dip in ('10.0.0.2', '10.0.0.1')`, true},
		{`net.dip startswith '10.0'`, true},
		{`net.dip endswith '.1'`, true},
		{`net.dip = '10.0.0.1'`, false},

		// functions are operands
		{`length(evt.desc) = 10`, true},
		{`upper(evt.desc) = 'ARCHRABBIT'`, true},
		{`not (length(evt.desc) = 1)`, true},
		// the negation binds to the call, which isn't boolean
		{`not length(evt.desc) = 1`, false},
	}

	m := newTreeModel()
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			assert.Equal(t, tt.matches, evalTree(t, m, tt.expr, treeEvent()))
		})
	}
}

func TestIntersects(t *testing.T) {
	var tests = []struct {
		l, r []string
		op   lexer.Token
		want bool
	}{
		{[]string{"-k", "netsvcs", "-p"}, []string{"-k", "netsvcs"}, lexer.Intersects, true},
		{[]string{"-k", "netsvcs"}, []string{"-k", "-s"}, lexer.Intersects, false},
		{[]string{"-k", "netsvcs"}, []string{"-K"}, lexer.Intersects, false},
		{[]string{"-k", "netsvcs"}, []string{"-K", "NETSVCS"}, lexer.IIntersects, true},
		{[]string{"-k"}, []string{"-k", "-k"}, lexer.Intersects, true},
		// the case variants of one element don't stand for the missing one
		{[]string{"-K", "-k"}, []string{"-k", "-x"}, lexer.IIntersects, false},
		{[]string{"-k"}, nil, lexer.Intersects, true},
		{nil, []string{"-k"}, lexer.Intersects, false},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%v %s %v", tt.l, tt.op, tt.r), func(t *testing.T) {
			c := &Comparison{Op: tt.op}
			assert.Equal(t, tt.want, c.strings(tt.op, tt.l, tt.r))
			assert.Zero(t, testing.AllocsPerRun(10, func() { c.strings(tt.op, tt.l, tt.r) }))
		})
	}
}

func TestCompileShortCircuits(t *testing.T) {
	tests := []struct {
		expr      string
		descCalls int
	}{
		{`evt.pid = 1 and evt.desc = 'archrabbit'`, 0},
		{`evt.pid = 859 and evt.desc = 'archrabbit'`, 1},
		{`evt.pid = 859 or evt.desc = 'archrabbit'`, 0},
		{`evt.pid = 1 or evt.desc = 'archrabbit'`, 1},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			m := newTreeModel()
			evalTree(t, m, tt.expr, treeEvent())
			assert.Equal(t, 1, m.calls[fields.EvtPID])
			assert.Equal(t, tt.descCalls, m.calls[fields.EvtDesc])
		})
	}
}

// TestCompileFieldTheModelDoesNotServe checks the field without the evaluator
// evaluates to the default value of its type.
func TestCompileFieldTheModelDoesNotServe(t *testing.T) {
	m := newTreeModel()
	tests := []struct {
		expr    string
		matches bool
	}{
		{`evt.name = ''`, true},
		{`evt.name != 'CreateFile'`, true},
		{`evt.nparams = 0`, true},
		{`evt.date.y = 0`, true},
		{`evt.time.ns = 0`, true},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			assert.Equal(t, tt.matches, evalTree(t, m, tt.expr, treeEvent()))
		})
	}
}

func TestCompileErrors(t *testing.T) {
	tests := []struct {
		name  string
		model *treeModel
		expr  string
		err   string
	}{
		{"bare field", newTreeModel(), `evt.desc`, "evt.desc is not a boolean field. Compare it with a value"},
		{"bare field in parentheses", newTreeModel(), `((evt.pid))`, "evt.pid is not a boolean field. Compare it with a value"},
		{"model error", &treeModel{err: errors.New("boom")}, `evt.pid = 1`, "boom"},
		{"syntax error", newTreeModel(), `evt.pid =`, "expected field"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewProgram("tree", tt.expr, WithModel(tt.model))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.err)
		})
	}
}

func TestCompileScopeEval(t *testing.T) {
	m := newTreeModel()
	name := event.AllTypes()[0].String()
	expr := `evt.pid = 859 and evt.name = '` + name + `'`
	evt := treeEvent()
	evt.Type = event.AllTypes()[1]

	// without the scope evaluation, the event of any type is evaluated
	evalTree(t, m, expr, evt)
	assert.Equal(t, 1, m.calls[fields.EvtPID])
	// with it, the event outside of the scope is skipped before any field is read
	m.calls = make(map[fields.Field]int)
	assert.False(t, evalTree(t, m, expr, evt, WithEventScopeEval()))
	assert.Zero(t, m.calls[fields.EvtPID])
}

func TestCompileOperands(t *testing.T) {
	tree := Tree{model: newTreeModel()}
	tests := []struct {
		name string
		expr ast.Expr
		want any
	}{
		{"integer", &ast.IntegerLiteral{Value: -1}, int64(-1)},
		{"unsigned", &ast.UnsignedLiteral{Value: 1}, uint64(1)},
		{"decimal", &ast.DecimalLiteral{Value: 1.5}, 1.5},
		{"string", &ast.StringLiteral{Value: "a"}, "a"},
		{"list", &ast.ListLiteral{Values: []string{"a", "b"}}, []string{"a", "b"}},
		{"bool", &ast.BoolLiteral{Value: true}, true},
		{"parentheses", &ast.ParenExpr{Expr: &ast.StringLiteral{Value: "a"}}, "a"},
		{"unknown", &ast.SequenceExpr{}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ev, err := tree.compileOperand(tt.expr)
			require.NoError(t, err)
			assert.Equal(t, tt.want, ev.Eval(&Context{}))
		})
	}
}

// TestLogicalNodes checks the three-valued logic of the nodes, where nil
// is the undefined value of an incomparable expression.
func TestLogicalNodes(t *testing.T) {
	c := func(v any) Evaluator { return &ConstEvaluator{Value: v} }
	tests := []struct {
		name string
		node Evaluator
		want any
	}{
		{"true and true", &AndNode{c(true), c(true)}, true},
		{"true and false", &AndNode{c(true), c(false)}, false},
		{"false and undefined", &AndNode{c(false), c(nil)}, false},
		{"true and undefined", &AndNode{c(true), c(nil)}, false},
		{"undefined and true", &AndNode{c(nil), c(true)}, false},
		{"undefined and undefined", &AndNode{c(nil), c(nil)}, nil},
		{"string and true", &AndNode{c("a"), c(true)}, nil},
		{"false or true", &OrNode{c(false), c(true)}, true},
		{"false or false", &OrNode{c(false), c(false)}, false},
		{"true or undefined", &OrNode{c(true), c(nil)}, true},
		{"undefined or true", &OrNode{c(nil), c(true)}, true},
		{"undefined or undefined", &OrNode{c(nil), c(nil)}, nil},
		{"not true", &NotNode{c(true)}, false},
		{"not undefined", &NotNode{c(nil)}, nil},
		{"not string", &NotNode{c("a")}, nil},
		{"not call with no value", &NotCallNode{c(nil)}, true},
		{"not call with bool", &NotCallNode{c(true)}, false},
		{"not call with string", &NotCallNode{c("a")}, nil},
		{"undefined equals false", &Comparison{Op: lexer.Eq, LHS: c(nil), RHS: c(false)}, true},
		{"false equals undefined", &Comparison{Op: lexer.Eq, LHS: c(false), RHS: c(nil)}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.node.Eval(&Context{}))
		})
	}
}

func TestCompare(t *testing.T) {
	tests := []struct {
		op       lexer.Token
		lhs, rhs any
		want     bool
	}{
		// numbers compare by value whatever their types
		{lexer.Neq, int64(99), uint32(4242), true},
		{lexer.Eq, int64(4242), uint32(4242), true},
		{lexer.Eq, uint32(4242), int64(4242), true},
		{lexer.Lt, int64(-1), uint32(0), true},
		{lexer.Gt, uint64(1), int64(-1), true},
		{lexer.Eq, uint16(443), uint64(443), true},
		{lexer.Gte, uint8(7), float64(6.5), true},
		{lexer.Eq, int32(5), uint16(6), false},
		{lexer.Lte, float64(1), int64(1), true},
		{lexer.Contains, uint32(1), uint32(1), false},
		{lexer.Eq, uint32(1), "1", false},
		// the ports are matched against the list of numbers, and the signed
		// and unsigned numbers against the list of numeric strings
		{lexer.In, 443, []uint16{80, 443}, true},
		{lexer.In, 22, []uint16{80, 443}, false},
		{lexer.In, uint32(1234), []string{"1", "1234"}, true},
		{lexer.In, uint16(80), []string{"x", "80"}, true},
		{lexer.In, uint16(80), []string{"70000"}, false},
		{lexer.In, uint64(1), []string{"1"}, false},
		{lexer.In, int32(-1), []string{"1", "-1"}, true},
		{lexer.In, int64(1), []string{"x", "2"}, false},
		{lexer.In, int64(1), "1", false},

		// the unsigned slices match if any element does
		{lexer.Gt, []uint64{0, 0, 4096}, uint64(0), true},
		{lexer.Gt, []uint64{0, 0}, uint64(0), false},
		{lexer.Gt, []uint64{0, 0}, int64(100000000), false},
		{lexer.Gte, []uint64{0, 4096}, int64(4096), true},
		{lexer.Gt, []uint64{0}, int64(-1), true},
		{lexer.Gt, []uint64{}, int64(-1), false},
		{lexer.Eq, []uint64{1}, uint64(1), false},
		{lexer.Gt, []uint64{1}, "0", false},

		{lexer.Eq, true, true, true},
		{lexer.Neq, true, false, true},
		{lexer.Eq, true, "true", false},
		{lexer.Gt, true, false, false},

		{lexer.Eq, net.ParseIP("10.0.0.1"), net.ParseIP("10.0.0.1"), true},
		{lexer.In, net.ParseIP("10.0.0.1"), []net.IP{net.ParseIP("10.0.0.2"), net.ParseIP("10.0.0.1")}, true},
		{lexer.Eq, net.ParseIP("10.0.0.1"), "10.0.0.1", false},

		{lexer.Eq, nil, nil, false},
		{lexer.Eq, struct{}{}, struct{}{}, false},
	}
	for _, tt := range tests {
		c := &Comparison{Op: tt.op, matcher: newStringMatcher(tt.op)}
		assert.Equal(t, tt.want, c.compare(tt.op, tt.lhs, tt.rhs), "%T(%v) %s %T(%v)", tt.lhs, tt.lhs, tt.op, tt.rhs, tt.rhs)
	}
}

func TestStringFieldComparisonDoesNotAllocate(t *testing.T) {
	tests := []struct {
		expr    string
		matches bool
	}{
		{`evt.desc = 'archrabbit'`, true},
		{`evt.desc = 'kitty'`, false},
		{`evt.desc != 'kitty'`, true},
		{`evt.desc ~= 'ARCHRABBIT'`, true},
		{`evt.desc in ('kitty', 'archrabbit')`, true},
		{`evt.desc iin ('KITTY', 'ARCHRABBIT')`, true},
		{`evt.desc startswith 'arch'`, true},
		{`evt.desc endswith 'kitty'`, false},
		{`evt.desc contains 'rabb'`, true},
		{`evt.desc matches 'arch*'`, true},
	}
	evt := treeEvent()
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			p, err := NewProgram("str", tt.expr, WithModel(newTreeModel()))
			require.NoError(t, err)
			pred := p.GetPredicate()
			ctx := AcquireCtx()
			defer ctx.Release()

			assert.Equal(t, tt.matches, pred.Eval(evt, ctx))
			assert.Zero(t, testing.AllocsPerRun(100, func() { pred.Eval(evt, ctx) }))
		})
	}
}

func TestStringSliceFieldComparisonDoesNotAllocate(t *testing.T) {
	tests := []struct {
		expr    string
		matches bool
	}{
		{`ps.args in ('-k', '-s')`, true},
		{`ps.args in ('-s')`, false},
		{`ps.args iin ('DCOMLAUNCH')`, true},
		{`ps.args imatches ('dcom*')`, true},
		{`ps.args matches ('Dcom*')`, true},
		{`ps.args contains ('Launch')`, true},
	}
	evt := treeEvent()
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			p, err := NewProgram("strs", tt.expr, WithModel(newTreeModel()))
			require.NoError(t, err)
			pred := p.GetPredicate()
			ctx := AcquireCtx()
			defer ctx.Release()

			assert.Equal(t, tt.matches, pred.Eval(evt, ctx))
			assert.Zero(t, testing.AllocsPerRun(100, func() { pred.Eval(evt, ctx) }))
		})
	}
}

func TestStringFieldComparisonNotAccessible(t *testing.T) {
	m := newTreeModel()
	m.evaluators[fields.EvtDesc].(*StringEvaluator).SetAccessible(func(*event.Event) bool { return false })

	assert.False(t, evalTree(t, m, `evt.desc = 'archrabbit'`, treeEvent()))
	assert.True(t, evalTree(t, m, `evt.desc = ''`, treeEvent()))
}

func TestMembershipSetMatchesTheListScan(t *testing.T) {
	long := strings.Repeat("A", foldBufSize+1)
	lists := [][]string{
		{"cmd.exe", "PowerShell.exe", "pwsh.exe", "wscript.exe"},
		{"k.dll", "s.dll", "a.dll", strings.ToLower(long)},
		// the non-ASCII list is scanned
		{"\u212a.dll", "stra\u00dfe.dll", "x.dll", "y.dll"},
		// the short list is scanned
		{"cmd.exe", "pwsh.exe"},
	}
	values := []string{
		"cmd.exe", "CMD.EXE", "powershell.exe", "pwsh", "", long,
		"\u212a.dll", "K.dll", "k.dll", "\u017f.dll", "STRASSE.dll", "Stra\u00dfe.DLL",
	}
	for _, list := range lists {
		for _, op := range []lexer.Token{lexer.In, lexer.IIn} {
			set := newStringSet(list, op == lexer.IIn)
			for _, v := range values {
				want := slices.ContainsFunc(list, func(s string) bool {
					return s == v || (op == lexer.IIn && strings.EqualFold(s, v))
				})
				c := &Comparison{Op: op, set: set}
				assert.Equal(t, want, c.str(op, v, list), "%s %q in %q", op, v, list)
				assert.Equal(t, want, c.strings(op, []string{"other", v}, list), "%s [%q] in %q", op, v, list)
			}
		}
	}
}

func TestMembershipSetIsUsedForLongASCIILists(t *testing.T) {
	m := newTreeModel()
	for _, tt := range []struct {
		expr string
		set  bool
	}{
		{`evt.desc iin ('a', 'b', 'c', 'd')`, true},
		{`evt.desc in ('a', 'b', 'c', 'd')`, true},
		{`ps.args iin ('a', 'b', 'c', 'd')`, true},
		{`evt.desc iin ('a', 'b')`, false},
		{`evt.desc iin ('a', 'b', 'c', 'dü')`, false},
		{`evt.desc in ('a', 'b', 'c', 'dü')`, true},
	} {
		p, err := NewProgram("t", tt.expr, WithModel(m))
		require.NoError(t, err)
		c := p.GetPredicate().root.(*Comparison)
		assert.Equal(t, tt.set, c.set != nil, tt.expr)
	}
}

func TestMembershipAndNumberComparisonsDoNotAllocate(t *testing.T) {
	m := newTreeModel()
	evt := treeEvent()
	evt.Num = 1 << 40
	evt.Tags = event.Tags{"desc": "System.Management.AUTOMATION.dll"}
	ctx := AcquireCtx()
	defer ctx.Release()
	for _, expr := range []string{
		`evt.desc iin ('a.dll', 'b.dll', 'c.dll', 'system.management.automation.dll')`,
		`evt.desc in ('a.dll', 'b.dll', 'c.dll', 'd.dll')`,
		`evt.num = 1099511627776`,
		`evt.num >= 1099511627776`,
		`evt.tid > 1000`,
		`evt.tid in (1, 2)`,
		`ps.ppid in (1, 859)`,
	} {
		p, err := NewProgram("t", expr, WithModel(m))
		require.NoError(t, err)
		pred := p.GetPredicate()
		require.True(t, pred.Eval(evt, ctx) || !strings.Contains(expr, "iin"), expr)
		assert.Zero(t, testing.AllocsPerRun(100, func() { pred.Eval(evt, ctx) }), expr)
	}
}

func TestNumberFieldComparison(t *testing.T) {
	m := newTreeModel()
	evt := treeEvent()
	var tests = []struct {
		expr string
		want bool
	}{
		{`evt.num = 2`, true},
		{`evt.num != 2`, false},
		{`evt.num < 3`, true},
		{`evt.num = 2.0`, true},
		{`evt.num = '2'`, false},
		{`evt.tid >= 2484`, true},
		{`evt.tid in ('1', '2484')`, true},
		{`evt.tid in ('1', '2')`, false},
		{`ps.ppid in (4, 859)`, true},
		{`ps.ppid in (4, 5)`, false},
		{`ps.ppid in ('a', '')`, false},
		{`ps.pid in (859)`, false},
		{`ps.pid in ('-859')`, true},
		{`evt.cpu = 1`, true},
		{`evt.cpu contains 1`, false},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			assert.Equal(t, tt.want, evalTree(t, m, tt.expr, evt))
		})
	}
}

func BenchmarkPredicateEval(b *testing.B) {
	p, err := NewProgram("bench", `evt.pid = 859 and (evt.desc in ('kitty', 'archrabbit') or ps.args intersects ('-k'))`, WithModel(newTreeModel()))
	require.NoError(b, err)
	pred := p.GetPredicate()
	evt := treeEvent()
	ctx := AcquireCtx()
	defer ctx.Release()

	b.ReportAllocs()
	for b.Loop() {
		pred.Eval(evt, ctx)
	}
}

func BenchmarkComparison(b *testing.B) {
	const dlls = `'winhttp.dll', 'clr.dll', 'bcrypt.dll', 'bcryptprimitives.dll', 'wininet.dll', 'taskschd.dll', 'dnsapi.dll', 'coreclr.dll', 'ws2_32.dll', 'wmiutils.dll', 'vaultcli.dll', 'System.Management.Automation.dll', 'psapi.dll', 'mstscax.dll', 'dsquery.dll', 'mstask.dll', 'bitsproxy.dll'`
	var tests = []struct {
		name, expr, desc string
	}{
		{"iin 2 miss", `evt.desc iin ('cmd.exe', 'powershell.exe')`, "Zed.exe"},
		{"iin 2 hit", `evt.desc iin ('cmd.exe', 'powershell.exe')`, "PowerShell.exe"},
		{"iin 4 miss", `evt.desc iin ('cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe')`, "Zed.exe"},
		{"iin 17 miss", `evt.desc iin (` + dlls + `)`, "Zed.exe"},
		{"iin 17 hit", `evt.desc iin (` + dlls + `)`, "System.Management.AUTOMATION.dll"},
		{"in 17 miss", `evt.desc in (` + dlls + `)`, "Zed.exe"},
		{"slice iin 17 miss", `ps.args iin (` + dlls + `)`, "Zed.exe"},
		{"uint64 eq", `evt.num = 1099511627776`, ""},
		{"uint32 gt", `evt.tid > 1000`, ""},
	}
	for _, tt := range tests {
		b.Run(tt.name, func(b *testing.B) {
			p, err := NewProgram("bench", tt.expr, WithModel(newTreeModel()))
			require.NoError(b, err)
			pred := p.GetPredicate()
			evt := treeEvent()
			evt.Tags = event.Tags{"desc": tt.desc}
			evt.Num = 1 << 40
			ctx := AcquireCtx()
			defer ctx.Release()
			b.ReportAllocs()
			for b.Loop() {
				pred.Eval(evt, ctx)
			}
		})
	}
}

func BenchmarkIntersects(b *testing.B) {
	for _, tt := range []struct{ name, expr string }{
		{"all present", `ps.args intersects ('-k', 'DcomLaunch')`},
		{"one missing", `ps.args intersects ('-k', 'netsvcs')`},
		{"fold all present", `ps.args iintersects ('-K', 'DCOMLAUNCH')`},
	} {
		b.Run(tt.name, func(b *testing.B) {
			p, err := NewProgram("bench", tt.expr, WithModel(newTreeModel()))
			require.NoError(b, err)
			pred, evt := p.GetPredicate(), treeEvent()
			ctx := AcquireCtx()
			defer ctx.Release()
			b.ReportAllocs()
			for b.Loop() {
				pred.Eval(evt, ctx)
			}
		})
	}
}
