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
	"math/rand"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/eval"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// evalProgram evaluates the program on a fresh context.
func evalProgram(p *eval.Program, evt *event.Event) (bool, *eval.EvalCtx) {
	ctx := eval.AcquireEvalCtx()
	return p.GetPredicate().Eval(evt, ctx), ctx
}

func treeTestEvent() *event.Event {
	return &event.Event{
		Seq: 7, PID: 1023, Tid: 2048, CPU: 3, Host: "kitty",
		Timestamp: time.Date(2026, time.November, 24, 11, 31, 5, 0, time.UTC),
	}
}

// TestTreeFollowsThreeStateLogic pins down the corners of the evaluation: an
// expression that is undefined (an operator the type doesn't support) isn't the
// same as false, since negating it leaves it undefined, and it is cast to false
// only if the other operand is a bool.
func TestTreeFollowsThreeStateLogic(t *testing.T) {
	// evt.pid is an integer, so contains is undefined for it
	tests := []struct {
		expr     string
		expected bool
	}{
		{`evt.pid contains 1`, false},
		{`not (evt.pid contains 1)`, false},
		{`evt.pid contains 1 and evt.name = ''`, false},
		{`evt.pid contains 1 or evt.name = ''`, true},
		{`evt.pid contains 1 and evt.pid contains 1`, false},
		{`evt.pid contains 1 or evt.pid contains 1`, false},
		{`evt.pid contains 1 or true`, true},
		{`evt.pid contains 1 and true`, false},
		{`true and evt.pid contains 1`, false},
		{`false or evt.pid contains 1`, false},
		{`not (evt.pid contains 1 or true)`, false},
		{`not (evt.pid contains 1 and true)`, true},
		{`not (evt.pid = 1023)`, false},
		{`not (evt.pid = 1 or evt.tid = 2048)`, false},
		{`(evt.pid = 1023)`, true},
		{`evt.pid = 1023 and (evt.tid = 2048 or evt.cpu = 9)`, true},
		{`evt.pid = 1 or evt.tid = 2048 and evt.cpu = 3`, true},
		{`evt.name = 5`, false},
		{`evt.pid = 'x'`, false},
		{`true`, true},
		{`false`, false},
		{`not true`, false},
	}
	evt := treeTestEvent()
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			p, err := eval.NewProgram("t", tt.expr, eval.WithModel(New()))
			require.NoError(t, err)
			got, _ := evalProgram(p, evt)
			assert.Equal(t, tt.expected, got)
		})
	}
}

func TestTreeExtractsFieldsOnlyWhenReached(t *testing.T) {
	evt := treeTestEvent()
	p, err := eval.NewProgram("t", `evt.pid = 1 and evt.name = 'x' and evt.host = 'kitty'`, eval.WithModel(New()))
	require.NoError(t, err)

	ok, ctx := evalProgram(p, evt)
	assert.False(t, ok)
	assert.Contains(t, ctx.Values, "evt.pid")
	assert.NotContains(t, ctx.Values, "evt.name", "the field of the operand that isn't reached was extracted")
	assert.NotContains(t, ctx.Values, "evt.host")

	p, err = eval.NewProgram("t", `evt.pid = 1023 or evt.name = 'x'`, eval.WithModel(New()))
	require.NoError(t, err)
	ok, ctx = evalProgram(p, evt)
	assert.True(t, ok)
	assert.NotContains(t, ctx.Values, "evt.name")

	// a field shared by the operands is extracted once and reused
	p, err = eval.NewProgram("t", `evt.pid = 1023 and evt.pid > 1 and evt.pid < 2000`, eval.WithModel(New()))
	require.NoError(t, err)
	ok, _ = evalProgram(p, evt)
	assert.True(t, ok)
}

func TestStepLinkIDAlwaysExtractsTheLinkFields(t *testing.T) {
	evt := treeTestEvent()
	p, err := eval.NewProgram("t", `sequence
	|evt.name = 'a' and evt.pid = 1| by evt.tid
	|evt.name = 'b'| by evt.tid
	`, eval.WithModel(New()))
	require.NoError(t, err)
	require.NotNil(t, p.GetSequence())
	step := p.GetSequence().Step(0)

	// the first operand of the step is false, so the tree never gets to the
	// link field, and the engine has to ask for it
	ctx := eval.AcquireEvalCtx()
	assert.False(t, step.Eval(evt, ctx))
	assert.NotContains(t, ctx.Values, "evt.tid")

	assert.Equal(t, uint32(2048), step.LinkID(evt, ctx))
	assert.Equal(t, uint32(2048), ctx.Values["evt.tid"])
}

// treeGen generates random boolean expressions over the fields that exist on
// every platform. The operators and the operand types are mixed on purpose,
// so the expressions are undefined or constant often enough to exercise the
// corner cases of the three-state logic, not only the happy path.
type treeGen struct{ r *rand.Rand }

var (
	genStrFields = []string{"evt.name", "evt.category", "evt.host", "evt.time", "evt.date", "evt.date.tz", "evt.date.weekday", "evt.desc"}
	genIntFields = []string{"evt.pid", "evt.tid", "evt.cpu", "evt.seq", "evt.nparams", "evt.time.h", "evt.date.m", "evt.date.y", "evt.time.ns"}
	// genUndefFields have the operand type for which the parser accepts the
	// string operators, so the operator is undefined for the value at runtime
	genUndefFields = []string{"evt.pid", "evt.tid"}
	genStrings     = []string{"kitty", "", "KITTY", "Tuesday", "2026-11-24", "11:31:05", "UTC", "kit", "tty", "*itt*", "x"}
	genStrOps      = []string{"=", "!=", "~=", "contains", "icontains", "startswith", "istartswith", "endswith", "iendswith", "matches", "imatches"}
	genIntOps      = []string{"=", "!=", "<", "<=", ">", ">="}
)

func (g treeGen) pick(s []string) string { return s[g.r.Intn(len(s))] }

func (g treeGen) literalList() string {
	n := 1 + g.r.Intn(3)
	var b strings.Builder
	b.WriteByte('(')
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "'%s'", g.pick(genStrings))
	}
	b.WriteByte(')')
	return b.String()
}

func (g treeGen) leaf() string {
	switch g.r.Intn(9) {
	case 0:
		return g.pick([]string{"true", "false"})
	case 1, 2, 3:
		return fmt.Sprintf("%s %s '%s'", g.pick(genStrFields), g.pick(genStrOps), g.pick(genStrings))
	case 4:
		return fmt.Sprintf("%s in %s", g.pick(genStrFields), g.literalList())
	case 5, 6:
		return fmt.Sprintf("%s %s %d", g.pick(genIntFields), g.pick(genIntOps), []int{0, 1, 3, 7, 11, 1023, 2048, 2026}[g.r.Intn(8)])
	case 7:
		// the operator isn't defined for the operand type
		return fmt.Sprintf("%s %s %d", g.pick(genUndefFields), g.pick(genStrOps[3:]), g.r.Intn(5))
	default:
		return fmt.Sprintf("%s %s %s", g.pick(genIntFields), g.pick(genIntOps), g.pick(genIntFields))
	}
}

func (g treeGen) expr(depth int) string {
	if depth == 0 || g.r.Intn(4) == 0 {
		return g.leaf()
	}
	switch g.r.Intn(5) {
	case 0:
		return "not " + g.paren(depth-1)
	case 1:
		return g.paren(depth - 1)
	case 2:
		return fmt.Sprintf("%s or %s", g.expr(depth-1), g.expr(depth-1))
	default:
		return fmt.Sprintf("%s and %s", g.expr(depth-1), g.expr(depth-1))
	}
}

func (g treeGen) paren(depth int) string { return "(" + g.expr(depth) + ")" }

func (g treeGen) event() *event.Event {
	ts := time.Date(2020+g.r.Intn(10), time.Month(1+g.r.Intn(12)), 1+g.r.Intn(28), g.r.Intn(24), g.r.Intn(60), g.r.Intn(60), g.r.Intn(1000), time.UTC)
	return &event.Event{
		Seq: uint64(g.r.Intn(12)), PID: []uint32{0, 1, 1023, 2048}[g.r.Intn(4)], Tid: []uint32{0, 3, 2048}[g.r.Intn(3)],
		CPU: uint8(g.r.Intn(12)), Host: g.pick(genStrings), Timestamp: ts,
	}
}

// TestTreeMatchesRecordedResults evaluates the random expressions on the random
// events, and compares the results with the recorded ones. The results were
// recorded from the evaluation of the AST that the tree has replaced, so any
// change in how the expressions are evaluated has to be explained.
func TestTreeMatchesRecordedResults(t *testing.T) {
	data, err := os.ReadFile("testdata/tree.golden")
	require.NoError(t, err)

	var checked int
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var (
			seed int64
			bits string
		)
		_, err := fmt.Sscanf(line, "%d %s", &seed, &bits)
		require.NoError(t, err)

		g := treeGen{r: rand.New(rand.NewSource(seed))}
		expr := g.expr(1 + g.r.Intn(4))
		p, err := eval.NewProgram("golden", expr, eval.WithModel(New()))
		require.NoError(t, err, "seed %d: %s", seed, expr)

		for i := 0; i < len(bits); i++ {
			evt := g.event()
			got, _ := evalProgram(p, evt)
			if want := bits[i] == '1'; got != want {
				t.Fatalf("seed %d: %q on %+v: recorded %v, got %v", seed, expr, evt, want, got)
			}
		}
		checked++
	}
	assert.Equal(t, 1500, checked)
}

func TestSequenceStepsAreEvaluatedByPosition(t *testing.T) {
	evt := treeTestEvent()
	p, err := eval.NewProgram("t", `sequence
	|evt.pid = 1| by evt.tid
	|evt.pid = 1023| by evt.tid
	`, eval.WithModel(New()))
	require.NoError(t, err)
	ctx := eval.AcquireEvalCtx()

	seq := p.GetSequence()
	require.NotNil(t, seq)
	require.Equal(t, 2, seq.Len())
	assert.False(t, seq.Step(0).Eval(evt, ctx))
	assert.True(t, seq.Step(1).Eval(evt, ctx))
	assert.Equal(t, 1, seq.Step(1).Pos())

	// the root of a sequence isn't a predicate
	assert.Nil(t, p.GetPredicate())
}

func TestRootOfAProgramThatIsNotASequence(t *testing.T) {
	p, err := eval.NewProgram("t", `evt.pid = 1023`, eval.WithModel(New()))
	require.NoError(t, err)
	assert.Nil(t, p.GetSequence())
	require.NotNil(t, p.GetPredicate())
	assert.True(t, p.GetPredicate().Eval(treeTestEvent(), eval.AcquireEvalCtx()))
}

func TestSequenceDeclaresTheJoinAndTheBoundFields(t *testing.T) {
	ts := newTypes(t)
	// the link of the sequence applies to every step
	p, err := eval.NewProgram("t", fmt.Sprintf(`sequence by ps.pid
	|evt.name = '%s'| as e1
	|evt.name = '%s' and ps.name = $e1.ps.name|
	`, ts.an, ts.bn), eval.WithModel(New()))
	require.NoError(t, err)
	seq := p.GetSequence()
	assert.False(t, seq.Unique())
	assert.True(t, seq.Step(0).HasLink() && seq.Step(1).HasLink())
	assert.False(t, seq.Step(0).HasBound())
	assert.True(t, seq.Step(1).HasBound())

	// bound fields without a link can't be joined, so the chains are unique
	p, err = eval.NewProgram("t", fmt.Sprintf(`sequence
	|evt.name = '%s'| as e1
	|evt.name = '%s' and ps.name = $e1.ps.name|
	`, ts.an, ts.bn), eval.WithModel(New()))
	require.NoError(t, err)
	assert.True(t, p.GetSequence().Unique())
	assert.False(t, p.GetSequence().Step(1).HasLink())

	// each step has its own scope
	assert.Equal(t, eval.Scope{ts.a}, p.GetSequence().Step(0).Scope())
	assert.Equal(t, eval.Scope{ts.b}, p.GetSequence().Step(1).Scope())
}

func TestStepEvalBoundResolvesTheFieldsFromTheChain(t *testing.T) {
	p, err := eval.NewProgram("t", `sequence
	|evt.pid = 1| as e1
	|evt.pid = $e1.evt.pid|
	`, eval.WithModel(New()))
	require.NoError(t, err)
	step := p.GetSequence().Step(1)
	first, second := treeTestEvent(), treeTestEvent()
	first.PID, second.PID = 7, 7
	ctx := eval.AcquireEvalCtx()

	assert.True(t, step.EvalBound(second, []*event.Event{first}, ctx))
	// the bound values don't leak into the next evaluation
	assert.NotContains(t, ctx.Values, "$e1.evt.pid")

	// the context caches the extracted fields, so each event gets its own
	second.PID = 8
	assert.False(t, step.EvalBound(second, []*event.Event{first}, eval.AcquireEvalCtx()))
}

func TestSequenceRejectsInvalidAliases(t *testing.T) {
	_, err := eval.NewProgram("t", `sequence
	|evt.name = 'a'| as e1
	|evt.name = 'b' and evt.pid = $e2.evt.pid|
	`, eval.WithModel(New()))
	require.ErrorContains(t, err, "step 2: bound field $e2.evt.pid references an unknown or a later sequence alias $e2")

	_, err = eval.NewProgram("t", `sequence
	|evt.name = 'a'| as e1
	|evt.name = 'b'| as e1
	`, eval.WithModel(New()))
	require.ErrorContains(t, err, "step 2: duplicate alias $e1")
}

func TestPredicateIsSkippedOutsideOfItsScope(t *testing.T) {
	ts := newTypes(t)
	expr := fmt.Sprintf(`evt.name = '%s' or evt.pid = 1023`, ts.an)
	evt := treeTestEvent()
	evt.Type = ts.b

	// the scope is unbounded because of the second operand, so nothing is skipped
	p, err := eval.NewProgram("t", expr, eval.WithEventScopeEval(), eval.WithModel(New()))
	require.NoError(t, err)
	assert.True(t, p.GetPredicate().Scope().IsUnbounded())
	assert.True(t, p.GetPredicate().Eval(evt, eval.AcquireEvalCtx()))

	p, err = eval.NewProgram("t", fmt.Sprintf(`evt.name = '%s' and evt.pid = 1023`, ts.an), eval.WithEventScopeEval(), eval.WithModel(New()))
	require.NoError(t, err)
	assert.Equal(t, eval.Scope{ts.a}, p.GetPredicate().Scope())

	// the event of another type is false, and its fields aren't even extracted
	ctx := eval.AcquireEvalCtx()
	assert.False(t, p.GetPredicate().Eval(evt, ctx))
	assert.Empty(t, ctx.Values)

	evt.Type = ts.a
	assert.True(t, p.GetPredicate().Eval(evt, eval.AcquireEvalCtx()))
}
