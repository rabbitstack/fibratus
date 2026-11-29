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

	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/compiler/lexer"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type lib struct {
	path string
	size uint64
	sig  *string
}

func libs(l ...lib) func(*EvalCtx) []lib { return func(*EvalCtx) []lib { return l } }

func TestIteratedWalk(t *testing.T) {
	ctx := AcquireEvalCtx()
	it := Iterated(libs(lib{path: "a"}, lib{path: "b"}, lib{path: "c"}))

	assert.Equal(t, 3, it.Len(ctx))

	v, ok := it.Front(ctx)
	require.True(t, ok)
	assert.Equal(t, "a", v.path)
	v, _ = it.Next(ctx)
	assert.Equal(t, "b", v.path)
	// At doesn't move the iterator
	v, _ = it.At(ctx, 2)
	assert.Equal(t, "c", v.path)
	v, _ = it.Next(ctx)
	assert.Equal(t, "c", v.path)
	_, ok = it.Next(ctx)
	assert.False(t, ok)
	_, ok = it.At(ctx, -1)
	assert.False(t, ok)
	_, ok = it.At(ctx, 3)
	assert.False(t, ok)

	// Front rewinds
	v, _ = it.Front(ctx)
	assert.Equal(t, "a", v.path)

	_, ok = Iterated(libs()).Front(ctx)
	assert.False(t, ok)
}

// The elements are produced once per event, and the position belongs to the
// context, so two events walk over the iterator independently.
func TestIteratedKeepsStateInTheContext(t *testing.T) {
	calls := 0
	it := Iterated(func(*EvalCtx) []int { calls++; return []int{1, 2, 3} })

	a, b := AcquireEvalCtx(), AcquireEvalCtx()
	it.Front(a)
	it.Next(a)
	it.Front(b)
	v, _ := it.Next(a)
	assert.Equal(t, 3, v)
	v, _ = it.Next(b)
	assert.Equal(t, 2, v)
	assert.Equal(t, 2, calls, "once per context")

	a.Release()
	it.Front(a)
	assert.Equal(t, 3, calls, "the next event produces the elements again")
}

func foreachOverLibs(t *testing.T, ie *IteratorEvaluator[lib], variable string, predicate ast.Expr) *ForeachEvaluator {
	t.Helper()
	e := foreachOf(t, nil, variable, predicate)
	e.Iterable = ie
	e.run = ie.loop(e.Variable, e.Segments)
	return e
}

func libAttrs() Attributes[lib] {
	return Attributes[lib]{
		fields.PathSegment: func(_ *EvalCtx, l lib) any { return l.path },
		fields.SizeSegment: func(_ *EvalCtx, l lib) any { return l.size },
		fields.ModuleSignatureIssuerSegment: func(_ *EvalCtx, l lib) any {
			if l.sig == nil {
				return nil
			}
			return *l.sig
		},
	}
}

func TestForeachOverIterator(t *testing.T) {
	ie := &IteratorEvaluator[lib]{
		Iter:  Iterated(libs(lib{path: "a.dll", size: 10}, lib{path: "b.dll", size: 20})),
		Attrs: libAttrs(),
	}
	pred := bin(lexer.And,
		bin(lexer.Eq, seg("$m", "path", fields.PathSegment), &ast.StringLiteral{Value: "b.dll"}),
		bin(lexer.Eq, seg("$m", "size", fields.SizeSegment), &ast.IntegerLiteral{Value: 20}),
	)
	ctx := AcquireEvalCtx()
	e := foreachOverLibs(t, ie, "$m", pred)
	assert.Equal(t, true, e.Eval(ctx))
	assert.NotContains(t, ctx.Values, "$m.path", "the element doesn't outlive the loop")
	assert.Equal(t, 2, ie.LenHint())

	// the predicate holds for the element that has both attributes
	pred = bin(lexer.And,
		bin(lexer.Eq, seg("$m", "path", fields.PathSegment), &ast.StringLiteral{Value: "a.dll"}),
		bin(lexer.Eq, seg("$m", "size", fields.SizeSegment), &ast.IntegerLiteral{Value: 20}),
	)
	assert.Equal(t, false, foreachOverLibs(t, ie, "$m", pred).Eval(ctx))
}

func TestForeachOverIteratorSkipsTheAttributeTheElementHasNoValueFor(t *testing.T) {
	issuer := "CN=Microsoft"
	ie := &IteratorEvaluator[lib]{
		Iter:  Iterated(libs(lib{path: "a", sig: &issuer}, lib{path: "b"})),
		Attrs: libAttrs(),
	}
	// the second element doesn't inherit the issuer of the first one
	pred := bin(lexer.And,
		bin(lexer.Eq, seg("$m", "path", fields.PathSegment), &ast.StringLiteral{Value: "b"}),
		bin(lexer.Eq, seg("$m", "issuer", fields.ModuleSignatureIssuerSegment), &ast.StringLiteral{Value: issuer}),
	)
	assert.Equal(t, false, foreachOverLibs(t, ie, "$m", pred).Eval(AcquireEvalCtx()))
}

func TestForeachOverIteratorWithSelf(t *testing.T) {
	ie := &IteratorEvaluator[string]{
		Iter: Iterated(func(*EvalCtx) []string { return []string{"x", "y"} }),
		Self: func(_ *EvalCtx, s string) any { return s },
	}
	e := foreachOf(t, nil, "$s", bin(lexer.Eq, &ast.BareBoundVariableLiteral{Value: "$s"}, &ast.StringLiteral{Value: "y"}))
	e.Iterable = ie
	e.run = ie.loop(e.Variable, e.Segments)
	assert.Equal(t, true, e.Eval(AcquireEvalCtx()))
}

func TestForeachOverEmptyIterator(t *testing.T) {
	ie := &IteratorEvaluator[lib]{Iter: Iterated(libs()), Attrs: libAttrs()}
	pred := bin(lexer.Eq, seg("$m", "path", fields.PathSegment), &ast.StringLiteral{Value: "a"})
	assert.Equal(t, false, foreachOverLibs(t, ie, "$m", pred).Eval(AcquireEvalCtx()))
	assert.Equal(t, 0, ie.LenHint())
}

func TestForeachOverIteratorBeginAndEnd(t *testing.T) {
	var began, ended int
	var segs []fields.Segment
	ie := &IteratorEvaluator[lib]{
		Iter:  Iterated(libs(lib{path: "a"})),
		Attrs: libAttrs(),
		Begin: func(_ *EvalCtx, s []fields.Segment) (func(), bool) {
			began++
			segs = s
			return func() { ended++ }, true
		},
	}
	pred := bin(lexer.Eq, seg("$m", "path", fields.PathSegment), &ast.StringLiteral{Value: "a"})
	assert.Equal(t, true, foreachOverLibs(t, ie, "$m", pred).Eval(AcquireEvalCtx()))
	assert.Equal(t, 1, began)
	assert.Equal(t, 1, ended)
	assert.Equal(t, []fields.Segment{fields.PathSegment}, segs)

	// the walk doesn't happen if the walk can't be prepared
	ie.Begin = func(*EvalCtx, []fields.Segment) (func(), bool) { return nil, false }
	assert.Equal(t, false, foreachOverLibs(t, ie, "$m", pred).Eval(AcquireEvalCtx()))
}

func TestForeachOverIteratorHonoursTheGate(t *testing.T) {
	ie := &IteratorEvaluator[lib]{Iter: Iterated(libs(lib{path: "a"})), Attrs: libAttrs()}
	ie.SetAccessible(func(e *event.Event) bool { return e.PID == 1 })
	pred := bin(lexer.Eq, seg("$m", "path", fields.PathSegment), &ast.StringLiteral{Value: "a"})

	ctx := AcquireEvalCtx()
	ctx.Evt = &event.Event{PID: 2}
	assert.Equal(t, false, foreachOverLibs(t, ie, "$m", pred).Eval(ctx))
	ctx.Evt = &event.Event{PID: 1}
	assert.Equal(t, true, foreachOverLibs(t, ie, "$m", pred).Eval(ctx))
}
