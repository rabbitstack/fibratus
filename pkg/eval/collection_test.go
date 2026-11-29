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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func seg(variable, name string, s fields.Segment) *ast.BoundSegmentLiteral {
	return &ast.BoundSegmentLiteral{Value: variable + "." + name, BoundVar: ast.BareBoundVariableLiteral{Value: variable}, Segment: s}
}

// foreachOf compiles the foreach function over the collection.
func foreachOf(t *testing.T, collection any, variable string, predicate ast.Expr) *ForeachEvaluator {
	t.Helper()
	fn := &ast.Function{Name: "FOREACH", Args: []ast.Expr{
		&ast.FieldLiteral{Value: "ps.name"},
		&ast.BareBoundVariableLiteral{Value: variable},
		predicate,
	}}
	ev, err := newForeach(fn, &extractor{})
	require.NoError(t, err)
	e := ev.(*ForeachEvaluator)
	e.Iterable = &ConstEvaluator{Value: collection}
	e.run = stringsOf(e.Iterable).loop(e.Variable, e.Segments)
	return e
}

func TestForeachStrings(t *testing.T) {
	pred := bin(lexer.IMatches, &ast.BareBoundVariableLiteral{Value: "$s"}, &ast.StringLiteral{Value: "*NTDLL.dll"})

	ctx := AcquireEvalCtx()
	e := foreachOf(t, []string{"a.dll", "C:\\Windows\\ntdll.dll"}, "$s", pred)
	assert.Equal(t, true, e.Eval(ctx))

	e = foreachOf(t, []string{"a.dll", "b.dll"}, "$s", pred)
	assert.Equal(t, false, e.Eval(ctx))

	// nothing to iterate, or the collection can't be iterated
	assert.Equal(t, false, foreachOf(t, []string{}, "$s", pred).Eval(ctx))
	assert.Equal(t, false, foreachOf(t, nil, "$s", pred).Eval(ctx))
	assert.Equal(t, false, foreachOf(t, 42, "$s", pred).Eval(ctx))
}

// The values of the element must not outlive the loop, since the context is shared
// with the rest of the rules evaluated for the event.
func TestForeachUnbindsTheElement(t *testing.T) {
	pred := bin(lexer.Eq, &ast.BareBoundVariableLiteral{Value: "$s"}, &ast.StringLiteral{Value: "b"})
	ctx := AcquireEvalCtx()
	e := foreachOf(t, []string{"a", "b", "c"}, "$s", pred)
	assert.Equal(t, true, e.Eval(ctx))
	assert.NotContains(t, ctx.Values, "$s")
}
