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
	"fmt"

	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
)

// ForeachEvaluator evaluates the foreach function, which adds the iteration to the
// rule language. The first argument is the collection, typically yielded by the
// pseudo field, e.g. the process modules, threads, memory mappings or the stack
// frames of the thread. It is also possible to iterate over a plain slice of
// strings. The second argument is the variable bound to every element of the
// collection, and the third argument is the predicate, which accesses the
// element through the variable, usually followed by the segment that denotes the
// attribute of the element. The predicate is evaluated for every element, and the
// function is true if the predicate holds for any of them.
//
// The function doesn't take the value of its predicate as an argument. The
// predicate is compiled once as the evaluator, like the rest of the expression,
// and the variable is bound by writing the attributes of the element the
// predicate reads into the context before it is evaluated. This is why the
// evaluator doesn't evaluate the predicate to a value, but runs it.
//
// The fields from the outer context, such as ps.is_protected, are read from the
// event of the context like anywhere else, so listing them as the optional
// arguments of the function, which is required for the sake of the readers of
// the rule, doesn't change how the predicate is evaluated.
//
// Some examples:
//
//   - Traverses process modules and return true if the module path matches the pattern
//     foreach(ps._modules, $mod, $mod.path imatches '?:\\Windows\\System32\\us?r32.dll')
//
//   - For each process ancestor, checks if the ancestor is services.exe and the current process is protected
//     foreach(ps._ancestors, $proc, $proc.name = 'services.exe' and ps.is_protected, ps.is_protected)
type ForeachEvaluator struct {
	// Iterable evaluates to the collection.
	Iterable OperandEvaluator
	// Variable is the bound variable as written in the expression, e.g. $mod.
	Variable string
	// Predicate is evaluated for every element.
	Predicate Evaluator
	// Segments are the attributes of the element the predicate reads.
	Segments []*ast.BoundSegmentLiteral

	// run walks over the elements. The getters of the segments the predicate
	// reads are picked when the function is compiled.
	run func(*Context, Evaluator) bool
}

func newForeach(expr *ast.Function, model Model) (OperandEvaluator, error) {
	if len(expr.Args) < 3 {
		return nil, fmt.Errorf("foreach function requires 3 argument(s) but %d argument(s) given", len(expr.Args))
	}
	v, ok := expr.Args[1].(*ast.BareBoundVariableLiteral)
	if !ok {
		return nil, fmt.Errorf("the second argument of the foreach function is not a bound variable")
	}
	evalTree := Tree{model: model}
	iter, err := evalTree.compileNode(expr.Args[0])
	if err != nil {
		return nil, err
	}
	pred, err := evalTree.compileNode(expr.Args[2])
	if err != nil {
		return nil, err
	}
	e := &ForeachEvaluator{
		Iterable:  iter,
		Variable:  v.Value,
		Predicate: pred,
	}
	ast.WalkFunc(expr.Args[2], func(n ast.Node) {
		if seg, ok := n.(*ast.BoundSegmentLiteral); ok {
			e.Segments = append(e.Segments, seg)
		}
	})
	it, ok := iterableOf(e.Iterable)
	if !ok {
		it = stringsOf(e.Iterable)
	}
	e.run = it.loop(e.Variable, e.Segments)
	return e, nil
}

func (e *ForeachEvaluator) Eval(ctx *Context) any {
	// the values of the element must not outlive the loop, since the
	// context is shared with the rest of the rules
	defer e.unbind(ctx)
	return e.run(ctx, e.Predicate)
}

// unbind removes the values of the bound element from the context.
func (e *ForeachEvaluator) unbind(ctx *Context) {
	delete(ctx.Values, e.Variable)
	for _, seg := range e.Segments {
		delete(ctx.Values, seg.Value)
	}
}

// iterableOf returns the collection the OperandEvaluator stands for, if the model
// created it as an iterator. The OperandEvaluator reads the field, so the evaluator
// of the field is the one that knows how to walk over the collection.
func iterableOf(op OperandEvaluator) (iterable, bool) {
	it, ok := op.(iterable)
	return it, ok
}

// stringsOf is the collection of the OperandEvaluator that evaluates to a plain list
// of strings, e.g. a field such as ps.modules. The variable stands for the
// string itself.
func stringsOf(op OperandEvaluator) iterable {
	return &IteratorEvaluator[string]{
		Iter: Iterated(func(ctx *Context) []string {
			items, _ := op.Eval(ctx).([]string)
			return items
		}),
		Self: func(_ *Context, s string) any { return s },
	}
}
