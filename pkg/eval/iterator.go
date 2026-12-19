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
	"sync/atomic"

	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/event"
)

// Iterator walks over the elements of a collection that belongs to the
// evaluated event, e.g. the modules of the process. It is the counterpart
// of the iterators of the SECL model of the Datadog agent.
//
// The iterator holds no state of its own. The position is kept in the
// evaluation context, so one iterator is shared by all the goroutines that
// bring their own context, and the elements are produced once per event, not
// once per iteration.
type Iterator[T any] interface {
	// Front returns the first element and rewinds the iterator, so a new
	// walk starts from here. The second result is false if there is none.
	Front(ctx *Context) (T, bool)
	// Next returns the element that follows the one returned last. The
	// second result is false when the elements are exhausted.
	Next(ctx *Context) (T, bool)
	// At returns the element at the position, without moving the iterator.
	At(ctx *Context, i int) (T, bool)
	// Len returns the number of elements.
	Len(ctx *Context) int
}

// Iterated returns the iterator over the elements that list produces for the
// event. The list is called at most once per event, and what it returns is
// not modified. It is how a model turns the way it reads a collection into
// an iterator.
func Iterated[T any](list func(ctx *Context) []T) Iterator[T] {
	return &listIterator[T]{list: list}
}

type listIterator[T any] struct {
	list func(*Context) []T
}

// listState is the state of the iterator for the event under evaluation: the
// elements, which are produced once, and the position of the walk.
type listState[T any] struct {
	items  []T
	pos    int
	loaded bool
}

// reset forgets the elements. The slice belongs to the model, so it is
// dropped and never modified.
func (s *listState[T]) Reset() { *s = listState[T]{} }

func (it *listIterator[T]) state(ctx *Context) *listState[T] {
	s := IteratorState(ctx, it, func() *listState[T] { return new(listState[T]) })
	if !s.loaded {
		s.items = it.list(ctx)
		s.loaded = true
	}
	return s
}

func (it *listIterator[T]) Front(ctx *Context) (T, bool) {
	s := it.state(ctx)
	s.pos = 0
	return s.at(0)
}

func (it *listIterator[T]) Next(ctx *Context) (T, bool) {
	s := it.state(ctx)
	s.pos++
	return s.at(s.pos)
}

func (it *listIterator[T]) At(ctx *Context, i int) (T, bool) { return it.state(ctx).at(i) }

func (it *listIterator[T]) Len(ctx *Context) int { return len(it.state(ctx).items) }

func (s *listState[T]) at(i int) (T, bool) {
	if i < 0 || i >= len(s.items) {
		var zero T
		return zero, false
	}
	return s.items[i], true
}

// Attributes tells how to read the attribute of the element that a segment of
// the bound variable denotes, e.g. the path segment of $mod.path. The table is
// built once by the model. The foreach function picks the getters of the
// segments the predicate reads when the expression is compiled, so nothing
// is looked up per element.
type Attributes[T any] map[fields.Segment]func(*Context, T) any

// IteratorEvaluator is the evaluator of the collection that the foreach function
// iterates over, e.g. the one behind the ps._modules pseudo field.
type IteratorEvaluator[T any] struct {
	// Iter walks over the elements.
	Iter Iterator[T]
	// Attrs are the attributes of the element the segments denote.
	Attrs Attributes[T]
	// Self reads the element when the bound variable stands for it as
	// a whole, e.g. the string of a list of strings. It is optional.
	Self func(*Context, T) any
	// Begin is called before the walk with the segments the predicate reads.
	// It prepares what reading the attributes needs, e.g. opens the process the
	// memory of which is read, and returns the function that releases it. If it
	// returns false, the walk doesn't happen and the function is false. It is
	// optional.
	Begin func(ctx *Context, segments []fields.Segment) (end func(), ok bool)

	// accessible tells whether the collection of the event can be read at
	// all. It is the gate of the source of the field, which the model sets.
	accessible func(*event.Event) bool

	// hint is the largest number of the elements walked over so far
	hint atomic.Int64
}

// SetAccessible sets the function that tells if the collection of the event can
// be read. The walk over a collection that can't be read doesn't happen.
func (e *IteratorEvaluator[T]) SetAccessible(f func(*event.Event) bool) { e.accessible = f }

// Eval returns the iterator. The values of the elements are bound by the
// foreach function, which knows the segments the predicate reads.
func (e *IteratorEvaluator[T]) Eval(*Context) any { return e.Iter }

// LenHint returns the largest number of the elements a walk has seen. It
// tells how big the collections are in practice.
func (e *IteratorEvaluator[T]) LenHint() int { return int(e.hint.Load()) }

// iterable is the collection the foreach function walks over through
// the iterator rather than by the type of the value.
type iterable interface {
	// loop returns the function that evaluates the predicate for the elements
	// until it holds. The attributes of the element the segments denote are
	// bound to the variable before the predicate is evaluated.
	loop(variable string, segments []*ast.BoundSegmentLiteral) func(ctx *Context, predicate Evaluator) bool
}

func (e *IteratorEvaluator[T]) loop(variable string, segments []*ast.BoundSegmentLiteral) func(*Context, Evaluator) bool {
	type getter struct {
		key string
		get func(*Context, T) any
	}
	var getters []getter
	if e.Self != nil {
		getters = append(getters, getter{variable, e.Self})
	}
	seen := make(map[string]bool)
	for _, seg := range segments {
		get, ok := e.Attrs[seg.Segment]
		if !ok || seen[seg.Value] {
			continue
		}
		seen[seg.Value] = true
		getters = append(getters, getter{seg.Value, get})
	}

	read := make([]fields.Segment, 0, len(segments))
	for _, seg := range segments {
		read = append(read, seg.Segment)
	}

	return func(ctx *Context, predicate Evaluator) bool {
		if e.accessible != nil && !e.accessible(ctx.Evt) {
			return false
		}
		if e.Begin != nil {
			end, ok := e.Begin(ctx, read)
			if !ok {
				return false
			}
			if end != nil {
				defer end()
			}
		}
		var n int64
		defer func() {
			if n > e.hint.Load() {
				e.hint.Store(n)
			}
		}()
		for elem, ok := e.Iter.Front(ctx); ok; elem, ok = e.Iter.Next(ctx) {
			n++
			for _, g := range getters {
				// the element that has no value for the attribute
				// must not inherit the one of the previous element
				if v := g.get(ctx, elem); v != nil {
					ctx.Values[g.key] = v
				} else {
					delete(ctx.Values, g.key)
				}
			}
			if matched, _ := predicate.Eval(ctx).(bool); matched {
				return true
			}
		}
		return false
	}
}
