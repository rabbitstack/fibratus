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
	"net"
	"time"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/event"
)

// ErrNoEvaluator is returned for a field that nobody reads, so it always
// evaluates to the default value of its type.
var ErrNoEvaluator = errors.New("no evaluator")

// Evaluator is the interface of an evaluator. An evaluator computes a value from
// the event of the evaluation context: a field evaluator reads the value of a
// field, a function evaluator computes it from its arguments, and the nodes of
// the tree of an expression combine the values of their operands. GetEvaluator
// creates the one for a field.
type Evaluator interface {
	// Eval returns the value, or nil if there is none, e.g. the process state
	// is missing or the event is of an unrelated type. The value is never nil
	// otherwise, since it is boxed with its type, so the nil only means there
	// is none.
	Eval(ctx *EvalCtx) any
}

// OperandEvaluator is an evaluator that produces a value for the tree to work with
// such as a field, a constant or a function call. It is the evaluator of what the
// comparisons, the functions and their arguments are made of, in contrast to
// the nodes of the tree, which combine the values into a bool.
type OperandEvaluator = Evaluator

type FunctionEvaluator = Evaluator

// FieldEvaluator is the evaluator that reads a field of the type T. The
// evaluators of the common types have a name of their own, e.g. StringEvaluator,
// and the rest, e.g. the evaluator of the process modules, are used by their
// generic name. What they read is up to the Get function.
type FieldEvaluator[T any] struct {
	// Field is the field the evaluator reads.
	Field fields.Field
	// Get returns the value of the field in the event of the context. The second
	// result is false if the field has no value for the event. An evaluator
	// that reads a field with an argument, e.g. ps.envs[winroot], has the
	// argument already, since it is created for the field as it is written in
	// the expression.
	Get func(*EvalCtx) (T, bool)

	// accessible, if set, tells whether the field can have a value for the event,
	// The field isn't read from the event it says no to. The model sets it on the
	// evaluators it hands out, so the evaluator that is built by hand reads whatever
	// Get returns.
	accessible func(*event.Event) bool
}

// Eval returns the value of the field, or nil if the field has no value, or the
// event can't have it.
func (e *FieldEvaluator[T]) Eval(ctx *EvalCtx) any {
	if e.accessible != nil && !e.accessible(ctx.Evt) {
		return nil
	}
	v, ok := e.Get(ctx)
	if !ok {
		return nil
	}
	return v
}

// SetAccessible sets the function that tells whether the field can have a value
// for the event.
func (e *FieldEvaluator[T]) SetAccessible(accessible func(*event.Event) bool) {
	e.accessible = accessible
}

// The evaluators of the fields, by the type of the value they produce. The
// integer widths are the ones the fields have always been read with, e.g.
// Uint8Evaluator for evt.time.h.
type (
	StringEvaluator      = FieldEvaluator[string]
	BoolEvaluator        = FieldEvaluator[bool]
	Uint8Evaluator       = FieldEvaluator[uint8]
	Uint16Evaluator      = FieldEvaluator[uint16]
	Uint32Evaluator      = FieldEvaluator[uint32]
	Uint64Evaluator      = FieldEvaluator[uint64]
	Int64Evaluator       = FieldEvaluator[int64]
	StringSliceEvaluator = FieldEvaluator[[]string]
	IPEvaluator          = FieldEvaluator[net.IP]
	TimeEvaluator        = FieldEvaluator[time.Time]
	// AnyEvaluator reads the fields whose type depends on the argument or on
	// the event, e.g. evt.arg[name] or ps.envs.
	AnyEvaluator = FieldEvaluator[any]
)
