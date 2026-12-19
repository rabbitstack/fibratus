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
	// is missing or the event is of an unrelated type.
	Eval(ctx *Context) any
}

// OperandEvaluator is an evaluator that produces a value for the tree to work with
// such as a field, a constant or a function call. It is the evaluator of what the
// comparisons, the functions and their arguments are made of, in contrast to
// the nodes of the tree, which combine the values into a bool.
type OperandEvaluator = Evaluator

// FunctionEvaluator is an evaluator that produces a value from the function call.
type FunctionEvaluator = Evaluator

// FunctionArgEvaluator is an evaluator for a single function argument.
type FunctionArgEvaluator struct {
	Arg OperandEvaluator
}

func (e *FunctionArgEvaluator) Eval(ctx *Context) any {
	if e.Arg == nil {
		return nil
	}
	return e.Arg.Eval(ctx)
}

func (e *FunctionArgEvaluator) Str(ctx *Context) string {
	if e.Arg == nil {
		return ""
	}
	if f, ok := e.Arg.(*StringEvaluator); ok {
		return f.Value(ctx)
	}
	s, _ := e.Arg.Eval(ctx).(string)
	return s
}

// ConstStr returns the string the argument always evaluates to, if
// the argument is a string literal.
func (e *FunctionArgEvaluator) ConstStr() string {
	if e.Arg == nil {
		return ""
	}
	c, ok := e.Arg.(*ConstEvaluator)
	if !ok {
		return ""
	}
	s, _ := c.Value.(string)
	return s
}

func (e *FunctionArgEvaluator) Int(ctx *Context) int {
	n, _ := e.intVal(ctx)
	return n
}

// intVal returns the integer the argument evaluates to, and false if the value
// isn't an integer.
func (e *FunctionArgEvaluator) intVal(ctx *Context) (int, bool) {
	if e.Arg == nil {
		return 0, false
	}
	switch v := e.Arg.Eval(ctx).(type) {
	case int:
		return v, true
	case int32:
		return int(v), true
	case int64:
		return int(v), true
	case uint32:
		return int(v), true
	case uint64:
		return int(v), true
	}
	return 0, false
}

func (e *FunctionArgEvaluator) Bool(ctx *Context) bool {
	if e.Arg == nil {
		return false
	}
	b, _ := e.Arg.Eval(ctx).(bool)
	return b
}

// FieldEvaluator is the evaluator that reads a field of the type T. The
// evaluators of the common types have a name of their own, e.g. StringEvaluator,
// and the rest, e.g. the evaluator of the process modules, are used by their
// generic name. What they read is up to the Get function.
type FieldEvaluator[T any] struct {
	// Field is the field the evaluator reads.
	Field fields.Field

	// Get returns the value of the field in the event of the context. An evaluator
	// that reads a field with an argument, e.g. ps.envs[winroot], has the argument
	// already, since it is created for the field as it is written in the expression.
	Get func(*Context) T

	// accessible, if set, tells whether the field can have a value for the event,
	// The field isn't read from the event it says no to. The model sets it on the
	// evaluators it hands out, so the evaluator that is built by hand reads whatever
	// Get returns.
	accessible func(*event.Event) bool
}

// Eval returns the value of the field, or the default value if the field is not
// accesible.
func (e *FieldEvaluator[T]) Eval(ctx *Context) any { return e.Value(ctx) }

// Value is Eval without boxing the value into an interface. Boxing a string
// or a slice allocates, so the consumers that know T call Value instead.
func (e *FieldEvaluator[T]) Value(ctx *Context) T {
	if e.accessible != nil && !e.accessible(ctx.Evt) {
		var zero T
		return zero
	}
	return e.Get(ctx)
}

// SetAccessible sets the function that tells whether the field can have a value
// for the event.
func (e *FieldEvaluator[T]) SetAccessible(accessible func(*event.Event) bool) {
	e.accessible = accessible
}

// The evaluators of the fields, by the type of the value they produce.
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

// ConstEvaluator is the evaluator of a literal. It has the same value for
// every event.
type ConstEvaluator struct {
	Value any
}

func (c *ConstEvaluator) Eval(*Context) any { return c.Value }

// ValueEvaluator reads a value that isn't extracted from the evaluated
// event: the field of an event matched by the preceding sequence step, or
// the variable bound by the foreach function. The value is found in the
// context under the variable as it is written in the expression.
type ValueEvaluator struct {
	key string
}

func (v *ValueEvaluator) Eval(ctx *Context) any { return ctx.Values[v.key] }
