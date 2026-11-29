/*
 * Copyright 2021-2026 by Nedim Sabic Sabic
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
	"slices"

	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
	"github.com/rabbitstack/fibratus/pkg/compiler/macro"
	"github.com/rabbitstack/fibratus/pkg/compiler/parser"
	"github.com/rabbitstack/fibratus/pkg/event"
)

// Program evaluates a rule expression against events.
//
// A Program is immutable once constructed, so it is safe for concurrent
// use as long as each goroutine brings its own EvalCtx and the evaluators
// are themselves safe for concurrent use.
type Program struct {
	// ID identifies the evaluator, typically the rule or filter name.
	ID string

	expr ast.Expr

	fields   Fields
	segments Segments

	evalOpts options

	// scope is the set of event types the expression can possibly match.
	scope Scope

	// extractor reads the field values from events through the typed
	// evaluators of the fields of the expression.
	extractor *extractor

	// cond is the compiled expression. The condition can be a Predicate or
	// a Sequence if the expression is one.
	cond Condition
}

// ErrNoModel is returned when the program is created without a model.
var ErrNoModel = errors.New("the program requires a model")

// Option configures the evaluator.
type Option func(*options)

type options struct {
	model     Model
	macros    *macro.Store
	scopeEval bool
}

// WithMacros makes the macros from the store available to the expression.
// The macro references are expanded right after parsing.
func WithMacros(macros *macro.Store) Option {
	return func(o *options) { o.macros = macros }
}

// WithModel sets the model that creates the evaluators of the fields. The
// model is required, since the program can't read a field without it.
func WithModel(model Model) Option {
	return func(o *options) { o.model = model }
}

// WithEventScopeEval short-circuits the evaluation to false for events whose
// type is outside the scope of the expression, skipping field extraction.
func WithEventScopeEval() Option {
	return func(o *options) { o.scopeEval = true }
}

// NewProgram parses the expression, expands the macros if the macro
// store is given, and collects the fields used by the expression.
func NewProgram(id string, expression string, opts ...Option) (*Program, error) {
	var o options
	for _, opt := range opts {
		opt(&o)
	}

	if o.model == nil {
		return nil, ErrNoModel
	}

	var err error
	var expr ast.Expr
	if o.macros != nil {
		expr, err = parser.Parse(expression, parser.WithMacroResolver(o.macros))
		if err != nil {
			return nil, err
		}
		expr, err = o.macros.Expand(expr)
	} else {
		expr, err = parser.Parse(expression)
	}
	if err != nil {
		return nil, err
	}

	p := &Program{
		ID:       id,
		evalOpts: o,
		expr:     expr,
		scope:    NewScope(expr),
	}

	ast.WalkFunc(expr, p.visit)

	p.extractor = newExtractor(o.model, p.fields, p.segments)
	p.cond, err = CompileCondition(expr, p.extractor, o.scopeEval)
	if err != nil {
		return nil, err
	}

	return p, nil
}

// GetPredicate returns the compiled expression that a single event satisfies,
// or nil if the expression is a sequence.
func (p *Program) GetPredicate() *Predicate {
	pred, _ := p.cond.(*Predicate)
	return pred
}

// GetSequence returns the compiled sequence, or nil if the expression isn't one.
func (p *Program) GetSequence() *Sequence {
	seq, _ := p.cond.(*Sequence)
	return seq
}

// Extract extracts the values of all the fields referenced by the expression
// from the event into the eval context, so they can be used before the evaluation.
func (p *Program) Extract(evt *event.Event, ctx *EvalCtx) {
	p.extractor.extractAll(evt, ctx)
}

// GetExpr returns the raw AST expression.
func (p *Program) GetExpr() ast.Expr {
	return p.expr
}

// GetScope returns all event types that an event can match.
func (p *Program) GetScope() Scope {
	return p.scope
}

// GetEventTypes returns all event types reachable in the expression.
// Alias for event scopes.
func (p *Program) GetEventTypes() []event.Type {
	return p.scope
}

// GetFields returns the unique fields referenced by the expression.
func (p *Program) GetFields() []Field {
	return p.fields
}

// GetBoundFields returns the unique fields the expression references
// through the bound variables of the sequence steps.
func (p *Program) GetBoundFields() []Field {
	return slices.DeleteFunc(slices.Clone(p.fields), func(f Field) bool {
		return !f.IsBound()
	})
}

// visit records the fields and segments the expression refers to, so they
// can be extracted from the event before the evaluation. It is meant to be
// called for every node of the expression through ast.WalkFunc.
func (p *Program) visit(n ast.Node) {
	switch n := n.(type) {
	case *ast.FieldLiteral:
		p.fields.Add(n.Field, n.Value, n.Arg)
	case *ast.BoundFieldLiteral:
		// Walk doesn't descend into the bound literal, so the inner field
		// has to be recorded here. Otherwise, a bound field such as
		// $e1.ps.pe.imphash would never tell which PE directories to parse
		if n.Field != nil {
			p.fields.AddBound(n.Field.Field, n.Field.Value, n.Field.Arg, n.BoundVar.Value)
		}
	case *ast.BoundSegmentLiteral:
		//e.segments.Add(Segment{BoundVar: n.BoundVar.Value, Name: n.Segment})
	case *ast.SequenceExpr:
		// the `by` fields aren't nodes of the tree, so Walk never reaches them
		if n.By != nil {
			for _, f := range n.By.Fields {
				p.fields.Add(f.Field, f.Value, f.Arg)
			}
		}
		for _, step := range n.Steps {
			if step.By == nil {
				continue
			}
			for _, f := range step.By.Fields {
				p.fields.Add(f.Field, f.Value, f.Arg)
			}
		}
	}
}
