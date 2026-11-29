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
	"strings"
	"time"

	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
	"github.com/rabbitstack/fibratus/pkg/event"
)

// Sequence is the compiled sequence expression. It is the root of a sequence
// program, and holds the compiled steps together with everything the steps
// declare: the join link, the bound fields and the event types they can match.
//
// A Sequence is immutable. The chains of events that advance through the steps,
// are driven by the sequence engine.
type Sequence struct {
	maxSpan time.Duration
	steps   []Step
	// unique is set if a step references the events of the previous steps without
	// a join link, so the chains can't be told apart by a link and each of them
	// has to be matched on its own.
	unique bool
}

func (*Sequence) String() string { return "SEQUENCE" }

// MaxSpan is the time a chain of events has to complete the sequence in,
// counted from the first event of the chain. Zero means there is no deadline.
func (s *Sequence) MaxSpan() time.Duration { return s.maxSpan }

// Len returns the number of steps.
func (s *Sequence) Len() int { return len(s.steps) }

// Step returns the step at the position.
func (s *Sequence) Step(pos int) *Step { return &s.steps[pos] }

// Unique indicates that the chains can't be joined by a link.
func (s *Sequence) Unique() bool { return s.unique }

// Step is a single step of the sequence.
type Step struct {
	pos   int
	link  *ast.SequenceLink
	bound []boundRef

	pred *Predicate
	extr *extractor
}

// boundRef is the reference to the field of an event matched by a previous
// step, e.g. $e1.ps.sid.
type boundRef struct {
	// key is the bound literal as written in the expression
	key   string
	field Field
	// stage is the position of the step that declares the alias
	stage int
}

// Pos returns the position of the step in the sequence.
func (s *Step) Pos() int { return s.pos }

// Scope is the set of event types the step can match.
func (s *Step) Scope() Scope { return s.pred.scope }

// HasLink indicates that the events of the step are joined by a link,
// which is declared by the step, or by the sequence for all the steps.
func (s *Step) HasLink() bool { return s.link != nil }

// HasBound indicates that the step references the events of the previous steps.
func (s *Step) HasBound() bool { return len(s.bound) > 0 }

// Eval reports whether the event satisfies the step. The bound fields of the
// step, if any, are read from the context as they were left by EvalBound.
func (s *Step) Eval(evt *event.Event, ctx *EvalCtx) bool {
	return s.pred.Eval(evt, ctx)
}

// LinkID extracts the fields of the link from the event, and returns the value
// that the events are joined by. The tree extracts a field only when it reaches
// it, but the link is needed no matter what the step expression evaluates to.
func (s *Step) LinkID(evt *event.Event, ctx *EvalCtx) any {
	if s.link == nil {
		return nil
	}
	ctx.Evt = evt
	for _, linkField := range s.link.Fields {
		if f := s.extr.byKey(linkField.String()); f != nil {
			ctx.put(f, s.extr)
		}
	}
	return MakeSequenceLinkID(ctx, s.link)
}

// EvalBound evaluates the step with the bound fields resolved from the events
// of the chain, which are indexed by the position of the step that matched them.
func (s *Step) EvalBound(evt *event.Event, chain []*event.Event, ctx *EvalCtx) bool {
	for _, ref := range s.bound {
		if ref.stage >= len(chain) {
			continue
		}
		ctx.Values[ref.key] = s.extr.Extract(ref.field, chain[ref.stage])
	}
	defer func() {
		for _, ref := range s.bound {
			delete(ctx.Values, ref.key)
		}
	}()
	return s.Eval(evt, ctx)
}

// CompileSequence compiles every step of the sequence, and resolves the bound
// fields against the aliases declared by the preceding steps.
func CompileSequence(expr *ast.SequenceExpr, extr *extractor, scopeEval bool) (*Sequence, error) {
	seq := &Sequence{
		maxSpan: expr.MaxSpan,
		steps:   make([]Step, len(expr.Steps)),
	}

	aliases := make(map[string]int)

	for pos := range expr.Steps {
		def := &expr.Steps[pos]
		link := expr.By
		if link == nil {
			link = def.By
		}
		bound, err := boundRefs(def.Expr, aliases)
		if err != nil {
			return nil, fmt.Errorf("step %d: %w", pos+1, err)
		}
		seq.steps[pos] = Step{
			pos:   pos,
			link:  link,
			bound: bound,
			pred:  CompilePredicate(def.Expr, extr, scopeEval),
			extr:  extr,
		}
		if pos > 0 && link == nil && len(bound) > 0 {
			seq.unique = true
		}

		if def.BareVariable != "" {
			alias := strings.TrimPrefix(def.BareVariable, "$")
			if _, ok := aliases[alias]; ok {
				return nil, fmt.Errorf("step %d: duplicate alias $%s", pos+1, alias)
			}
			aliases[alias] = pos
		}
	}
	return seq, nil
}

// boundRefs collects the bound fields the step expression references. The
// aliases are the ones declared by the preceding steps.
func boundRefs(expr ast.Expr, aliases map[string]int) ([]boundRef, error) {
	var (
		refs []boundRef
		seen = make(map[string]struct{})
		err  error
	)
	ast.WalkFunc(expr, func(n ast.Node) {
		f, ok := n.(*ast.BoundFieldLiteral)
		if !ok || err != nil {
			return
		}
		if _, ok := seen[f.Value]; ok {
			return
		}
		seen[f.Value] = struct{}{}
		alias := strings.TrimPrefix(f.BoundVar.Value, "$")
		stage, ok := aliases[alias]
		if !ok {
			err = fmt.Errorf("bound field %s references an unknown or a later sequence alias $%s", f.Value, alias)
			return
		}
		refs = append(refs, boundRef{
			key:   f.Value,
			field: NewField(f.Field.Field, f.Field.Value, f.Field.Arg),
			stage: stage,
		})
	})
	return refs, err
}
