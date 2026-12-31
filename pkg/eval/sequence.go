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
	"slices"
	"strings"
	"time"

	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
	"github.com/rabbitstack/fibratus/pkg/compiler/lexer"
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
	// links are the evaluators of the link fields
	links []Evaluator

	pred *Predicate
	// pre and rest split the conjunction of a step with bound fields. The pre
	// part doesn't reference the chain, so it is evaluated once per event instead
	// of once per pending chain. The rest holds the conjuncts with bound fields.
	// Both are nil if the step has no bound fields, or the split isn't possible.
	pre, rest *Predicate

	// join is the equality between a field of the event and a bound field, which
	// the pending chains can be indexed by. It is nil if the step has a link, or
	// has no such equality among the conjuncts of the expression.
	join *equiJoin
}

// equiJoin is the conjunct of the step that has the form `field = $alias.field`.
type equiJoin struct {
	// event reads the field of the event the step is evaluated for
	event Evaluator
	// ref is the bound field of the chain
	ref boundRef
}

// KeyState tells how a value maps to the key the pending chains are indexed by.
type KeyState uint8

const (
	// KeyScan means the value can't be indexed, so every chain has to be tried.
	KeyScan KeyState = iota
	// KeyNever means the value is undefined, which is never equal to anything.
	KeyNever
	// KeyOK means the value is the valid key.
	KeyOK
)

// boundRef is the reference to the field of an event matched by a previous
// step, e.g. $e1.ps.sid.
type boundRef struct {
	// key is the bound literal as written in the expression
	key   string
	field Field
	// stage is the position of the step that declares the alias
	stage int
	eval  Evaluator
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

// LinksParent indicates that the step joins the events on the fields
// of the parent process, e.g. ps.parent.uuid.
func (s *Step) LinksParent() bool {
	if s.link == nil {
		return false
	}
	for _, f := range s.link.Fields {
		if strings.HasPrefix(f.Value, "ps.parent.") {
			return true
		}
	}
	return false
}

// LinksProcess indicates that the step joins the events on a field that
// identifies a process or a thread, e.g. ps.uuid or thread.pid.
func (s *Step) LinksProcess() bool {
	if s.link == nil {
		return false
	}
	for _, f := range s.link.Fields {
		switch f.Value[strings.LastIndexByte(f.Value, '.')+1:] {
		case "pid", "ppid", "tid", "uuid":
			return true
		}
	}
	return false
}

// Eval reports whether the event satisfies the step. The bound fields of the
// step, if any, are read from the context as they were left by EvalBound.
func (s *Step) Eval(evt *event.Event, ctx *Context) bool {
	return s.pred.Eval(evt, ctx)
}

// LinkID extracts the fields of the link from the event, and returns the value
// that the events are joined by. The tree extracts a field only when it reaches
// it, but the link is needed no matter what the step expression evaluates to.
// The step without the link returns the undefined key.
func (s *Step) LinkID(evt *event.Event, ctx *Context) LinkKey {
	if s.link == nil {
		return LinkKey{}
	}
	ctx.Evt, ctx.Resolvers = evt, s.pred.resolvers
	if len(s.links) == 1 {
		// the common links are read without boxing the value
		switch ev := s.links[0].(type) {
		case *Uint64Evaluator:
			return LinkKey{n: ev.Value(ctx), kind: linkUnsigned}
		case *Uint32Evaluator:
			return LinkKey{n: uint64(ev.Value(ctx)), kind: linkUnsigned}
		case *StringEvaluator:
			return LinkKey{s: ev.Value(ctx), kind: linkString}
		}
		return linkKeyOf(s.links[0].Eval(ctx))
	}
	values := make([]any, len(s.links))
	for i, ev := range s.links {
		values[i] = ev.Eval(ctx)
	}
	return LinkKey{s: makeLinkID(values), kind: linkCompound}
}

// inScope tells if the step can match the event type.
func (s *Step) inScope(evt *event.Event) bool {
	return !s.pred.scopeEval || s.pred.scope.Contains(evt.Type)
}

// Indexed tells if the pending chains can be indexed by the value of the bound
// field that the step compares for equality with a field of the event.
func (s *Step) Indexed() bool { return s.join != nil }

// EventKey returns the key of the event that finds the chains the step can
// advance. The chain key is the same if the equality holds.
func (s *Step) EventKey(evt *event.Event, ctx *Context) (any, KeyState) {
	ctx.Evt, ctx.Resolvers = evt, s.pred.resolvers
	return joinKey(s.join.event.Eval(ctx))
}

// ChainKey returns the key the chain is indexed by.
func (s *Step) ChainKey(chain []*event.Event) (any, KeyState) {
	if s.join.ref.stage >= len(chain) {
		return nil, KeyScan
	}
	bound := AcquireCtx()
	defer bound.Release()
	bound.Evt, bound.Resolvers = chain[s.join.ref.stage], s.pred.resolvers
	return joinKey(s.join.ref.eval.Eval(bound))
}

// joinKey normalizes the value, so the values that are equal for the
// comparison operator have the same key. The numbers are equal by value
// whatever their types, but the value of another type never equals them.
func joinKey(v any) (any, KeyState) {
	if v == nil {
		return nil, KeyNever
	}
	if str, ok := v.(string); ok {
		return str, KeyOK
	}
	n, _, ok := toNumber(v)
	switch {
	case !ok || n.kind == kindFloat:
		return nil, KeyScan
	case n.kind == kindUnsigned:
		return n.u, KeyOK
	case n.i < 0:
		return n.i, KeyOK
	}
	return uint64(n.i), KeyOK
}

// Accepts reports whether the event satisfies the part of the step that doesn't
// reference the events of the chain. The event that doesn't can't advance any
// chain, so the chains don't have to be tried. It is the caller's job to
// evaluate the steps without bound fields with Eval instead.
func (s *Step) Accepts(evt *event.Event, ctx *Context) bool {
	if !s.inScope(evt) {
		return false
	}
	return s.pre == nil || s.pre.Eval(evt, ctx)
}

// absent is the value of the bound field whose event isn't in the chain.
type absent struct{}

// BoundValues evaluates the bound fields against the events of the chain, which
// are indexed by the position of the step that matched them. The events of a
// chain don't change, so the values can be kept for as long as the chain waits.
// A bound field is read with a context of its own, since the values the
// evaluators keep in the context belong to the event they were computed for.
func (s *Step) BoundValues(chain []*event.Event) []any {
	vals := make([]any, len(s.bound))
	for i, ref := range s.bound {
		if ref.stage >= len(chain) {
			vals[i] = absent{}
			continue
		}
		bound := AcquireCtx()
		bound.Evt, bound.Resolvers = chain[ref.stage], s.pred.resolvers
		vals[i] = ref.eval.Eval(bound)
		bound.Release()
	}
	return vals
}

// EvalBound evaluates the step with the bound fields resolved from the events
// of the chain.
func (s *Step) EvalBound(evt *event.Event, chain []*event.Event, ctx *Context) bool {
	return s.evalBound(evt, s.BoundValues(chain), ctx, s.pred)
}

// EvalChain evaluates what is left of the step once Accepts passed, which is
// the part that references the events of the chain. The values are the ones
// BoundValues returned for the chain. It is the same as EvalBound for the step
// that can't be split.
func (s *Step) EvalChain(evt *event.Event, vals []any, ctx *Context) bool {
	if s.rest == nil {
		return s.evalBound(evt, vals, ctx, s.pred)
	}
	return s.evalBound(evt, vals, ctx, s.rest)
}

func (s *Step) evalBound(evt *event.Event, vals []any, ctx *Context, pred *Predicate) bool {
	for i, ref := range s.bound {
		if _, skip := vals[i].(absent); !skip {
			ctx.Values[ref.key] = vals[i]
		}
	}
	defer func() {
		for _, ref := range s.bound {
			delete(ctx.Values, ref.key)
		}
	}()
	return pred.Eval(evt, ctx)
}

// splitBound splits the top-level conjunction of the expression into the
// conjuncts that don't reference bound fields and those that do. It returns
// nil expressions if either of the parts is empty.
func splitBound(expr ast.Expr) (pre, rest ast.Expr) {
	var free, bound []ast.Expr
	for _, c := range flattenAnd(expr, nil) {
		refs := false
		ast.WalkFunc(c, func(n ast.Node) {
			if _, ok := n.(*ast.BoundFieldLiteral); ok {
				refs = true
			}
		})
		if refs {
			bound = append(bound, c)
		} else {
			free = append(free, c)
		}
	}
	if len(free) == 0 || len(bound) == 0 {
		return nil, nil
	}
	return andAll(free), andAll(bound)
}

// flattenAnd collects the operands of the AND operators and parentheses.
func flattenAnd(e ast.Expr, out []ast.Expr) []ast.Expr {
	switch n := e.(type) {
	case *ast.ParenExpr:
		return flattenAnd(n.Expr, out)
	case *ast.BinaryExpr:
		if n.Op == lexer.And {
			return flattenAnd(n.RHS, flattenAnd(n.LHS, out))
		}
	}
	return append(out, e)
}

// andAll joins the expressions with the AND operator, preserving their order.
func andAll(exprs []ast.Expr) ast.Expr {
	e := exprs[0]
	for _, r := range exprs[1:] {
		e = &ast.BinaryExpr{Op: lexer.And, LHS: e, RHS: r}
	}
	return e
}

// CompileSequence compiles every step of the sequence, and resolves the bound
// fields against the aliases declared by the preceding steps.
func CompileSequence(expr *ast.SequenceExpr, model Model, resolvers *Resolvers, scopeEval bool) (*Sequence, error) {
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
			return nil, fmt.Errorf("invalid sequence bound refs: step: %d: %w", pos+1, err)
		}
		for i := range bound {
			f := bound[i].field
			if bound[i].eval, err = fieldEvaluator(model, f.Name, f.Arg); err != nil {
				return nil, fmt.Errorf("step %d: %w", pos+1, err)
			}
		}
		var links []Evaluator
		if link != nil {
			links = make([]Evaluator, len(link.Fields))
			for i, f := range link.Fields {
				if links[i], err = fieldEvaluator(model, f.Field, f.Arg); err != nil {
					return nil, fmt.Errorf("step %d: %w", pos+1, err)
				}
			}
		}
		pred, err := CompilePredicate(def.Expr, model, resolvers, scopeEval)
		if err != nil {
			return nil, err
		}
		step := Step{
			pos:   pos,
			link:  link,
			bound: bound,
			links: links,
			pred:  pred,
		}
		if len(bound) > 0 {
			step.pre, step.rest = compileSplit(def.Expr, model, resolvers)
			if link == nil {
				step.join = findJoin(def.Expr, bound, model)
			}
		}
		seq.steps[pos] = step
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

// findJoin looks for the conjunct that compares a field of the event with a bound
// field for equality, e.g. file.key = $e1.file.key.
func findJoin(expr ast.Expr, bound []boundRef, model Model) *equiJoin {
	for _, c := range flattenAnd(expr, nil) {
		b, ok := c.(*ast.BinaryExpr)
		if !ok || b.Op != lexer.Eq {
			continue
		}
		for _, sides := range [2][2]ast.Expr{{b.LHS, b.RHS}, {b.RHS, b.LHS}} {
			f, ok := sides[0].(*ast.FieldLiteral)
			if !ok {
				continue
			}
			bf, ok := sides[1].(*ast.BoundFieldLiteral)
			if !ok {
				continue
			}
			i := slices.IndexFunc(bound, func(r boundRef) bool { return r.key == bf.Value })
			if i < 0 {
				continue
			}
			ev, err := fieldEvaluator(model, f.Field, f.Arg)
			if err != nil {
				continue
			}
			return &equiJoin{event: ev, ref: bound[i]}
		}
	}
	return nil
}

// compileSplit compiles the parts of the step expression, see Step.pre. The
// scope is checked by the step. If the expression can't be split, or the
// parts don't compile on their own, the step is evaluated as a whole.
func compileSplit(expr ast.Expr, model Model, resolvers *Resolvers) (pre, rest *Predicate) {
	preExpr, restExpr := splitBound(expr)
	if preExpr == nil {
		return nil, nil
	}
	pre, err := CompilePredicate(preExpr, model, resolvers, false)
	if err != nil {
		return nil, nil
	}
	rest, err = CompilePredicate(restExpr, model, resolvers, false)
	if err != nil {
		return nil, nil
	}
	return pre, rest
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
