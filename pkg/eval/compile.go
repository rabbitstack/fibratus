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
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	fuzzysearch "github.com/lithammer/fuzzysearch/fuzzy"
	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/compiler/lexer"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/util/stringcase"
	"github.com/rabbitstack/fibratus/pkg/util/wildcard"
)

// Condition is the root of a compiled rule expression. It is either a
// Predicate, which a single event satisfies, or a Sequence, which is
// satisfied by the events of its steps.
type Condition interface {
	String() string
}

// Predicate is the compiled expression that a single event satisfies, e.g. the
// expression of a direct rule, a filter, or a step of a sequence.
//
// Every node of the tree is an Evaluator that produces a value: a bool, or nil if
// the expression is undefined, e.g. a comparison between incomparable types. The
// tree has to keep the undefined value around, since the nodes above treat it
// differently from false: a nil OperandEvaluator is cast to false only when the other
// OperandEvaluator is a bool, and negating it leaves it undefined.
type Predicate struct {
	root Evaluator

	// scope is the set of event types the expression can possibly match
	scope Scope
	// scopeEval skips the evaluation of the events outside of the scope
	scopeEval bool

	// resolvers the model prepared for the program
	resolvers *Resolvers
}

// CompilePredicate builds the tree of the expression. The logical operators and the
// negation become nodes, the comparison operators become comparison evaluators,
// and the literals and the fields are the operands. The AST of a sequence step
// is compiled the same way, since each step is an ordinary expression.
func CompilePredicate(expr ast.Expr, model Model, resolvers *Resolvers, scopeEval bool) (*Predicate, error) {
	// the field that isn't boolean is never true on its own,
	// so the condition made of it alone would never match
	if f, ok := unparen(expr).(*ast.FieldLiteral); ok && !fields.IsBoolean(f.Field) {
		return nil, fmt.Errorf("%s is not a boolean field. Compare it with a value", f.Field)
	}
	evalTree := Tree{model: model}
	node, err := evalTree.compileNode(expr)
	if err != nil {
		return nil, err
	}
	return &Predicate{root: node, scope: NewScope(expr), resolvers: resolvers, scopeEval: scopeEval}, nil
}

func (*Predicate) String() string { return "PREDICATE" }

// Eval reports whether the event satisfies the expression. The undefined
// value collapses to false.
func (p *Predicate) Eval(evt *event.Event, ctx *Context) bool {
	if p.scopeEval && !p.scope.Contains(evt.Type) {
		return false
	}
	ctx.Evt = evt
	ctx.Resolvers = p.resolvers
	b, ok := p.root.Eval(ctx).(bool)
	return ok && b
}

// Scope is the set of event types the expression can match.
func (p *Predicate) Scope() Scope { return p.scope }

// CompileCondition compiles the root of the program. A sequence is the only expression
// that is not a tree of its own bacuse its root holds the tree of every step.
func (p *Program) CompileCondition(expr ast.Expr, model Model) error {
	var err error
	if seq, ok := expr.(*ast.SequenceExpr); ok {
		p.cond, err = CompileSequence(seq, model, p.resolvers, p.evalOpts.scopeEval)
	} else {
		p.cond, err = CompilePredicate(expr, model, p.resolvers, p.evalOpts.scopeEval)
	}
	return err
}

// unparen strips the parentheses around the expression.
func unparen(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.Expr
	}
}

// Tree is the evaluation tree.
type Tree struct {
	model Model
}

func (t *Tree) compileNode(expr ast.Expr) (Evaluator, error) {
	switch expr := expr.(type) {
	case *ast.ParenExpr:
		return t.compileNode(expr.Expr)
	case *ast.BinaryExpr:
		lhs, err := t.compileNode(expr.LHS)
		if err != nil {
			return nil, err
		}
		rhs, err := t.compileNode(expr.RHS)
		if err != nil {
			return nil, err
		}
		switch expr.Op {
		case lexer.And:
			return &AndNode{lhs: lhs, rhs: rhs}, nil
		case lexer.Or:
			return &OrNode{lhs: lhs, rhs: rhs}, nil
		}
		return t.compileComparison(expr.Op, lhs, rhs), nil
	case *ast.NotExpr:
		return t.compileNotNode(expr)
	}
	return t.compileOperand(expr)
}

func (*Tree) compileComparison(op lexer.Token, lhs, rhs Evaluator) *Comparison {
	c := &Comparison{Op: op, LHS: lhs, RHS: rhs, matcher: newStringMatcher(op)}
	c.lstr, _ = lhs.(*StringEvaluator)
	c.lstrs, _ = lhs.(*StringSliceEvaluator)
	c.lnum = numberField(lhs)
	if r, ok := rhs.(*ConstEvaluator); ok && (op == lexer.In || op == lexer.IIn) {
		if list, ok := r.Value.([]string); ok {
			c.set = newStringSet(list, op == lexer.IIn)
		}
	}
	return c
}

// numberField returns the function that reads the numeric field without boxing
// its value, or nil if the evaluator doesn't read a number.
func numberField(ev Evaluator) func(*Context) (number, width) {
	switch e := ev.(type) {
	case *Uint8Evaluator:
		return func(ctx *Context) (number, width) {
			return number{kind: kindUnsigned, u: uint64(e.Value(ctx))}, wUint8
		}
	case *Uint16Evaluator:
		return func(ctx *Context) (number, width) {
			return number{kind: kindUnsigned, u: uint64(e.Value(ctx))}, wUint16
		}
	case *Uint32Evaluator:
		return func(ctx *Context) (number, width) {
			return number{kind: kindUnsigned, u: uint64(e.Value(ctx))}, wUint32
		}
	case *Uint64Evaluator:
		return func(ctx *Context) (number, width) {
			return number{kind: kindUnsigned, u: e.Value(ctx)}, wUint64
		}
	case *Int64Evaluator:
		return func(ctx *Context) (number, width) {
			return number{kind: kindSigned, i: e.Value(ctx)}, wInt64
		}
	}
	return nil
}

// compileNotNode compiles the negation. Only the operands below can be negated, and
// each of them has its own rules. The negation of any other expression is undefined.
func (t *Tree) compileNotNode(expr *ast.NotExpr) (Evaluator, error) {
	switch operand := expr.Expr.(type) {
	case *ast.BinaryExpr:
		evaluator, err := t.compileNode(operand)
		if err != nil {
			return nil, err
		}
		return &NotNode{operand: evaluator}, nil
	case *ast.ParenExpr:
		evaluator, err := t.compileNode(operand.Expr)
		if err != nil {
			return nil, err
		}
		return &NotNode{operand: evaluator}, nil
	case *ast.Function:
		evaluator, err := t.compileOperand(operand)
		if err != nil {
			return nil, err
		}
		return &NotCallNode{call: evaluator}, nil
	case *ast.BoolLiteral:
		return &ConstEvaluator{Value: !operand.Value}, nil
	}
	return &ConstEvaluator{}, nil
}

// compileOperand compiles the expression that is not a logical or a comparison
// operator: a literal, a field or a function call.
func (t *Tree) compileOperand(expr ast.Expr) (OperandEvaluator, error) {
	switch expr := expr.(type) {
	case *ast.ParenExpr:
		return t.compileNode(expr.Expr)
	case *ast.IntegerLiteral:
		return &ConstEvaluator{Value: expr.Value}, nil
	case *ast.UnsignedLiteral:
		return &ConstEvaluator{Value: expr.Value}, nil
	case *ast.DecimalLiteral:
		return &ConstEvaluator{Value: expr.Value}, nil
	case *ast.StringLiteral:
		return &ConstEvaluator{Value: expr.Value}, nil
	case *ast.ListLiteral:
		return &ConstEvaluator{Value: expr.Values}, nil
	case *ast.BoolLiteral:
		return &ConstEvaluator{Value: expr.Value}, nil
	case *ast.IPLiteral:
		return &ConstEvaluator{Value: expr.Value}, nil
	case *ast.FieldLiteral:
		return t.compileField(expr)
	case *ast.BoundFieldLiteral:
		return &ValueEvaluator{key: expr.Value}, nil
	case *ast.BoundSegmentLiteral:
		return &ValueEvaluator{key: expr.Value}, nil
	case *ast.BareBoundVariableLiteral:
		return &ValueEvaluator{key: expr.Value}, nil
	case *ast.Function:
		return t.compileFunction(expr)
	}
	// the expressions nothing can be evaluated for have no value
	return &ConstEvaluator{}, nil
}

// compileField asks the model for the evaluator of the field. A field the model
// doesn't serve evaluates to the default value of its type.
func (t *Tree) compileField(expr *ast.FieldLiteral) (Evaluator, error) {
	return fieldEvaluator(t.model, expr.Field, expr.Arg)
}

// fieldEvaluator returns the evaluator of the field from the model. The field
// the model doesn't serve evaluates to the default value of its type.
func fieldEvaluator(model Model, f fields.Field, arg string) (Evaluator, error) {
	if model == nil {
		return &ConstEvaluator{}, nil
	}
	var ev Evaluator
	var err error
	if fields.IsParameterized(f) {
		ev, err = model.GetEvaluatorWithArg(f, arg)
	} else {
		ev, err = model.GetEvaluator(f)
	}
	if errors.Is(err, ErrNoEvaluator) || (err == nil && ev == nil) {
		return &ConstEvaluator{Value: defaultValue(f)}, nil
	}
	return ev, err
}

// defaultValue is the value a field that nobody reads evaluates to.
func defaultValue(f fields.Field) any {
	switch f.Type() {
	case params.String, params.Path, params.Enum, params.Status, params.Flags32, params.Flags64, params.Address:
		return ""
	case params.Bool:
		return false
	case params.Uint8:
		return uint8(0)
	case params.Uint16, params.Port:
		return uint16(0)
	case params.Uint32, params.PID, params.TID:
		return uint32(0)
	case params.Uint64:
		return uint64(0)
	case params.Int8, params.Int16, params.Int32, params.Int64:
		return int64(0)
	}
	return nil
}

// AndNode is the AND operator. The right operand is reached only if the left
// one doesn't settle the result, so the fields it reads are evaluated only then.
type AndNode struct {
	lhs, rhs Evaluator
}

func (n *AndNode) Eval(ctx *Context) any {
	l := n.lhs.Eval(ctx)
	if b, ok := l.(bool); ok && !b {
		return false
	}
	return logical(l, n.rhs, ctx, func(l, r bool) bool { return l && r })
}

// OrNode is the OR operator.
type OrNode struct {
	lhs, rhs Evaluator
}

func (n *OrNode) Eval(ctx *Context) any {
	l := n.lhs.Eval(ctx)
	if b, ok := l.(bool); ok && b {
		return true
	}
	return logical(l, n.rhs, ctx, func(l, r bool) bool { return l || r })
}

// logical finishes AND/OR once the left operand didn't settle the result.
// An undefined left operand is cast to false when the right one is a bool, and
// the result is undefined otherwise. If the left operand is a bool, the result
// is false when the right one isn't, which covers the undefined right operand
// that is cast to false. The result is undefined if the left operand isn't a
// bool, so the right operand doesn't have to be evaluated.
func logical(l any, rhs Evaluator, ctx *Context, op func(l, r bool) bool) any {
	if l != nil {
		if _, ok := l.(bool); !ok {
			return nil
		}
	}
	r := rhs.Eval(ctx)
	if l == nil {
		if _, ok := r.(bool); !ok {
			return nil
		}
		l = false
	}
	rb, ok := r.(bool)
	return ok && op(l.(bool), rb)
}

// NotNode negates the logical operand. An undefined operand stays undefined.
type NotNode struct {
	operand Evaluator
}

func (n *NotNode) Eval(ctx *Context) any {
	v, ok := n.operand.Eval(ctx).(bool)
	if !ok {
		return nil
	}
	return !v
}

// NotCallNode negates the function call. A call that has no value is
// negated to true, and the one that returns something else than a bool is
// undefined.
type NotCallNode struct {
	call OperandEvaluator
}

func (n *NotCallNode) Eval(ctx *Context) any {
	switch v := n.call.Eval(ctx).(type) {
	case nil:
		return true
	case bool:
		return !v
	}
	return nil
}

// Comparison is the evaluator of the binary operators that compare the operands,
// e.g. =, >=, contains or imatches. The operands are evaluators themselves: the
// fields, the literals and the function calls.
type Comparison struct {
	Op       lexer.Token
	LHS, RHS OperandEvaluator
	matcher  StringMatcher
	// lstr and lstrs are LHS when it reads a string or a string slice field.
	// The value is compared without boxing it, which would allocate on every
	// evaluation.
	lstr  *StringEvaluator
	lstrs *StringSliceEvaluator
	// lnum reads LHS when it is a numeric field, so the number isn't boxed
	lnum func(*Context) (number, width)
	// set holds the list of the in and iin operators, so the membership is a
	// lookup instead of a scan of the list
	set *stringSet
}

func (c *Comparison) Eval(ctx *Context) any {
	switch {
	case c.lstr != nil:
		return c.str(c.Op, c.lstr.Value(ctx), c.RHS.Eval(ctx))
	case c.lstrs != nil:
		return c.strings(c.Op, c.lstrs.Value(ctx), c.RHS.Eval(ctx))
	case c.lnum != nil:
		l, lw := c.lnum(ctx)
		return compareNumber(c.Op, l, lw, c.RHS.Eval(ctx))
	}
	lhs, rhs := c.LHS.Eval(ctx), c.RHS.Eval(ctx)
	switch {
	case lhs == nil && rhs != nil:
		if _, ok := rhs.(bool); ok {
			lhs = false
		}
	case lhs != nil && rhs == nil:
		if _, ok := lhs.(bool); ok {
			rhs = false
		}
	}
	return c.compare(c.Op, lhs, rhs)
}

// compare applies the comparison operator to the operands that were already
// evaluated. The result is a bool. An operand pair the operator can't compare
// yields false for the equality and the relational operators, and the undefined
// value for every other one.
//
// The operands are dispatched by the type of the left operand, and the
// operator is decided within the family of the type, so there is no matrix of
// the types and the operators.
func (c *Comparison) compare(op lexer.Token, lhs, rhs any) any {
	var ok bool
	switch l := lhs.(type) {
	case bool:
		ok = c.boolean(op, l, rhs)
	case string:
		ok = c.str(op, l, rhs)
	case []string:
		ok = c.strings(op, l, rhs)
	case net.IP:
		ok = c.ip(op, l, rhs)
	case []uint64:
		ok = c.uints(op, l, rhs)
	default:
		ok = c.number(op, lhs, rhs)
	}
	return ok
}

func (*Comparison) boolean(op lexer.Token, l bool, rhs any) bool {
	r, isBool := rhs.(bool)
	switch op {
	case lexer.Eq:
		return isBool && l == r
	case lexer.Neq:
		return isBool && l != r
	}
	return false
}

// number is the numeric operand. A value is either signed, unsigned or
// floating point, which is all the comparison has to know about it.
type number struct {
	kind numKind
	i    int64
	u    uint64
	f    float64
}

type numKind uint8

const (
	kindSigned numKind = iota + 1
	kindUnsigned
	kindFloat
)

// width is the Go type of the numeric operand. It decides which lists the
// IN operator matches the number against.
type width uint8

const (
	wInt width = iota + 1
	wInt32
	wInt64
	wUint8
	wUint16
	wUint32
	wUint64
	wFloat64
)

func toNumber(v any) (number, width, bool) {
	switch v := v.(type) {
	case int:
		return number{kind: kindSigned, i: int64(v)}, wInt, true
	case int32:
		return number{kind: kindSigned, i: int64(v)}, wInt32, true
	case int64:
		return number{kind: kindSigned, i: v}, wInt64, true
	case uint8:
		return number{kind: kindUnsigned, u: uint64(v)}, wUint8, true
	case uint16:
		return number{kind: kindUnsigned, u: uint64(v)}, wUint16, true
	case uint32:
		return number{kind: kindUnsigned, u: uint64(v)}, wUint32, true
	case uint64:
		return number{kind: kindUnsigned, u: v}, wUint64, true
	case float64:
		return number{kind: kindFloat, f: v}, wFloat64, true
	}
	return number{}, 0, false
}

func (n number) float() float64 {
	switch n.kind {
	case kindSigned:
		return float64(n.i)
	case kindUnsigned:
		return float64(n.u)
	}
	return n.f
}

func (*Comparison) number(op lexer.Token, lhs, rhs any) bool {
	l, lw, ok := toNumber(lhs)
	if !ok {
		return false
	}
	return compareNumber(op, l, lw, rhs)
}

func compareNumber(op lexer.Token, l number, lw width, rhs any) bool {
	if op == lexer.In {
		return numberIn(l, lw, rhs)
	}
	r, _, ok := toNumber(rhs)
	// the right operand of another type, e.g. a string, never matches
	if !ok || !isOrdering(op) {
		return false
	}
	// the numbers are compared by value whatever their types, so the fields
	// of different integer types, e.g. ps.target.pid and evt.pid, compare
	return order(op, l, r)
}

func isOrdering(op lexer.Token) bool {
	switch op {
	case lexer.Eq, lexer.Neq, lexer.Lt, lexer.Lte, lexer.Gt, lexer.Gte:
		return true
	}
	return false
}

// order compares the numbers by value, regardless of their signedness. A
// negative number is less than any unsigned one.
func order(op lexer.Token, l, r number) bool {
	if l.kind == kindFloat || r.kind == kindFloat {
		lf, rf := l.float(), r.float()
		switch op {
		case lexer.Eq:
			return lf == rf
		case lexer.Neq:
			return lf != rf
		case lexer.Lt:
			return lf < rf
		case lexer.Lte:
			return lf <= rf
		case lexer.Gt:
			return lf > rf
		default:
			return lf >= rf
		}
	}

	var c int
	switch {
	case l.kind == kindSigned && r.kind == kindSigned:
		c = cmp3(l.i < r.i, l.i > r.i)
	case l.kind == kindUnsigned && r.kind == kindUnsigned:
		c = cmp3(l.u < r.u, l.u > r.u)
	case l.kind == kindSigned:
		if l.i < 0 {
			c = -1
		} else {
			c = cmp3(uint64(l.i) < r.u, uint64(l.i) > r.u)
		}
	default:
		if r.i < 0 {
			c = 1
		} else {
			c = cmp3(l.u < uint64(r.i), l.u > uint64(r.i))
		}
	}

	switch op {
	case lexer.Eq:
		return c == 0
	case lexer.Neq:
		return c != 0
	case lexer.Lt:
		return c < 0
	case lexer.Lte:
		return c <= 0
	case lexer.Gt:
		return c > 0
	default:
		return c >= 0
	}
}

func cmp3(less, greater bool) int {
	switch {
	case less:
		return -1
	case greater:
		return 1
	}
	return 0
}

// numberIn handles the IN operator, which the numbers support against the
// lists the field types are matched with: the ports against a list of
// numbers, and the signed and unsigned integers against a list of numeric
// strings.
func numberIn(l number, lw width, rhs any) bool {
	switch lw {
	case wInt:
		ports, ok := rhs.([]uint16)
		if !ok {
			return false
		}
		for _, p := range ports {
			if int64(p) == l.i {
				return true
			}
		}
		return false
	case wInt32, wInt64:
		strs, _ := rhs.([]string)
		return slices.ContainsFunc(strs, func(s string) bool {
			n, err := strconv.ParseInt(s, 10, 64)
			return err == nil && n == l.i
		})
	case wUint32, wUint16:
		strs, ok := rhs.([]string)
		if !ok {
			return false
		}
		bits := 32
		if lw == wUint16 {
			bits = 16
		}
		for _, s := range strs {
			n, err := strconv.ParseUint(s, 10, bits)
			if err != nil {
				continue
			}
			if n == l.u {
				return true
			}
		}
		return false
	}
	return false
}

// uints compares the slice of the unsigned numbers. The comparison holds if any of the elements holds.
func (*Comparison) uints(op lexer.Token, l []uint64, rhs any) bool {
	if op != lexer.Gt && op != lexer.Gte {
		return false
	}
	var r uint64
	switch rhs := rhs.(type) {
	case uint64:
		r = rhs
	case int64:
		if rhs < 0 {
			return len(l) > 0
		}
		r = uint64(rhs)
	default:
		return false
	}
	for _, i := range l {
		if (op == lexer.Gt && i > r) || (op == lexer.Gte && i >= r) {
			return true
		}
	}
	return false
}

// StringMatcher is the string predicate behind the operator. The case-insensitive
// operators fold both operands to lower case, and the fuzzy ones fold on their own.
type StringMatcher struct {
	match func(s, pattern string) bool
	fold  bool
}

func newStringMatcher(op lexer.Token) StringMatcher {
	switch op {
	case lexer.Contains:
		return StringMatcher{match: strings.Contains}
	case lexer.IContains:
		return StringMatcher{match: strings.Contains, fold: true}
	case lexer.Startswith:
		return StringMatcher{match: strings.HasPrefix}
	case lexer.IStartswith:
		return StringMatcher{match: strings.HasPrefix, fold: true}
	case lexer.Endswith:
		return StringMatcher{match: strings.HasSuffix}
	case lexer.IEndswith:
		return StringMatcher{match: strings.HasSuffix, fold: true}
	case lexer.Matches:
		return StringMatcher{match: func(s, p string) bool { return wildcard.Match(p, s, true) }}
	case lexer.IMatches:
		return StringMatcher{match: func(s, p string) bool { return wildcard.Match(p, s, false) }}
	case lexer.Fuzzy:
		return StringMatcher{match: func(s, p string) bool { return fuzzysearch.Match(p, s) }}
	case lexer.IFuzzy:
		return StringMatcher{match: func(s, p string) bool { return fuzzysearch.MatchFold(p, s) }}
	case lexer.Fuzzynorm:
		return StringMatcher{match: func(s, p string) bool { return fuzzysearch.MatchNormalized(p, s) }}
	case lexer.IFuzzynorm:
		return StringMatcher{match: func(s, p string) bool { return fuzzysearch.MatchNormalizedFold(p, s) }}
	}
	return StringMatcher{}
}

// MatchAny reports whether the string matches the pattern, or any of the
// patterns if the right operand is a list. Another operand type never matches.
func (m StringMatcher) MatchAny(s string, rhs any) bool {
	if m.fold {
		s = strings.ToLower(s)
	}
	switch p := rhs.(type) {
	case string:
		return m.Match(s, p)
	case []string:
		for _, pat := range p {
			if m.Match(s, pat) {
				return true
			}
		}
	}
	return false
}

func (m StringMatcher) Match(s, pattern string) bool {
	if m.match == nil {
		return false
	}
	if m.fold {
		pattern = strings.ToLower(pattern)
	}
	return m.match(s, pattern)
}

func (c *Comparison) str(op lexer.Token, l string, rhs any) bool {
	switch op {
	case lexer.Eq, lexer.IEq, lexer.Neq:
		r, ok := rhs.(string)
		if !ok {
			return false
		}
		switch op {
		case lexer.Eq:
			return l == r
		case lexer.IEq:
			return strings.EqualFold(l, r)
		}
		return l != r
	case lexer.In, lexer.IIn:
		if c.set != nil {
			return c.set.contains(l)
		}
		list, ok := rhs.([]string)
		if !ok {
			return false
		}
		for _, s := range list {
			if s == l || (op == lexer.IIn && strings.EqualFold(s, l)) {
				return true
			}
		}
		return false
	}
	return c.matcher.MatchAny(l, rhs)
}

// strings compares the slice of strings. Whether the slice satisfies
// the operator depends on any of its elements matching, or on the set
// relation, for the intersection operators.
func (c *Comparison) strings(op lexer.Token, l []string, rhs any) bool {
	switch op {
	case lexer.Intersects, lexer.IIntersects:
		r, ok := rhs.([]string)
		if !ok {
			return false
		}
		// every element of the list has to be in the slice
		for _, p := range r {
			if !slices.ContainsFunc(l, func(s string) bool {
				return s == p || (op == lexer.IIntersects && strings.EqualFold(s, p))
			}) {
				return false
			}
		}
		return true
	case lexer.In, lexer.IIn:
		if c.set != nil {
			return slices.ContainsFunc(l, c.set.contains)
		}
		eq := func(a, b string) bool { return a == b }
		if op == lexer.IIn {
			eq = strings.EqualFold
		}
		return anyPair(op, l, rhs, eq)
	case lexer.Contains:
		return anyPair(op, l, rhs, strings.Contains)
	case lexer.IContains, lexer.Startswith, lexer.IStartswith, lexer.Endswith,
		lexer.IEndswith, lexer.Matches, lexer.IMatches:
		return anyPair(op, l, rhs, func(s, p string) bool {
			if c.matcher.fold {
				return c.matcher.Match(strings.ToLower(s), strings.ToLower(p))
			}
			return c.matcher.Match(s, p)
		})
	}
	return false
}

func (*Comparison) ip(op lexer.Token, l net.IP, rhs any) bool {
	switch op {
	case lexer.Eq, lexer.Neq:
		r, ok := rhs.(net.IP)
		if !ok {
			return false
		}
		return l.Equal(r) == (op == lexer.Eq)
	case lexer.In:
		switch list := rhs.(type) {
		case []net.IP:
			for _, ip := range list {
				if ip.Equal(l) {
					return true
				}
			}
		case []string:
			// string lists are accepted for backward compatibility
			for _, s := range list {
				if net.ParseIP(s).Equal(l) {
					return true
				}
			}
		}
		return false
	case lexer.Startswith, lexer.Endswith:
		r, ok := rhs.(string)
		if !ok {
			return false
		}
		if op == lexer.Startswith {
			return strings.HasPrefix(l.String(), r)
		}
		return strings.HasSuffix(l.String(), r)
	}
	return false
}

// minSetLen is the shortest list the membership operators look up in a set.
// The shorter lists are cheaper to scan than to hash the value.
const minSetLen = 4

// stringSet is the list of the in and iin operators. The case-insensitive set
// holds the lowercase values, and the value is lowercased on the stack.
type stringSet struct {
	m    map[string]struct{}
	list []string
	fold bool
}

// newStringSet returns the set of the list, or nil if the list is better
// scanned: it is short, or the iin list isn't ASCII, which doesn't fold to
// lowercase the way strings.EqualFold matches it.
func newStringSet(list []string, fold bool) *stringSet {
	if len(list) < minSetLen {
		return nil
	}
	s := &stringSet{m: make(map[string]struct{}, len(list)), list: list, fold: fold}
	for _, v := range list {
		if fold {
			if !stringcase.IsASCII(v) {
				return nil
			}
			v = strings.ToLower(v)
		}
		s.m[v] = struct{}{}
	}
	return s
}

// foldBufSize is the longest value the set lowercases on the stack.
const foldBufSize = 256

func (s *stringSet) contains(v string) bool {
	if !s.fold {
		_, ok := s.m[v]
		return ok
	}
	var buf [foldBufSize]byte
	if len(v) <= len(buf) {
		// a non-ASCII value can still fold to an ASCII member, e.g. the Kelvin
		// sign, so only the ASCII value is looked up
		if lower, ok := stringcase.LowerASCII(buf[:], v); ok {
			_, ok = s.m[string(lower)]
			return ok
		}
	}
	for _, m := range s.list {
		if strings.EqualFold(m, v) {
			return true
		}
	}
	return false
}

// anyPair reports whether any of the strings matches the string, or any of the
// strings of the list, on the right side.
func anyPair(op lexer.Token, l []string, rhs any, match func(s, p string) bool) bool {
	var allowString bool
	switch op {
	case lexer.IContains, lexer.Startswith, lexer.IStartswith, lexer.Endswith,
		lexer.IEndswith, lexer.Matches, lexer.IMatches:
		allowString = true
	}
	switch r := rhs.(type) {
	case string:
		if !allowString {
			return false
		}
		for _, s := range l {
			if match(s, r) {
				return true
			}
		}
	case []string:
		for _, p := range r {
			for _, s := range l {
				if match(s, p) {
					return true
				}
			}
		}
	}
	return false
}
