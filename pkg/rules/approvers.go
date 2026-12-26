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

package rules

import (
	"cmp"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/compiler/lexer"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
)

// Approvers narrow down the high-volume events (registry key opens, file
// opens, process/thread opens) before they are materialized into event
// structures, so the event source can discard the events no rule is interested
// in as early as possible.
//
// Approvers know nothing about the event source internals. They are expressed
// in terms of the rule fields, and the event source supplies the attribute
// values lazily through an ApproverProvider, so only the attributes the approvers ask
// for are ever resolved.
//
// Events are narrowed down per Scope. The first level of scoping is the event
// type (evt.name = 'CreateFile'), or the group of types that share the
// approvers (RegOpenKey, RegQueryKey and RegQueryValue). The types that need it have a second level,
// the selector, which splits the events by the value of an attribute
// (file.operation = 'OPEN'). The scopes are independent. For example, the
// CreateFile events with the OPEN disposition are discarded if their path
// doesn't match the path of any rule that consumes them, while the CreateFile
// events with other dispositions are not affected at all.
//
// A scope is narrowed down by the approvers of the rules that consume its
// events. Each approver is the conjunction of the predicates the rule requires
// (file.path imatches '...') and an event of the scope is approved if any of
// its approvers approves it. The predicates are only extracted from the
// comparisons that are necessary for the rule to match. Comparisons under OR
// or NOT, such as file.path not imatches '...', yield nothing.
//
// A rule that may consume the events of the scope and has no predicate the
// approvers can evaluate puts the scope in "accept-all" mode: every event of
// the scope is approved. The rules that don't pin the selector to the value of
// the scope (no file.operation predicate at all, or file.operation in ('OPEN',
// 'CREATE')) still contribute their predicates, since they hold for every event
// the rule matches. Scopes that no approver is registered for are approved too.
// Approvers never reject more than what the rules would have rejected anyway.
//
// Approvers are immutable once computed, so they can be shared between
// goroutines without synchronization. Publish a new instance when the rules
// are reloaded (e.g. through an atomic.Pointer).
type Approvers map[Scope]ScopeApprovers

// Scope is the group of events that is narrowed down as a whole: the events of
// a type (or of all the types of a group, see EventCaps.Group) and, for the types
// that have a selector, the events with a particular value of the selector attribute.
type Scope struct {
	// Type is the event type, or the type that names the group of event types.
	Type event.Type
	// Selector is the value of the selector attribute, e.g. OPEN for the
	// file.operation. It is empty for the types without a selector.
	Selector string
}

// ScopeApprovers are the approvers of a single scope. The zero value approves
// everything, so the scopes that no rule narrows down need no special handling.
type ScopeApprovers struct {
	// selector is the attribute that splits the events of the type into
	// scopes. It is zero if the type has a single scope.
	selector eval.Field
	// all signals the events of the scope can't be narrowed down.
	all bool
	// rule is the first rule that forced the accept-all mode.
	rule      *Rule
	approvers []Approver
}

// field returns the event attribute an approver matches against, e.g.
// file.path or evt.arg[exe].
func field(name fields.Field, arg string) eval.Field {
	return eval.NewField(name, string(name), arg)
}

// sameField tells if both fields name the same event attribute.
func sameField(a, b eval.Field) bool { return a.Name == b.Name && a.Arg == b.Arg }

// ApproverProvider resolves the value of an event attribute. The second return value
// is false if the value can't be resolved. An approver that can't resolve
// the value it needs doesn't reject the event.
type ApproverProvider interface {
	Resolve(eval.Field) (string, bool)
}

// ApproverProviderFunc adapts an ordinary function to the ApproverProvider interface.
type ApproverProviderFunc func(eval.Field) (string, bool)

// Resolve calls fn(f).
func (fn ApproverProviderFunc) Resolve(f eval.Field) (string, bool) { return fn(f) }

// FieldMatcher binds the matcher to the attribute it is evaluated against.
type FieldMatcher struct {
	Field   eval.Field
	Matcher Matcher

	// Op and Values are the comparison behind the matcher. The event source needs
	// them if it doesn't evaluate the matcher, but does the comparison elsewhere.
	Op     lexer.Token
	Values []string

	// cost orders the matchers within an approver, cheapest first, so
	// the expensive wildcard matches are skipped when a cheap predicate fails.
	cost int
}

// Approver is the conjunction of the predicates that must hold for an event of
// the scope to be matched by a single rule condition.
type Approver struct {
	Matchers []FieldMatcher
}

// Approve returns false if any of the matchers rejects the attribute value.
func (a Approver) Approve(r ApproverProvider) bool {
	for _, m := range a.Matchers {
		v, ok := r.Resolve(m.Field)
		if ok && !m.Matcher.Match(v) {
			return false
		}
	}
	return true
}

// String returns the approver in the rule condition syntax.
func (a Approver) String() string {
	preds := make([]string, len(a.Matchers))
	for i, m := range a.Matchers {
		preds[i] = m.Field.String() + " " + m.Matcher.String()
	}
	return strings.Join(preds, " and ")
}

// EventCaps tells the rule set how the events of a single type can be
// narrowed down.
type EventCaps struct {
	// Group is the event type that names the scopes the type shares with
	// the other types of the group, e.g. the registry reads share the scopes
	// of RegOpenKey. The approvers of the group are the union of the approvers
	// of its types, and an accept-all rule of any type applies to the whole group.
	// The event source doesn't have to tell the types of a group apart. The zero
	// value means the type has scopes of its own.
	Group event.Type
	// Selector is the attribute that splits the events of the type into
	// independent scopes, the second level of scoping after the event name,
	// e.g. file.operation for the CreateFile events. The zero value means the
	// type has a single scope.
	//
	// The selector is not an approver predicate. The rule conditions decide
	// which scope a rule belongs to (file.operation = 'OPEN'), and at runtime
	// the event source tells which scope the event falls in.
	Selector eval.Field
	// Keys are the attributes the event source can resolve before the event
	// is materialized, so they can be used as approver predicates, indexed by
	// the value of the selector (the empty value for the types without a
	// selector). The scopes that aren't listed are never narrowed down.
	Keys map[string][]eval.Field
	// Exempt tells if the event source approves the events the rule consumes
	// regardless of the approvers, given the necessary comparisons of the rule.
	// Such a rule neither narrows the scope nor forces it into accept-all mode.
	Exempt func(leaves []*ast.BinaryExpr) bool
}

// inGroup places the type in the group named by the event type.
func (c EventCaps) inGroup(t event.Type) EventCaps {
	c.Group = t
	return c
}

// scopeType returns the type that names the scopes of the event type.
func (c EventCaps) scopeType(t event.Type) event.Type {
	if c.Group == event.Unknown {
		return t
	}
	return c.Group
}

// unscoped returns the capabilities of the type that has a single scope.
func unscoped(keys ...eval.Field) EventCaps {
	return EventCaps{Keys: map[string][]eval.Field{"": keys}}
}

// ApproverCaps tells the rule set which event attributes the event
// source is able to resolve before the event is materialized.
type ApproverCaps struct {
	// Events are the capabilities of the event types that can be narrowed
	// down. The types that aren't listed can't be approved.
	Events map[event.Type]EventCaps
}

// eventTypes returns every event type the capabilities mention.
func (c ApproverCaps) eventTypes() []event.Type {
	types := slices.Collect(maps.Keys(c.Events))
	// sorting makes the result deterministic
	slices.SortFunc(types, func(x, y event.Type) int { return cmp.Compare(x.String(), y.String()) })
	return types
}

// Approve determines if the event of the scope has to be processed further.
// The event source tells the scope of the event, since it already knows the
// selector value, e.g. the disposition of the file open. The attribute values
// are resolved lazily by the provider. The nil approvers approve everything.
func (a Approvers) Approve(s Scope, r ApproverProvider) bool {
	return a.Lookup(s).Approve(r)
}

// Lookup returns the approvers of the scope. The event source can look the
// scopes up once, when the rule set is applied, and skip the lookup for every event.
func (a Approvers) Lookup(s Scope) ScopeApprovers { return a[s] }

// Approve determines if the event of the scope has to be processed further.
func (sa ScopeApprovers) Approve(p ApproverProvider) bool {
	if sa.all || len(sa.approvers) == 0 {
		return true
	}
	for _, ap := range sa.approvers {
		if ap.Approve(p) {
			return true
		}
	}
	return false
}

func (a Approvers) scope(s Scope) (ScopeApprovers, bool) {
	sa, ok := a[s]
	return sa, ok
}

// Narrows determines if there are approvers that can reject the events of the scope.
func (a Approvers) Narrows(s Scope) bool {
	sa, ok := a.scope(s)
	return ok && !sa.all
}

// For returns the approvers for the scope. It is empty
// if all the events of the scope are approved.
func (a Approvers) For(s Scope) []Approver {
	if !a.Narrows(s) {
		return nil
	}
	sa, _ := a.scope(s)
	return sa.approvers
}

// AcceptAllRule returns the rule that prevented narrowing down the events
// of the given scope, or nil if the scope is narrowed down or has no approvers.
// It answers the "why isn't my file.path approver working" question.
func (a Approvers) AcceptAllRule(s Scope) *Rule {
	sa, _ := a.scope(s)
	return sa.rule
}

// Scopes returns the scopes that have registered approvers, whether they
// narrow the events down or approve all of them.
func (a Approvers) Scopes() []Scope {
	var scopes []Scope
	for s := range a {
		scopes = append(scopes, s)
	}
	slices.SortFunc(scopes, func(x, y Scope) int {
		return cmp.Or(cmp.Compare(x.Type.String(), y.Type.String()), cmp.Compare(x.Selector, y.Selector))
	})
	return scopes
}

// String returns the string representation of approvers.
func (a Approvers) String() string {
	var sb strings.Builder
	for _, s := range a.Scopes() {
		if sb.Len() > 0 {
			sb.WriteString("; ")
		}
		sa := a[s]
		sb.WriteString(s.Type.String())
		if sa.selector.Name != "" {
			sb.WriteString("[" + sa.selector.String() + " = '" + s.Selector + "']")
		}
		if sa.all {
			sb.WriteString(": all")
			continue
		}
		parts := make([]string, len(sa.approvers))
		for i, ap := range sa.approvers {
			parts[i] = "(" + ap.String() + ")"
		}
		sb.WriteString(": " + strings.Join(parts, " or "))
	}
	return sb.String()
}

// builder accumulates the approvers while the rules are scanned. It is
// separate from Approvers so the build-time state is not retained by the
// immutable result.
type builder struct {
	caps ApproverCaps
	// capTypes are all the event types the capabilities mention.
	capTypes []event.Type
	// typesOf returns the event types the expression consumes, or false if
	// they can't be determined. It is a field so the tests can replace it.
	typesOf func(ast.Expr) ([]event.Type, bool)
	scopes  map[Scope]*scopeBuilder
}

type scopeBuilder struct {
	all       bool
	rule      *Rule
	approvers []Approver
}

func newBuilder(caps ApproverCaps) *builder {
	return &builder{
		caps:     caps,
		capTypes: caps.eventTypes(),
		typesOf:  defaultTypesOf,
		scopes:   make(map[Scope]*scopeBuilder),
	}
}

func (b *builder) entry(s Scope) *scopeBuilder {
	sb, ok := b.scopes[s]
	if !ok {
		sb = new(scopeBuilder)
		b.scopes[s] = sb
	}
	return sb
}

// acceptAll switches the scope to accept-all mode, remembering the
// first rule responsible.
func (b *builder) acceptAll(s Scope, r *Rule) {
	sb := b.entry(s)
	if sb.all {
		return
	}
	sb.all, sb.rule = true, r
	sb.approvers = nil
}

// add registers the approver of the rule. An approver without predicates can't
// narrow down the events.
func (b *builder) add(s Scope, ap Approver, r *Rule) {
	if len(ap.Matchers) == 0 {
		b.acceptAll(s, r)
		return
	}
	sb := b.entry(s)
	if sb.all {
		return
	}
	sb.approvers = append(sb.approvers, ap)
}

func (b *builder) build() Approvers {
	a := make(Approvers, len(b.scopes))
	for s, sb := range b.scopes {
		// identical approvers (e.g. rules sharing the same file.path condition)
		// are folded into one. The order of the approvers doesn't affect the
		// outcome since an event is approved if any of them approves it. The
		// builder's slice is cloned so it stays usable after build.
		aps := slices.Clone(sb.approvers)
		slices.SortFunc(aps, func(x, y Approver) int { return cmp.Compare(x.String(), y.String()) })
		aps = slices.CompactFunc(aps, func(x, y Approver) bool { return x.String() == y.String() })
		a[s] = ScopeApprovers{
			selector:  b.caps.Events[s.Type].Selector,
			all:       sb.all,
			rule:      sb.rule,
			approvers: aps,
		}
	}
	return a
}

// computeApprovers derives the approvers from the rules. Every sequence
// step is considered on its own, since each step consumes its own events.
// Only the enabled rules should be passed in.
func computeApprovers(rules []*Rule, caps ApproverCaps) Approvers {
	b := newBuilder(caps)
	for _, r := range rules {
		b.addRule(r)
	}
	return b.build()
}

func defaultTypesOf(expr ast.Expr) ([]event.Type, bool) {
	scope := eval.NewScope(expr)
	return scope, !scope.IsUnbounded()
}

// addRule registers the approvers for every expression of the rule.
func (b *builder) addRule(r *Rule) {
	for _, expr := range b.exprs(r) {
		b.addExpr(r, expr)
	}
}

// addExpr registers the approvers for a single expression that consumes
// events on its own: a plain condition or a sequence step.
func (b *builder) addExpr(r *Rule, expr ast.Expr) {
	// If the types of the expression can't be determined (e.g. there is
	// no evt.name predicate), the rule may consume any event type, so
	// every type we could narrow must be treated as consumed.
	types, ok := b.typesOf(expr)
	if !ok {
		types = b.capTypes
	}
	branches, ok := b.branches(expr)
	if !ok {
		branches = [][]*ast.BinaryExpr{b.conjuncts(expr, nil)}
	}

	for _, typ := range types {
		caps, ok := b.caps.Events[typ]
		if !ok {
			continue
		}
		for _, leaves := range branches {
			// the branch is a rule of its own, e.g. (create_file) or (load_module)
			if b.excludes(fields.EvtName, "", typ.String(), leaves) {
				continue
			}
			b.addType(r, typ, caps, leaves)
		}
	}
}

// addType registers the rule with every scope of the event type it
// may consume events from.
func (b *builder) addType(r *Rule, typ event.Type, caps EventCaps, leaves []*ast.BinaryExpr) {
	if caps.Exempt != nil && caps.Exempt(leaves) {
		return
	}
	for selector, keys := range caps.Keys {
		s := Scope{Type: caps.scopeType(typ), Selector: selector}
		switch b.selection(caps.Selector, selector, leaves) {
		case selectsNone:
			// the rule can't consume the events of this scope, so
			// it has no say on whether they are discarded
		case selectsSome, selectsExactly:
			// the necessary predicates hold for every event the rule matches,
			// whatever the value of the selector is
			b.add(s, b.approver(leaves, keys), r)
		}
	}
}

// selection tells how a rule relates to a scope.
type selection uint8

const (
	// selectsNone means the rule can't consume the events of the scope.
	selectsNone selection = iota
	// selectsSome means the rule may consume the events of the scope.
	selectsSome
	// selectsExactly means the rule pins the selector to the value of the scope.
	selectsExactly
)

// selection determines how the necessary comparisons on the selector attribute
// relate to the selector value of the scope. Only the = and ieq operators pin
// the selector, so file.operation in ('OPEN', 'CREATE') merely selects some.
// The rule that excludes the value (file.operation != 'OPEN') can't consume
// the events of the scope.
// The types without a selector have a single scope that every rule pins.
func (b *builder) selection(selector eval.Field, value string, leaves []*ast.BinaryExpr) selection {
	if selector.Name == "" {
		return selectsExactly
	}
	sel := selectsSome
	for _, l := range leaves {
		f, ok := l.LHS.(*ast.FieldLiteral)
		if !ok || f.Field != selector.Name || f.Arg != selector.Arg {
			continue
		}
		if b.rulesOut(l, value) {
			return selectsNone
		}
		if _, ok := b.literalValues(l.RHS); ok && (l.Op == lexer.Eq || l.Op == lexer.IEq) {
			sel = selectsExactly
		}
	}
	return sel
}

// rulesOut tells if the comparison can't hold for the value of the attribute.
// file.operation != 'OPEN' rules out OPEN, but says nothing about other values.
func (b *builder) rulesOut(l *ast.BinaryExpr, value string) bool {
	vals, ok := b.literalValues(l.RHS)
	if !ok {
		return false
	}
	if l.Op == lexer.Neq {
		return len(vals) == 1 && vals[0] == value
	}
	m, ok := NewMatcher(l.Op, vals)
	return ok && !m.Match(value)
}

// excludes tells if any comparison on the attribute rules out the value.
func (b *builder) excludes(name fields.Field, arg, value string, leaves []*ast.BinaryExpr) bool {
	for _, l := range leaves {
		if f, ok := l.LHS.(*ast.FieldLiteral); ok && f.Field == name && f.Arg == arg && b.rulesOut(l, value) {
			return true
		}
	}
	return false
}

// maxBranches bounds the expansion of the condition into the alternatives.
const maxBranches = 64

// branches expands the expression into the alternatives (the disjunction of
// conjunctions) whose comparisons all have to hold for the expression to match.
// Anything other than comparisons, AND, OR and parentheses holds trivially, so
// the negations contribute nothing. The second return value is false if the
// expansion exceeds the bound.
func (b *builder) branches(e ast.Expr) ([][]*ast.BinaryExpr, bool) {
	switch n := e.(type) {
	case *ast.ParenExpr:
		return b.branches(n.Expr)
	case *ast.BinaryExpr:
		switch n.Op {
		case lexer.And, lexer.Or:
			l, ok := b.branches(n.LHS)
			if !ok {
				return nil, false
			}
			r, ok := b.branches(n.RHS)
			if !ok {
				return nil, false
			}
			if n.Op == lexer.Or {
				out := append(l, r...)
				return out, len(out) <= maxBranches
			}
			if len(l)*len(r) > maxBranches {
				return nil, false
			}
			out := make([][]*ast.BinaryExpr, 0, len(l)*len(r))
			for _, x := range l {
				for _, y := range r {
					out = append(out, append(slices.Clone(x), y...))
				}
			}
			return out, true
		}
		return [][]*ast.BinaryExpr{{n}}, true
	}
	return [][]*ast.BinaryExpr{nil}, true
}

// approver turns the necessary comparisons that the event
// source can resolve into matchers.
func (b *builder) approver(leaves []*ast.BinaryExpr, keys []eval.Field) Approver {
	var ap Approver
	for _, l := range leaves {
		f, ok := l.LHS.(*ast.FieldLiteral)
		if !ok {
			continue
		}
		key := eval.NewField(f.Field, f.Value, f.Arg)
		if !slices.ContainsFunc(keys, func(k eval.Field) bool { return sameField(k, key) }) {
			continue
		}
		if m, ok := b.fieldMatcher(key, l); ok {
			ap.Matchers = append(ap.Matchers, m)
		}
	}
	slices.SortStableFunc(ap.Matchers, func(x, y FieldMatcher) int { return cmp.Compare(x.cost, y.cost) })
	return ap
}

// fieldMatcher returns the matcher for the comparison of the attribute with a
// literal. The second return value is false if it can't be approved.
func (b *builder) fieldMatcher(key eval.Field, l *ast.BinaryExpr) (FieldMatcher, bool) {
	fm := FieldMatcher{Field: key, Op: l.Op, cost: opCost(l.Op)}
	var ok bool
	if n, isNumber := numberValue(l.RHS); isNumber {
		fm.Values = []string{strconv.FormatInt(n, 10)}
		fm.Matcher, ok = newNumberMatcher(l.Op, n)
	} else if fm.Values, ok = b.literalValues(l.RHS); ok {
		fm.Matcher, ok = NewMatcher(l.Op, fm.Values)
	}
	return fm, ok
}

// exprs returns the expressions of the rule that consume events independently.
func (b *builder) exprs(r *Rule) []ast.Expr {
	expr := r.prog.GetExpr()
	if seq, ok := expr.(*ast.SequenceExpr); ok {
		exprs := make([]ast.Expr, 0, len(seq.Steps))
		for _, step := range seq.Steps {
			exprs = append(exprs, step.Expr)
		}
		return exprs
	}
	return []ast.Expr{expr}
}

// conjuncts flattens the comparisons that all have to hold for the
// expression to match, which are the ones reachable through the AND
// operators and parentheses. Comparisons under OR or NOT are not
// necessary conditions, so they can't be used to narrow the events.
// Any node other than the comparisons, AND and parentheses (a negation
// included) is skipped along with everything below it.
func (b *builder) conjuncts(e ast.Expr, out []*ast.BinaryExpr) []*ast.BinaryExpr {
	switch n := e.(type) {
	case *ast.ParenExpr:
		return b.conjuncts(n.Expr, out)
	case *ast.BinaryExpr:
		switch n.Op {
		case lexer.And:
			return b.conjuncts(n.RHS, b.conjuncts(n.LHS, out))
		case lexer.Or:
			return out
		}
		return append(out, n)
	}
	return out
}

// literalValues returns the operands of a comparison if the right-hand
// side is a string or a list of strings.
func (b *builder) literalValues(e ast.Expr) ([]string, bool) {
	switch v := e.(type) {
	case *ast.StringLiteral:
		return []string{v.Value}, true
	case *ast.ListLiteral:
		return v.Values, true
	}
	return nil, false
}

// numberValue returns the operand of a comparison if the right-hand side is an
// integer.
func numberValue(e ast.Expr) (int64, bool) {
	switch v := e.(type) {
	case *ast.IntegerLiteral:
		return v.Value, true
	case *ast.UnsignedLiteral:
		return int64(v.Value), v.Value <= math.MaxInt64
	}
	return 0, false
}
