/*
 * Copyright 2021-present by Nedim Sabic Sabic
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
	"expvar"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/compiler/macro"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/rulemodel"
	"github.com/rabbitstack/fibratus/pkg/util/multierror"
	log "github.com/sirupsen/logrus"
)

// rulesCount is the number of rules in the most recently loaded rule set.
var rulesCount = expvar.NewInt("ruleset.rules.count")

// ErrInvalidRule indicates the rule can't be compiled.
var ErrInvalidRule = func(rule string, err error) error {
	return fmt.Errorf("syntax error in rule %q: \n%v", rule, err)
}

// RuleMatch is the rule that matched along with the events that triggered it.
// For simple rules there is a single event. For sequences, the events are the
// ordered events of all sequence steps.
type RuleMatch struct {
	Rule   *Rule
	Events []*event.Event
}

// RuleSetListener describes the methods that the component has to satisfy
// to be notified of an events on the rule set.
type RuleSetListener interface {
	// RuleMatch is called when the rule matches. The events are the single
	// event for simple rules, or the ordered events of all steps for sequences.
	// The listener returns false to stop the notification of the remaining listeners.
	RuleMatch(rule *Rule, events []*event.Event) bool
}

// Option customizes the rule set.
type Option func(*RuleSet)

// WithMatchAll sets the match all strategy. If it is enabled, a single event
// can trigger multiple rules. Otherwise, the evaluation stops at the first match.
func WithMatchAll(matchAll bool) Option {
	return func(rs *RuleSet) { rs.matchAll = matchAll }
}

// WithApproverCaps sets the event attributes the event source can resolve
// before it materializes the events. The approvers are derived from them.
func WithApproverCaps(caps ApproverCaps) Option {
	return func(rs *RuleSet) { rs.approverCaps = caps }
}

// WithEnabledFields sets the predicate that tells whether the event source the
// field is read from is enabled. A rule that reads a field of a disabled
// source is warned about.
func WithEnabledFields(enabled func(fields.Field) bool) Option {
	return func(rs *RuleSet) { rs.fieldEnabled = enabled }
}

// sweepInterval is how often, in the event time, the sequences that don't see
// any events are swept of the chains past their deadline.
const sweepInterval = time.Second

// RuleSet is the central piece of the rule engine. It stores all the rules
// compiled from the policies, indexes them by the event type they are
// interested in, and evaluates the events against them. The listeners are
// notified of every rule that matches.
//
// The rule set is populated while it is built, by adding the macros and then
// the rules. Afterwards, it is only read, so reloading rules means building a
// new rule set and replacing the old one. The only state that changes while
// evaluating the events is the state that sequences accumulate, which is
// guarded by the sequences.
type RuleSet struct {
	matchAll     bool
	approverCaps ApproverCaps
	fieldEnabled func(fields.Field) bool

	model     eval.Model
	policies  []*policy.Policy
	macroDefs []*policy.MacroDef
	macros    *macro.Store

	// rules contains all the rules in the order they were loaded
	rules     []*Rule
	rulesByID map[policy.RuleID]*Rule

	// ruleBuckets contains rules indexed by the event type
	ruleBuckets [event.MaxEvent]*RuleBucket

	// sequences are told about the process exits and swept of the expired
	// chains, whatever event types they are scoped to
	sequences []*SequenceEvaluator
	// swept is the timestamp of the event the sequences were last swept at
	swept atomic.Int64

	discarded []DiscardedRule

	listenersLock sync.RWMutex
	listeners     []RuleSetListener
}

// DiscardedRule is a rule that compiled successfully but the rule set
// decided not to run it, together with the reason.
type DiscardedRule struct {
	// Name is the rule name.
	Name string
	// Source is the policy the rule comes from.
	Source string
	// Reason explains why the rule is discarded.
	Reason string
}

// NewRuleSet returns an empty rule set that compiles the rules with the model.
// If the model is nil, it is the model of the rules, see rulemodel.New.
func NewRuleSet(model eval.Model, opts ...Option) *RuleSet {
	if model == nil {
		model = rulemodel.New()
	}
	rs := &RuleSet{
		model:        model,
		rulesByID:    make(map[policy.RuleID]*Rule),
		approverCaps: DefaultApproverCaps(),
	}
	rs.macros, _ = macro.NewStore()
	for _, opt := range opts {
		opt(rs)
	}
	return rs
}

// LoadPolicies loads the policies from the loader and adds their macros and
// rules. The macros and rules that fail to load are reported in the returned
// error, but they don't prevent the others from being added, so the rule set
// is always usable. The rules the loader filters rejected are listed in the
// report.
func (rs *RuleSet) LoadPolicies(loader *policy.Loader, opts policy.LoadOptions) error {
	var errs []error
	policies, err := loader.LoadPolicies(opts)
	if err != nil {
		errs = append(errs, err)
	}
	if err := rs.AddPolicies(policies); err != nil {
		errs = append(errs, err)
	}
	return multierror.Wrap(errs...)
}

// AddPolicies adds the macros and the rules of the behaviour policies. The
// macros of all policies are shared by the rules of all policies.
func (rs *RuleSet) AddPolicies(policies []*policy.Policy) error {
	var (
		errs   []error
		macros []*policy.MacroDef
	)
	rs.policies = append(rs.policies, policies...)

	for _, p := range policies {
		if !p.IsBehaviour() {
			log.Debugf("skipping %q policy of %s type", p.Name, p.Type)
			continue
		}
		macros = append(macros, p.Macros...)
	}
	if err := rs.AddMacros(macros); err != nil {
		errs = append(errs, err)
	}

	for _, p := range policies {
		if !p.IsBehaviour() {
			continue
		}
		for _, def := range p.Rules {
			if err := rs.AddRule(def, p); err != nil {
				errs = append(errs, err)
			}
		}
		for _, def := range p.FilteredRules {
			rs.discard(def.Name, p, "the rule is rejected by the rule filters")
		}
	}

	rulesCount.Set(int64(len(rs.rules)))

	return multierror.Wrap(errs...)
}

// AddMacros adds the macros to the rule set. The macros have to be added before
// the rules that reference them. If any macro is invalid, e.g. duplicate or
// involved in a cycle, no macro is added.
func (rs *RuleSet) AddMacros(macros []*policy.MacroDef) error {
	defs := append(slices.Clone(rs.macroDefs), macros...)
	store, err := macro.NewStore(defs...)
	if err != nil {
		return err
	}
	rs.macroDefs, rs.macros = defs, store
	return nil
}

// AddRule compiles the rule definition and indexes the rule by the event types
// it can match. The rules that aren't scoped by the event type are discarded
// with a warning, and are listed in the report.
func (rs *RuleSet) AddRule(ruleDef *policy.RuleDef, p *policy.Policy) error {
	if r, ok := rs.rulesByID[ruleDef.ID]; ok {
		return fmt.Errorf("%q rule uses duplicate id %s (already used by %q)", ruleDef.Name, ruleDef.ID, r.Name)
	}

	rule, err := NewRule(ruleDef, rs.macros, rs.model)
	if err != nil {
		return ErrInvalidRule(ruleDef.Name, err)
	}
	rule.Policy = p
	prog := rule.prog

	// a misspelled event name would otherwise leave the rule unscoped or
	// silently narrow its scope, and the rule would never fire
	if err := validateEventRefs(prog.GetExpr()); err != nil {
		return ErrInvalidRule(ruleDef.Name, err)
	}

	// the scope is empty if the rule has no evt.name condition, or if
	// its conditions contradict, so either way it can't be indexed
	scope := prog.GetScope()
	if scope.IsUnbounded() {
		log.Warnf("%q rule doesn't have the event type condition, or "+
			"its event type conditions are contradicting! This rule "+
			"is being discarded by the engine. Please consider narrowing "+
			"the scope of the rule by including the `evt.name` condition. "+
			"Rules can't be scoped by the event category", ruleDef.Name)
		rs.discard(ruleDef.Name, p, "the rule is not scoped by the event type")
		return nil
	}

	rs.validateFields(ruleDef, prog)

	rs.rules = append(rs.rules, rule)
	rs.rulesByID[ruleDef.ID] = rule
	if seq, ok := rule.evaluator.(*SequenceEvaluator); ok {
		rs.sequences = append(rs.sequences, seq)
	}

	for _, eventType := range scope {
		bucket := rs.ruleBuckets[eventType]
		if bucket == nil {
			bucket = &RuleBucket{}
			rs.ruleBuckets[eventType] = bucket
		}
		bucket.AddRule(rule)
	}

	return nil
}

// validateFields reports the field problems of the rule in a single log line, so
// the warnings of a rule stay together when the rule set is loaded.
func (rs *RuleSet) validateFields(ruleDef *policy.RuleDef, prog *eval.Program) {
	var warnings []string
	add := func(format string, args ...any) {
		if w := fmt.Sprintf(format, args...); !slices.Contains(warnings, w) {
			warnings = append(warnings, w)
		}
	}

	for _, field := range prog.GetFields() {
		if deprecated, d := fields.IsDeprecated(field.Name); deprecated {
			add("[%s] field is deprecated since version %s and will be removed. Migrate to %s.",
				field.Name, d.Since, d.Fields)
		}
	}

	// the operands are evaluated in written order, so an expensive field that
	// precedes a cheap one is read for the events the cheap one would reject
	for _, w := range rulemodel.ExpensiveBeforeCheap(prog) {
		add("the expensive [%s] field is read before the cheap [%s] field. "+
			"Move the condition on [%s] first to reject events earlier.",
			w.Expensive, w.Cheap, w.Cheap)
	}

	// the fields that can't have a value for the rule: the event types the
	// rule is scoped to never carry them, or their event source is disabled
	for _, w := range rulemodel.FieldWarnings(prog, rs.fieldEnabled) {
		add("[%s] field %s", w.Field, w.Reason)
	}

	if len(warnings) == 0 {
		return
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "%q rule has %d field warning(s):", ruleDef.Name, len(warnings))
	for _, w := range warnings {
		sb.WriteString("\n  - ")
		sb.WriteString(w)
	}
	log.Warn(sb.String())
}

// validateEventRefs checks the literal values of the event name and
// category fields are known.
func validateEventRefs(expr ast.Expr) error {
	var errs []error
	ast.WalkFunc(expr, func(n ast.Node) {
		b, ok := n.(*ast.BinaryExpr)
		if !ok {
			return
		}
		f, ok := b.LHS.(*ast.FieldLiteral)
		if !ok || (f.Field != fields.EvtName && f.Field != fields.EvtCategory) {
			return
		}
		var vals []string
		switch v := b.RHS.(type) {
		case *ast.StringLiteral:
			vals = []string{v.Value}
		case *ast.ListLiteral:
			vals = v.Values
		}
		for _, val := range vals {
			switch {
			case f.Field == fields.EvtName && !event.IsTypeKnown(val):
				errs = append(errs, fmt.Errorf("invalid event name %q in the evt.name field", val))
			case f.Field == fields.EvtCategory && !event.IsCategoryKnown(val):
				errs = append(errs, fmt.Errorf("invalid event category %q in the evt.category field", val))
			}
		}
	})
	return multierror.Wrap(errs...)
}

func (rs *RuleSet) discard(name string, p *policy.Policy, reason string) {
	var source string
	if p != nil {
		source = p.Source
	}
	rs.discarded = append(rs.discarded, DiscardedRule{Name: name, Source: source, Reason: reason})
}

// ReadsCallstack reports whether any rule that is scoped to the event type refers to the
// callstack, be it in the condition or in the text of the alert.
func (rs *RuleSet) ReadsCallstack(t event.Type) bool {
	bucket := rs.GetBucket(t)
	if bucket == nil {
		return false
	}
	isCallstack := func(f eval.Field) bool { return f.Name.IsCallstackField() }
	return slices.ContainsFunc(bucket.rules, func(r *Rule) bool {
		return slices.ContainsFunc(r.prog.GetFields(), isCallstack) || slices.ContainsFunc(r.prog.GetOutputFields(), isCallstack)
	})
}

// AddListener adds a listener on the rule set.
func (rs *RuleSet) AddListener(listener RuleSetListener) {
	rs.listenersLock.Lock()
	defer rs.listenersLock.Unlock()
	rs.listeners = append(rs.listeners, listener)
}

// NotifyRuleMatch notifies the rule set listeners that the rule matched. The
// notification stops at the first listener that returns false.
func (rs *RuleSet) NotifyRuleMatch(rule *Rule, events []*event.Event) {
	rs.listenersLock.RLock()
	defer rs.listenersLock.RUnlock()

	for _, listener := range rs.listeners {
		if !listener.RuleMatch(rule, events) {
			break
		}
	}
}

// Evaluate evaluates the event against the rules in the bucket of the event
// type, and notifies the listeners about every rule that matches. Only the first
// rule that matches is notified if the match all strategy is not enabled. It
// returns true if any rule matched. The evaluation context is shared by the rules
// of the bucket, so the values resolved for one rule are reused by the others.
func (rs *RuleSet) Evaluate(evt *event.Event) bool {
	if rs == nil {
		return false
	}
	rs.bookkeepSequences(evt)
	bucket := rs.ruleBuckets[evt.Type]
	if bucket == nil {
		return false
	}

	ctx := eval.AcquireCtx()
	defer ctx.Release()

	var matched bool
	for _, rule := range bucket.rules {
		evts, ok := rule.Evaluate(evt, ctx)
		if !ok {
			continue
		}
		matched = true
		rs.NotifyRuleMatch(rule, evts)
		if !rs.matchAll {
			break
		}
	}

	return matched
}

// bookkeepSequences drops the chains of the process that exits and the chains
// past their deadline from all the sequences, since most of them aren't in the
// bucket of the event that ends the chains.
func (rs *RuleSet) bookkeepSequences(evt *event.Event) {
	if len(rs.sequences) == 0 {
		return
	}
	if evt.IsTerminateProcess() {
		for _, seq := range rs.sequences {
			seq.Expire(evt)
		}
	}
	ts := evt.Timestamp
	if ts-rs.swept.Load() < int64(sweepInterval) {
		return
	}
	rs.swept.Store(ts)
	for _, seq := range rs.sequences {
		seq.Sweep(ts)
	}
}

// ListRuleIDs returns the identifiers of the rules in the order they were loaded.
func (rs *RuleSet) ListRuleIDs() []policy.RuleID {
	if rs == nil {
		return nil
	}
	ids := make([]policy.RuleID, 0, len(rs.rules))
	for _, r := range rs.rules {
		ids = append(ids, r.ID)
	}
	return ids
}

// ListMacroIDs returns the identifiers of the macros.
func (rs *RuleSet) ListMacroIDs() []policy.MacroID {
	if rs == nil {
		return nil
	}
	ids := make([]policy.MacroID, 0, len(rs.macroDefs))
	for _, m := range rs.macroDefs {
		ids = append(ids, m.ID)
	}
	return ids
}

// GetRules returns the active rules in the order they were loaded.
func (rs *RuleSet) GetRules() []*Rule {
	if rs == nil {
		return nil
	}
	return rs.rules
}

// GetRuleByID returns the rule by the given ID.
func (rs *RuleSet) GetRuleByID(id policy.RuleID) *Rule {
	if rs == nil {
		return nil
	}
	return rs.rulesByID[id]
}

// GetPolicies returns the policies the rule set was built from.
func (rs *RuleSet) GetPolicies() []*policy.Policy {
	if rs == nil {
		return nil
	}
	return rs.policies
}

// GetMacros returns the macro store.
func (rs *RuleSet) GetMacros() *macro.Store { return rs.macros }

// MatchAll returns true if the match all strategy is enabled.
func (rs *RuleSet) MatchAll() bool { return rs.matchAll }

// ContainsEventType returns true if there is at least one rule for any of the event types.
func (rs *RuleSet) ContainsEventType(types ...event.Type) bool {
	if rs == nil {
		return false
	}
	for _, t := range types {
		if rs.ruleBuckets[t] != nil {
			return true
		}
	}
	return false
}

// GetBucket returns the bucket of the rules for the event type.
func (rs *RuleSet) GetBucket(t event.Type) *RuleBucket {
	if rs == nil {
		return nil
	}
	return rs.ruleBuckets[t]
}

// GetEventTypes returns the event types the rules can match, in ascending order.
func (rs *RuleSet) GetEventTypes() []event.Type {
	if rs == nil {
		return nil
	}
	var types []event.Type
	for t, bucket := range rs.ruleBuckets {
		if bucket != nil {
			types = append(types, event.Type(t))
		}
	}
	return types
}

// ContainsCategory determines if any rule can match the events of the category.
func (rs *RuleSet) ContainsCategory(category event.Category) bool {
	if rs == nil {
		return false
	}
	for t, bucket := range rs.ruleBuckets {
		if bucket != nil && event.GetTypeInfo(event.Type(t)).Category == category {
			return true
		}
	}
	return false
}

// ContainsSubcategory determines if any rule can match the events of the subcategory.
func (rs *RuleSet) ContainsSubcategory(subcategory event.Subcategory) bool {
	if rs == nil {
		return false
	}
	for t, bucket := range rs.ruleBuckets {
		if bucket != nil && event.GetTypeInfo(event.Type(t)).Subcategory == subcategory {
			return true
		}
	}
	return false
}

// GetDiscarded returns the rules that were valid, but not added to the rule set.
func (rs *RuleSet) GetDiscarded() []DiscardedRule {
	if rs == nil {
		return nil
	}
	return rs.discarded
}

// ListFields returns the unique fields referenced by all the rules.
func (rs *RuleSet) ListFields() []string {
	if rs == nil {
		return nil
	}
	var flds []string
	for _, r := range rs.rules {
		for _, f := range r.prog.GetFields() {
			flds = append(flds, string(f.Name))
		}
	}
	slices.Sort(flds)
	return slices.Compact(flds)
}

// GetApprovers computes the approvers from the rules, for the event source
// with the capabilities of the rule set. They are computed on every call, so
// the event source computes them once, when it applies the rule set.
func (rs *RuleSet) GetApprovers() Approvers {
	if rs == nil {
		return nil
	}
	return computeApprovers(rs.rules, rs.approverCaps)
}

// String returns the summary of the rule set used in the logs.
func (rs *RuleSet) String() string {
	types := rs.GetEventTypes()
	names := make([]string, len(types))
	var categories []event.Category
	for i, t := range types {
		names[i] = t.String()
		if c := event.GetTypeInfo(t).Category; !slices.Contains(categories, c) {
			categories = append(categories, c)
		}
	}
	slices.Sort(names)
	return fmt.Sprintf("rules=%d discarded=%d categories=%v events=[%s]",
		rs.Len(), len(rs.GetDiscarded()), categories, strings.Join(names, ", "))
}

// Len returns the number of rules.
func (rs *RuleSet) Len() int {
	if rs == nil {
		return 0
	}
	return len(rs.rules)
}
