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
	"slices"

	"github.com/rabbitstack/fibratus/pkg/compiler/macro"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/policy"
)

// ConditionEvaluator evaluates the condition of a rule against the events.
type ConditionEvaluator interface {
	Evaluate(evt *event.Event, evalCtx *eval.Context) ([]*event.Event, bool)
}

// PredicateEvaluator evaluates the condition that a single event satisfies.
type PredicateEvaluator struct {
	predicate *eval.Predicate
}

// MakePredicateEvaluator creates the evaluator of the predicate of the program.
func MakePredicateEvaluator(prog *eval.Program) ConditionEvaluator {
	return &PredicateEvaluator{predicate: prog.GetPredicate()}
}

// Evaluate returns the event if it satisfies the predicate.
func (e *PredicateEvaluator) Evaluate(evt *event.Event, evalCtx *eval.Context) ([]*event.Event, bool) {
	if e.predicate.Eval(evt, evalCtx) {
		return []*event.Event{evt}, true
	}
	return nil, false
}

// Rule is the compiled rule definition.
type Rule struct {
	*policy.RuleDef

	// Policy is the policy the rule comes from.
	Policy *policy.Policy

	prog      *eval.Program
	evaluator ConditionEvaluator
}

// Evaluate evaluates the event against the rule. If the rule matches, the events
// that participated in the match are returned. Simple rules always match
// with the evaluated event, while sequences return the ordered events of all steps.
func (r *Rule) Evaluate(evt *event.Event, evalCtx *eval.Context) ([]*event.Event, bool) {
	return r.evaluator.Evaluate(evt, evalCtx)
}

// IsSequence determines if the rule condition is a sequence.
func (r *Rule) IsSequence() bool { return r.prog.IsConditionSequence() }

// GetEventTypes returns the events the rule can match.
func (r *Rule) GetEventTypes() []event.Type { return r.prog.GetEventTypes() }

// Program returns the compiled expression of the rule.
func (r *Rule) Program() *eval.Program { return r.prog }

// NewRule compiles the rule definition. The condition is parsed and its macros
// are expanded with the given macro store, which may be nil. The model creates the
// evaluators of the fields the condition references.
func NewRule(ruleDef *policy.RuleDef, macros *macro.Store, model eval.Model) (*Rule, error) {
	prog, err := eval.NewProgram(string(ruleDef.ID),
		ruleDef.Condition,
		eval.WithMacros(macros),
		eval.WithModel(model),
		eval.WithInterpolation(ruleDef.Output),
		eval.WithEventScopeEval(),
	)
	if err != nil {
		return nil, err
	}

	var condition ConditionEvaluator
	if prog.IsConditionSequence() {
		condition, err = MakeSequenceEvaluator(prog)
		if err != nil {
			return nil, err
		}
	} else {
		condition = MakePredicateEvaluator(prog)
	}

	return &Rule{
		RuleDef:   withBuiltinActions(ruleDef),
		prog:      prog,
		evaluator: condition,
	}, nil
}

// withBuiltinActions returns the definition that carries the built-in log action,
// so every rule logs its match by default. The declared actions keep their position,
// and the definition of the policy is left untouched.
func withBuiltinActions(ruleDef *policy.RuleDef) *policy.RuleDef {
	for _, a := range ruleDef.Action {
		if a.Log != nil {
			return ruleDef
		}
	}
	def := *ruleDef
	def.Action = append(slices.Clone(ruleDef.Action), policy.ActionDefinition{Log: &policy.LogAction{}})
	return &def
}
