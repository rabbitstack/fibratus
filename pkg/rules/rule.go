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
	"github.com/rabbitstack/fibratus/pkg/compiler/macro"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/policy"
)

// ConditionEvaluator evaluates the condition of a rule against the events.
type ConditionEvaluator interface {
	Evaluate(evt *event.Event, valuer *eval.EvalCtx) ([]*event.Event, bool)
}

type NullEvaluator struct{}

// PredicateEvaluator evaluates the condition that a single event satisfies.
type PredicateEvaluator struct {
	predicate *eval.Predicate
}

// MakePredicateEvaluator creates the evaluator of the predicate of the program.
func MakePredicateEvaluator(evaluator *eval.Program) ConditionEvaluator {
	return &PredicateEvaluator{predicate: evaluator.GetPredicate()}
}

func (e *PredicateEvaluator) Evaluate(evt *event.Event, valuer *eval.EvalCtx) ([]*event.Event, bool) {
	if e.predicate.Eval(evt, valuer) {
		return []*event.Event{evt}, true
	}
	return nil, false
}

// Rule is the compiled rule definition.
type Rule struct {
	*policy.RuleDef

	// Source designates where the rule comes from.
	Source string

	// order is the position of the rule in the rule set. It makes
	// the evaluation order deterministic.
	order int

	evaluator *eval.Program
	condition ConditionEvaluator
}

// Evaluate evaluates the event against the rule. If the rule matches, the events
// that participated in the match are returned. Simple rules always match
// with the evaluated event, while sequences return the ordered events of all steps.
func (r *Rule) Evaluate(event *event.Event, valuer *eval.EvalCtx) ([]*event.Event, bool) {
	return r.condition.Evaluate(event, valuer)
}

// IsSequence determines if the rule condition is a sequence.
func (r *Rule) IsSequence() bool { return r.evaluator.IsSequenceExpr() }

// GetEventTypes returns the events the rule can match.
func (r *Rule) GetEventTypes() []event.Type { return r.evaluator.GetEventTypes() }

// Program returns the compiled expression of the rule.
func (r *Rule) Program() *eval.Program { return r.evaluator }

// NewRule compiles the rule definition. The condition is parsed and its macros
// are expanded with the given macro store, which may be nil. The model creates the
// evaluators of the fields the condition references.
func NewRule(ruleDef *policy.RuleDef, macros *macro.Store, model eval.Model) (*Rule, error) {
	evaluator, err := eval.NewProgram(string(ruleDef.ID), ruleDef.Condition, eval.WithMacros(macros), eval.WithModel(model))
	if err != nil {
		return nil, err
	}

	var condition ConditionEvaluator
	if evaluator.IsSequenceExpr() {
		condition, err = MakeSequenceEvaluator(evaluator)
		if err != nil {
			return nil, err
		}
	} else {
		condition = MakePredicateEvaluator(evaluator)
	}

	return &Rule{
		RuleDef:   ruleDef,
		evaluator: evaluator,
		condition: condition,
	}, nil
}
