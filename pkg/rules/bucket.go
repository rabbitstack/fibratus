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

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
)

// RuleBucket groups the rules that are interested in the same event type. The
// rule set keeps one bucket per event type, so the event is only evaluated
// against the rules that can possibly match it. Rules are kept in the order
// they were added, which is the order in which they are loaded, so the
// evaluation order is deterministic.
type RuleBucket struct {
	rules []*Rule
}

// AddRule adds the rule to the bucket. Adding the same rule twice is a no-op.
func (b *RuleBucket) AddRule(rule *Rule) {
	if slices.Contains(b.rules, rule) {
		return
	}
	b.rules = append(b.rules, rule)
}

// GetRules returns the rules in the bucket in the order they were added.
func (b *RuleBucket) GetRules() []*Rule {
	if b == nil {
		return nil
	}
	return b.rules
}

// Len returns the number of rules in the bucket.
func (b *RuleBucket) Len() int {
	if b == nil {
		return 0
	}
	return len(b.rules)
}

// GetFields returns the unique fields referenced by all rules in the bucket.
func (b *RuleBucket) GetFields() []fields.Field {
	var flds []fields.Field
	for _, r := range b.GetRules() {
		for _, f := range r.prog.GetFields() {
			flds = append(flds, f.Name)
		}
	}
	slices.Sort(flds)
	return slices.Compact(flds)
}
