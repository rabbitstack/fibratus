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
	"strconv"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/compiler/lexer"
	"github.com/rabbitstack/fibratus/pkg/util/stringcase"
	"github.com/rabbitstack/fibratus/pkg/util/wildcard"
)

// Matcher decides if the attribute value satisfies a single predicate
// extracted from the rule condition. There is one implementation per
// family of operators, so approving the event is a plain pass over the
// matchers without switching on the operator.
type Matcher interface {
	// Match returns true if the value satisfies the predicate.
	Match(value string) bool
	// String returns the predicate in the rule condition syntax.
	String() string
}

// ExactMatcher implements the = and ieq operators.
type ExactMatcher struct {
	value string
	fold  bool
}

// Match compares the value with the operand. The comparison is
// case-insensitive only for the ieq operator.
func (m ExactMatcher) Match(value string) bool {
	if m.fold {
		return strings.EqualFold(value, m.value)
	}
	return value == m.value
}

func (m ExactMatcher) String() string {
	if m.fold {
		return "ieq '" + m.value + "'"
	}
	return "= '" + m.value + "'"
}

// MembershipMatcher implements the in and iin operators.
type MembershipMatcher struct {
	set  map[string]struct{}
	vals []string
	fold bool
}

func newMembershipMatcher(vals []string, fold bool) MembershipMatcher {
	m := MembershipMatcher{set: make(map[string]struct{}, len(vals)), vals: vals, fold: fold}
	for _, v := range vals {
		if fold {
			v = strings.ToLower(v)
		}
		m.set[v] = struct{}{}
	}
	return m
}

// foldBufSize is the longest value iin folds on the stack.
const foldBufSize = 256

// Match returns true if the value is a member of the set.
func (m MembershipMatcher) Match(value string) bool {
	if !m.fold {
		_, ok := m.set[value]
		return ok
	}
	// the lookup with the converted bytes doesn't allocate the key
	var buf [foldBufSize]byte
	if len(value) <= len(buf) {
		if lower, ok := stringcase.LowerASCII(buf[:], value); ok {
			_, ok = m.set[string(lower)]
			return ok
		}
	}
	_, ok := m.set[strings.ToLower(value)]
	return ok
}

func (m MembershipMatcher) String() string { return format("in", m.fold, m.vals) }

// PrefixMatcher implements the startswith and istartswith operators.
type PrefixMatcher struct {
	prefixes []string
	fold     bool
}

// Match returns true if the value starts with any prefix.
func (m PrefixMatcher) Match(value string) bool {
	if m.fold {
		value = strings.ToLower(value)
	}
	return slices.ContainsFunc(m.prefixes, func(p string) bool { return strings.HasPrefix(value, p) })
}

func (m PrefixMatcher) String() string { return format("startswith", m.fold, m.prefixes) }

// SuffixMatcher implements the endswith and iendswith operators.
type SuffixMatcher struct {
	suffixes []string
	fold     bool
}

// Match returns true if the value ends with any suffix.
func (m SuffixMatcher) Match(value string) bool {
	if m.fold {
		value = strings.ToLower(value)
	}
	return slices.ContainsFunc(m.suffixes, func(s string) bool { return strings.HasSuffix(value, s) })
}

func (m SuffixMatcher) String() string { return format("endswith", m.fold, m.suffixes) }

// ContainsMatcher implements the contains and icontains operators.
type ContainsMatcher struct {
	substrs []string
	fold    bool
}

// Match returns true if the value contains any substring.
func (m ContainsMatcher) Match(value string) bool {
	if m.fold {
		value = strings.ToLower(value)
	}
	return slices.ContainsFunc(m.substrs, func(s string) bool { return strings.Contains(value, s) })
}

func (m ContainsMatcher) String() string { return format("contains", m.fold, m.substrs) }

// PatternMatcher implements the matches and imatches operators.
type PatternMatcher struct {
	patterns []string
	fold     bool
}

// Match returns true if the value matches any wildcard pattern.
func (m PatternMatcher) Match(value string) bool {
	return slices.ContainsFunc(m.patterns, func(p string) bool { return wildcard.Match(p, value, !m.fold) })
}

func (m PatternMatcher) String() string { return format("matches", m.fold, m.patterns) }

// IntersectsMatcher implements the intersects and iintersects operators. They demand
// that the attribute, which is a list, has all of the operands. The matcher only sees
// one element at a time, so it can't do more than check if it is among them.
type IntersectsMatcher struct{ MembershipMatcher }

func (m IntersectsMatcher) String() string { return format("intersects", m.fold, m.vals) }

// NumberMatcher implements the operators that compare numbers.
type NumberMatcher struct {
	op    lexer.Token
	value int64
}

// Match returns true if the comparison of the value with the operand holds.
func (m NumberMatcher) Match(value string) bool {
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return false
	}
	switch m.op {
	case lexer.Eq:
		return n == m.value
	case lexer.Neq:
		return n != m.value
	case lexer.Lt:
		return n < m.value
	case lexer.Lte:
		return n <= m.value
	case lexer.Gt:
		return n > m.value
	default:
		return n >= m.value
	}
}

func (m NumberMatcher) String() string {
	return m.op.String() + " " + strconv.FormatInt(m.value, 10)
}

// format returns the predicate in the rule condition syntax. The names of the
// case-insensitive operators start with an i.
func format(op string, fold bool, vals []string) string {
	if fold {
		op = "i" + op
	}
	return op + " ('" + strings.Join(vals, "', '") + "')"
}

// NewMatcher creates the matcher for the comparison operator and its operands.
// The second return value is false if the operator can't be approved, e.g. the
// fuzzy match, or if there are no operands.
func NewMatcher(op lexer.Token, vals []string) (Matcher, bool) {
	if len(vals) == 0 {
		return nil, false
	}
	vals = slices.Clone(vals)
	switch op {
	case lexer.Eq, lexer.IEq:
		if len(vals) != 1 {
			return nil, false
		}
		return ExactMatcher{value: vals[0], fold: op == lexer.IEq}, true
	case lexer.In, lexer.IIn:
		return newMembershipMatcher(vals, op == lexer.IIn), true
	case lexer.Intersects, lexer.IIntersects:
		return IntersectsMatcher{newMembershipMatcher(vals, op == lexer.IIntersects)}, true
	case lexer.Startswith:
		return PrefixMatcher{prefixes: vals}, true
	case lexer.IStartswith:
		return PrefixMatcher{prefixes: lower(vals), fold: true}, true
	case lexer.Endswith:
		return SuffixMatcher{suffixes: vals}, true
	case lexer.IEndswith:
		return SuffixMatcher{suffixes: lower(vals), fold: true}, true
	case lexer.Contains:
		return ContainsMatcher{substrs: vals}, true
	case lexer.IContains:
		return ContainsMatcher{substrs: lower(vals), fold: true}, true
	case lexer.Matches, lexer.IMatches:
		return PatternMatcher{patterns: vals, fold: op == lexer.IMatches}, true
	}
	return nil, false
}

// newNumberMatcher creates the matcher for the comparison with the number. The
// second return value is false if the operator doesn't compare numbers.
func newNumberMatcher(op lexer.Token, value int64) (Matcher, bool) {
	switch op {
	case lexer.Eq, lexer.Neq, lexer.Lt, lexer.Lte, lexer.Gt, lexer.Gte:
		return NumberMatcher{op: op, value: value}, true
	}
	return nil, false
}

func lower(vals []string) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = strings.ToLower(v)
	}
	return out
}

// opCost ranks the operators by how expensive their matchers are, so the
// cheap predicates of an approver reject the event before the wildcards run.
func opCost(op lexer.Token) int {
	switch op {
	case lexer.Startswith, lexer.IStartswith, lexer.Endswith, lexer.IEndswith:
		return 1
	case lexer.Contains, lexer.IContains:
		return 2
	case lexer.Matches, lexer.IMatches:
		return 3
	default:
		return 0
	}
}
