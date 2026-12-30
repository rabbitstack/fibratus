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

package rulemodel

import (
	"fmt"
	"slices"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/compiler/lexer"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

// FieldWarning is a problem with a field of the expression that is known when
// the rule is loaded, as opposed to when an event is evaluated.
type FieldWarning struct {
	Field fields.Field
	// Reason explains the problem, e.g. which event types the rule is scoped to
	Reason string
}

func (w FieldWarning) String() string { return fmt.Sprintf("%s %s", w.Field, w.Reason) }

// FieldWarnings returns the warnings about the fields the program references:
//
//   - a field that has no value for any event type in the scope of the
//     expression, so the comparison on it only ever sees the default value. The
//     scope lists the event types, and the gate of the field tells which of
//     them can serve it
//   - a field whose event source is disabled, so no event that carries it is
//     ever produced. The predicate tells whether the field is enabled, and a nil
//     one assumes every field is
//   - a field that no source ever served and always reads as the default value
//
// The fields of the bound variables aren't checked, since their events are
// the ones of the other steps of the sequence.
func FieldWarnings(p *eval.Program, enabled func(fields.Field) bool) []FieldWarning {
	var ws []FieldWarning
	scope := p.GetScope()
	for _, f := range p.GetFields() {
		if !HasEvaluator(f.Name) {
			ws = append(ws, FieldWarning{f.Name, "isn't read from any source, so it always evaluates to the default value"})
			continue
		}
		if !scope.IsUnbounded() && !canOccur(f.Name, scope) {
			ws = append(ws, FieldWarning{f.Name, fmt.Sprintf("is never available in the event types the rule is scoped to (%s), so it always evaluates to the default value", scopeNames(scope))})
			continue
		}
		if enabled != nil && !enabled(f.Name) {
			ws = append(ws, FieldWarning{f.Name, "is read from an event source that is disabled, so it always evaluates to the default value"})
		}
	}
	return ws
}

// canOccur reports whether any of the event types in the scope can carry
// the value of the field, given the process state and the callstack are present.
func canOccur(f fields.Field, scope eval.Scope) bool {
	accessor := accessibleFor(f)
	if accessor == nil {
		return true
	}
	return slices.ContainsFunc(scope, func(t event.Type) bool {
		e := &event.Event{Type: t, PS: &pstypes.PS{}, Callstack: callstack.Callstack{{}}}
		return accessor(e)
	})
}

// scopeNames returns the comma separated names of the event types of the scope.
func scopeNames(s eval.Scope) string {
	names := make([]string, len(s))
	for i, t := range s {
		names[i] = t.String()
	}
	return strings.Join(names, ", ")
}

// IsExpensive reports whether reading the field is costly: it parses a PE,
// verifies a signature, walks a callstack, queries the file metadata store or
// resolves addresses with the reverse DNS cache. The flag is informative. It
// never changes how an expression is evaluated, which is decided by the order
// the operands are written in. It is only used to warn about the rules that
// pay for such a field before they check something cheap.
func IsExpensive(f fields.Field) bool {
	switch f {
	case fields.FileIsDLL, fields.FileIsDriver, fields.FileIsExecutable,
		fields.NetSIPNames, fields.NetDIPNames:
		return true
	}
	s := string(f)
	return f.IsPeField() ||
		strings.Contains(s, ".signature.") ||
		isCallstack(f) ||
		f.IsImageCert() ||
		isModuleFileMeta(f)
}

// isCallstack reports if the field reads the resolved call stack.
func isCallstack(f fields.Field) bool { return strings.Contains(string(f), ".callstack.") }

// isModuleFileMeta reports if the module field reads the file metadata store.
func isModuleFileMeta(f fields.Field) bool {
	switch f {
	case fields.ImageIsDLL, fields.ImageIsDriver, fields.ImageIsExecutable, fields.ImageIsDotnet,
		fields.ModuleIsDLL, fields.ModuleIsDriver, fields.ModuleIsExecutable, fields.ModuleIsDotnet,
		fields.DllIsDotnet:
		return true
	}
	return false
}

// OrderWarning reports an expensive field that is read before a cheap one
// in the same chain of the logical operator. The operands are evaluated in
// written order, so swapping them lets the cheap operand reject the event
// before the expensive one is reached.
type OrderWarning struct {
	Expensive fields.Field
	Cheap     fields.Field
}

// ExpensiveBeforeCheap lists the places where an operand that reads an
// expensive field precedes an operand that reads only cheap fields, in a
// chain of AND or OR operators. Pseudo fields are not taken into account,
// and the event predicate that opens a chain is never asked to move. A macro
// counts as one condition. Exceptions belong at the end, so a negated operand
// is never asked to move ahead either. The call stack condition follows the
// event predicate, so nothing is asked to move ahead of it.
func ExpensiveBeforeCheap(p *eval.Program) []OrderWarning {
	var ws []OrderWarning
	lintOrder(p.GetExpr(), IsExpensive, func(w OrderWarning) { ws = append(ws, w) })
	return ws
}

// lintOrder walks the expression and calls report for every expensive operand
// that has a cheap one after it in the same chain.
func lintOrder(expr ast.Expr, expensive func(fields.Field) bool, report func(OrderWarning)) {
	switch expr := expr.(type) {
	case *ast.SequenceExpr:
		for _, step := range expr.Steps {
			lintOrder(step.Expr, expensive, report)
		}
	case *ast.ParenExpr:
		lintOrder(expr.Expr, expensive, report)
	case *ast.NotExpr:
		lintOrder(expr.Expr, expensive, report)
	case *ast.BinaryExpr:
		if expr.Op != lexer.And && expr.Op != lexer.Or {
			return
		}
		operands := chain(expr.RHS, expr.Op, chain(expr.LHS, expr.Op, nil))
		for _, op := range operands {
			lintOrder(op, expensive, report)
		}
		for i, op := range operands {
			// the event predicate stays first, whatever its macro reads
			if i == 0 && slices.Contains(operandFields(op), fields.EvtName) {
				continue
			}
			ef, ok := firstExpensive(op, expensive)
			if !ok {
				continue
			}
			for _, later := range operands[i+1:] {
				if isNegated(later) {
					continue
				}
				if cf, ok := onlyCheap(later, expensive); ok {
					report(OrderWarning{Expensive: ef, Cheap: cf})
					break
				}
			}
		}
	}
}

// isNegated reports if the operand is an exception, such as not (...)
// or a negated operator.
func isNegated(expr ast.Expr) bool {
	for {
		switch e := expr.(type) {
		case *ast.ParenExpr:
			expr = e.Expr
		case *ast.NotExpr:
			return true
		default:
			return false
		}
	}
}

// chain flattens the nested expressions of the same operator in written order,
// stopping at the macro bodies.
func chain(expr ast.Expr, op lexer.Token, operands []ast.Expr) []ast.Expr {
	if b, ok := expr.(*ast.BinaryExpr); ok && b.Op == op && !b.Macro {
		return chain(b.RHS, op, chain(b.LHS, op, operands))
	}
	return append(operands, expr)
}

func operandFields(expr ast.Expr) []fields.Field {
	var flds []fields.Field
	ast.WalkFunc(expr, func(n ast.Node) {
		if f, ok := n.(*ast.FieldLiteral); ok {
			flds = append(flds, f.Field)
		}
	})
	return flds
}

func firstExpensive(expr ast.Expr, expensive func(fields.Field) bool) (fields.Field, bool) {
	for _, f := range operandFields(expr) {
		if !fields.IsPseudoField(f) && !isCallstack(f) && expensive(f) {
			return f, true
		}
	}
	return "", false
}

// onlyCheap reports if the operand reads at least one field, and
// none of them is expensive. It returns the first field of the operand.
// An operand that iterates a pseudo field is never cheap, since it walks
// a collection whatever fields its predicate reads.
func onlyCheap(expr ast.Expr, expensive func(fields.Field) bool) (fields.Field, bool) {
	flds := operandFields(expr)
	if len(flds) == 0 {
		return "", false
	}
	if slices.ContainsFunc(flds, expensive) || slices.ContainsFunc(flds, fields.IsPseudoField) {
		return "", false
	}
	return flds[0], true
}
