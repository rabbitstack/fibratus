//go:build !integration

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
	"testing"

	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/compiler/parser"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func warnedFields(ws []FieldWarning) []string {
	var names []string
	for _, w := range ws {
		names = append(names, string(w.Field))
	}
	return names
}

func TestFieldWarnings(t *testing.T) {
	enabledAll := func(fields.Field) bool { return true }
	noFile := func(f fields.Field) bool { return !f.IsFileField() }

	tests := []struct {
		name    string
		expr    string
		enabled func(fields.Field) bool
		want    []string
	}{
		{"fields of the scope", fileScoped + ` and file.path = '/tmp/x' and ps.name = 'bash'`, enabledAll, nil},
		{"a nil predicate enables everything", fileScoped + ` and file.path = '/tmp/x'`, nil, nil},
		{"field of another category", fileScoped + ` and net.dport = 80`, enabledAll, []string{"net.dport"}},
		{"field of another category in an or branch", fileScoped + ` and (file.path = '/tmp/x' or net.dport = 80)`, enabledAll, []string{"net.dport"}},
		{"evt fields serve every event", fileScoped + ` and evt.pid = 1`, enabledAll, nil},
		{"disabled source", fileScoped + ` and file.path = '/tmp/x'`, noFile, []string{"file.path"}},
		{"disabled source of an unrelated field", fileScoped + ` and ps.name = 'bash'`, noFile, nil},
		{"fields of a union of types", `evt.name in ('` + fileEvt + `', '` + netEvt + `') and (file.path = '/tmp/x' or net.dport = 80)`, enabledAll, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := eval.NewProgram("t", tt.expr, eval.WithModel(New()))
			require.NoError(t, err)
			assert.Equal(t, tt.want, warnedFields(FieldWarnings(p, tt.enabled)))
		})
	}
}

func TestFieldWarningExplainsTheScope(t *testing.T) {
	p, err := eval.NewProgram("t", fileScoped+` and net.dport = 80`, eval.WithModel(New()))
	require.NoError(t, err)
	ws := FieldWarnings(p, nil)
	require.Len(t, ws, 1)
	assert.Contains(t, ws[0].String(), "net.dport")
	assert.Contains(t, ws[0].String(), fileEvt)
}

func TestFieldWarningForFieldNobodyServes(t *testing.T) {
	// the field is declared on Windows only, and no source ever served it
	if _, declared := fields.Lookup(fields.PsDTB); !declared {
		t.Skip("ps.dtb isn't declared on this platform")
	}
	p, err := eval.NewProgram("t", `evt.name = 'x' and ps.dtb = 'ffff'`, eval.WithModel(New()))
	require.NoError(t, err)
	assert.Equal(t, []string{"ps.dtb"}, warnedFields(FieldWarnings(p, nil)))
}

func TestIsExpensive(t *testing.T) {
	for _, f := range []fields.Field{
		fields.PsSignatureTrusted, fields.FileIsDLL, fields.NetDIPNames, fields.ThreadCallstackSummary,
		"ps.pe.imphash", "pe.is_dll", "module.signature.exists",
	} {
		assert.True(t, IsExpensive(f), f)
	}
	for _, f := range []fields.Field{fields.EvtName, fields.PsName, fields.FilePath, fields.NetDIP, fields.RegistryPath} {
		assert.False(t, IsExpensive(f), f)
	}
}

func TestLintOrder(t *testing.T) {
	// evt.desc stands in for an expensive field, since the expensive
	// fields are Windows only
	expensive := func(f fields.Field) bool { return f == fields.EvtDesc }

	tests := []struct {
		expr string
		want []OrderWarning
	}{
		{`evt.name = 'a' and evt.desc = 'b'`, nil},
		{`evt.desc = 'b' and evt.name = 'a'`, []OrderWarning{{fields.EvtDesc, fields.EvtName}}},
		{`evt.desc = 'b' or evt.name = 'a'`, []OrderWarning{{fields.EvtDesc, fields.EvtName}}},
		{`evt.desc = 'b' and evt.desc = 'c'`, nil},
		{`evt.desc = 'b' and evt.pid = 1 and evt.name = 'a'`, []OrderWarning{{fields.EvtDesc, fields.EvtPID}}},
		{`evt.pid = 1 and (evt.desc = 'b' and evt.name = 'a')`, []OrderWarning{{fields.EvtDesc, fields.EvtName}}},
		{`(evt.desc = 'b' or evt.pid = 1) and evt.name = 'a'`, []OrderWarning{{fields.EvtDesc, fields.EvtName}, {fields.EvtDesc, fields.EvtPID}}},
		{`evt.desc = 'b' and true`, nil},
		{`evt.name = 'a'`, nil},
		{`not (evt.desc = 'b' and evt.name = 'a')`, []OrderWarning{{fields.EvtDesc, fields.EvtName}}},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			expr, err := parser.Parse(tt.expr)
			require.NoError(t, err)
			var got []OrderWarning
			lintOrder(expr, expensive, func(w OrderWarning) { got = append(got, w) })
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}

func TestLintOrderIgnoresPseudoFields(t *testing.T) {
	// ps._modules stands in for both kinds, since it must be neither
	expensive := func(f fields.Field) bool { return f == fields.EvtDesc || f == fields.PsModules }

	tests := []struct {
		expr string
		want []OrderWarning
	}{
		{`evt.desc = 'b' and foreach(ps._modules, $m, $m.name = 'a')`, nil},
		{`evt.desc = 'b' and foreach(ps._modules, $m, $m.name = ps.name, ps.name)`, nil},
		{`foreach(ps._modules, $m, $m.name = 'a') and evt.name = 'a'`, nil},
		{`evt.desc = 'b' and foreach(ps._modules, $m, $m.name = 'a') and evt.name = 'a'`, []OrderWarning{{fields.EvtDesc, fields.EvtName}}},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			expr, err := parser.Parse(tt.expr)
			require.NoError(t, err)
			var got []OrderWarning
			lintOrder(expr, expensive, func(w OrderWarning) { got = append(got, w) })
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}

func TestLintOrderKeepsEventPredicateFirst(t *testing.T) {
	expensive := func(f fields.Field) bool { return f == fields.EvtDesc }

	tests := []struct {
		expr string
		want []OrderWarning
	}{
		{`(evt.name = 'a' and evt.desc = 'b') and evt.pid = 1`, nil},
		{`((evt.name = 'a' and evt.desc = 'b') or evt.name = 'c') and evt.pid = 1`, nil},
		{`evt.name = 'a' and evt.desc = 'b' and evt.pid = 1`, []OrderWarning{{fields.EvtDesc, fields.EvtPID}}},
		{`(evt.name = 'a' and evt.desc = 'b' and evt.pid = 1) and evt.tid = 1`, []OrderWarning{{fields.EvtDesc, fields.EvtPID}}},
		{`evt.pid = 1 and (evt.name = 'a' and evt.desc = 'b') and evt.tid = 1`, []OrderWarning{{fields.EvtDesc, fields.EvtTID}}},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			expr, err := parser.Parse(tt.expr)
			require.NoError(t, err)
			var got []OrderWarning
			lintOrder(expr, expensive, func(w OrderWarning) { got = append(got, w) })
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}

func TestLintOrderKeepsExceptionsLast(t *testing.T) {
	expensive := func(f fields.Field) bool { return f == fields.EvtDesc }

	tests := []struct {
		expr string
		want []OrderWarning
	}{
		{`evt.desc = 'b' and evt.name not in ('a')`, nil},
		{`evt.desc = 'b' and evt.name not imatches 'a*'`, nil},
		{`evt.desc = 'b' and not (evt.name = 'a' and evt.pid = 1)`, nil},
		{`evt.desc = 'b' and (not (evt.name = 'a'))`, nil},
		{`evt.desc = 'b' and evt.name not in ('a') and evt.pid = 1`, []OrderWarning{{fields.EvtDesc, fields.EvtPID}}},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			expr, err := parser.Parse(tt.expr)
			require.NoError(t, err)
			var got []OrderWarning
			lintOrder(expr, expensive, func(w OrderWarning) { got = append(got, w) })
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}

func TestLintOrderKeepsCallstackAhead(t *testing.T) {
	expensive := func(f fields.Field) bool { return f == fields.EvtDesc || f == fields.ThreadCallstackSymbols }

	tests := []struct {
		expr string
		want []OrderWarning
	}{
		{`thread.callstack.symbols imatches 'a' and evt.pid = 1`, nil},
		// the call stack isn't offered as the cheap condition either
		{`evt.desc = 'b' and thread.callstack.symbols imatches 'a'`, nil},
		{`(thread.callstack.symbols imatches 'a' and evt.desc = 'b') and evt.pid = 1`, []OrderWarning{{fields.EvtDesc, fields.EvtPID}}},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			expr, err := parser.Parse(tt.expr)
			require.NoError(t, err)
			var got []OrderWarning
			lintOrder(expr, expensive, func(w OrderWarning) { got = append(got, w) })
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}

func TestLintOrderSequenceSteps(t *testing.T) {
	expensive := func(f fields.Field) bool { return f == fields.EvtDesc }
	expr, err := parser.Parse(`sequence
	|evt.desc = 'a' and evt.name = 'b'| by evt.pid
	|evt.name = 'c'| by evt.pid
	`)
	require.NoError(t, err)
	_, ok := expr.(*ast.SequenceExpr)
	require.True(t, ok)
	var got []OrderWarning
	lintOrder(expr, expensive, func(w OrderWarning) { got = append(got, w) })
	assert.Equal(t, []OrderWarning{{fields.EvtDesc, fields.EvtName}}, got)
}
