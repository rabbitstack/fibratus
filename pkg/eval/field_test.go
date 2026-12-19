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
	"testing"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFieldsAreUnique(t *testing.T) {
	var f Fields
	f.Add(fields.PsName, "ps.name", "")
	f.Add(fields.PsName, "ps.name", "")
	f.Add(fields.FileName, "file.name", "")
	// the field bound to a different aliases is a distinct field
	f.Add(fields.PsName, "$e1.ps.name", "e1")
	f.Add(fields.PsName, "$e1.ps.name", "e1")
	f.Add(fields.PsName, "$e2.ps.name", "e2")
	// fields with arguments are distinct from fields without
	f.Add(fields.EvtArg, "evt.arg", "cmdline")
	f.Add(fields.EvtArg, "evt.arg", "exe")

	assert.Len(t, f, 6)
}

func TestFieldIntArg(t *testing.T) {
	var tests = []struct {
		name  string
		field Field
		n     int
		err   bool
	}{
		{"numeric argument", NewField(fields.PsAncestor, "ps.ancestor", "1"), 1, false},
		{"zero", NewField(fields.PsAncestor, "ps.ancestor", "0"), 0, false},
		{"negative", NewField(fields.PsAncestor, "ps.ancestor", "-1"), -1, false},
		{"not a number", NewField(fields.PsAncestor, "ps.ancestor", "parent"), 0, true},
		{"no argument", NewField(fields.PsName, "ps.name", ""), 0, true},
		// a field that wasn't made by NewField still parses its argument
		{"literal field", Field{Name: fields.PsAncestor, Value: "ps.ancestor", Arg: "7"}, 7, false},
		{"literal field with a bad argument", Field{Name: fields.PsAncestor, Value: "ps.ancestor", Arg: "x"}, 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n, err := tt.field.IntArg()
			if tt.err {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.n, n)
		})
	}
}

func TestNewFieldParsesNumericArgumentOnce(t *testing.T) {
	f := NewField(fields.PsAncestor, "ps.ancestor", "3")
	assert.True(t, f.hasN)
	assert.Equal(t, 3, f.n)
	assert.Equal(t, "ps.ancestor[3]", f.String())

	// a string argument is left alone
	f = NewField(fields.EvtArg, "evt.arg", "cmdline")
	assert.False(t, f.hasN)
	assert.Equal(t, "cmdline", f.Arg)
}

func TestSegmentsAreUnique(t *testing.T) {
	var s Segments
	s.Add("mod", fields.PathSegment)
	s.Add("mod", fields.PathSegment)
	s.Add("mod", fields.NameSegment)
	// the same attribute read through another variable is a distinct segment
	s.Add("m", fields.PathSegment)

	assert.Equal(t, Segments{
		{BoundVar: "mod", Name: fields.PathSegment},
		{BoundVar: "mod", Name: fields.NameSegment},
		{BoundVar: "m", Name: fields.PathSegment},
	}, s)
}

func TestSegmentsHas(t *testing.T) {
	var s Segments
	assert.False(t, s.Has(fields.PathSegment), "the empty set has no segments")

	s.Add("mod", fields.PathSegment)
	s.Add("sec", fields.EntropySegment)
	assert.True(t, s.Has(fields.PathSegment))
	assert.True(t, s.Has(fields.EntropySegment))
	assert.False(t, s.Has(fields.MD5Segment))
}

// segmentsModel records the segments the program prepares the resolvers for.
type segmentsModel struct {
	fakeModel
	segments Segments
}

func (m *segmentsModel) Prepare(flds Fields, segs Segments) *Resolvers {
	m.segments = segs
	return m.fakeModel.Prepare(flds, segs)
}

func TestProgramCollectsSegments(t *testing.T) {
	var tests = []struct {
		expr     string
		segments Segments
	}{
		{`evt.pid = 1`, nil},
		{
			`foreach(ps._modules, $mod, $mod.path imatches '?:\\Windows\\*' and $mod.name = 'ntdll.dll')`,
			Segments{{BoundVar: "mod", Name: fields.PathSegment}, {BoundVar: "mod", Name: fields.NameSegment}},
		},
		{
			`foreach(ps._modules, $mod, $mod.path = 'a' or $mod.path = 'b')`,
			Segments{{BoundVar: "mod", Name: fields.PathSegment}},
		},
		{
			`foreach(ps._modules, $mod, $mod.path imatches '*ntdll.dll' and $mod.size > 10 and $mod.path != '')`,
			Segments{{BoundVar: "mod", Name: fields.PathSegment}, {BoundVar: "mod", Name: fields.SizeSegment}},
		},
		{
			`foreach(pe._sections, $s, $s.entropy > 7.0) and foreach(ps._mmaps, $m, $m.protection = 'RWX')`,
			Segments{{BoundVar: "s", Name: fields.EntropySegment}, {BoundVar: "m", Name: fields.ProtectionSegment}},
		},
		{
			`evt.pid = 1 and foreach(thread._callstack, $f, $f.symbol = 'ntdll.dll!NtAllocateVirtualMemory' and $f.module = 'C:\\Windows\\System32\\ntdll.dll')`,
			Segments{{BoundVar: "f", Name: fields.SymbolSegment}, {BoundVar: "f", Name: fields.ModuleSegment}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			m := &segmentsModel{fakeModel: *newFakeModel()}
			for _, f := range []fields.Field{fields.PsModules, fields.PeSections, fields.PsMmaps, fields.ThreadCallstack} {
				m.evaluators[f] = &IteratorEvaluator[string]{Iter: Iterated(func(*Context) []string { return nil })}
			}
			p, err := NewProgram("t", tt.expr, WithModel(m))
			require.NoError(t, err)
			assert.ElementsMatch(t, tt.segments, p.GetSegments())
			assert.ElementsMatch(t, tt.segments, m.segments, "the model is told about the segments of the expression")
		})
	}
}
