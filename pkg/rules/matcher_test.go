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
	"strings"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/compiler/lexer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMatchers(t *testing.T) {
	var tests = []struct {
		name    string
		op      lexer.Token
		vals    []string
		matches []string
		rejects []string
		str     string
	}{
		{"eq", lexer.Eq, []string{"a.exe"}, []string{"a.exe"}, []string{"A.EXE", "b.exe", ""}, "= 'a.exe'"},
		{"ieq", lexer.IEq, []string{"a.exe"}, []string{"a.exe", "A.EXE"}, []string{"b.exe", "a.exe "}, "ieq 'a.exe'"},
		{"in", lexer.In, []string{"a", "b"}, []string{"a", "b"}, []string{"A", "c"}, "in ('a', 'b')"},
		{"iin", lexer.IIn, []string{"A", "b"}, []string{"a", "B", "A"}, []string{"c", "ab"}, "iin ('A', 'b')"},
		{"istartswith", lexer.IStartswith, []string{"C:\\Win", "d:"}, []string{"c:\\windows", "D:\\x"}, []string{"e:\\win", "x c:\\win"}, "istartswith ('c:\\win', 'd:')"},
		{"iendswith", lexer.IEndswith, []string{".EXE"}, []string{"a.exe", "A.Exe"}, []string{"a.exe.txt"}, "iendswith ('.exe')"},
		{"icontains", lexer.IContains, []string{"Cred", "tok"}, []string{"my CREDS", "xTOKx"}, []string{"password"}, "icontains ('cred', 'tok')"},
		{"intersects", lexer.Intersects, []string{"RD", "WR"}, []string{"RD", "WR"}, []string{"rd", "RDWR"}, "intersects ('RD', 'WR')"},
		{"iintersects", lexer.IIntersects, []string{"RD", "WR"}, []string{"rd", "WR"}, []string{"RDWR"}, "iintersects ('RD', 'WR')"},
		{"startswith", lexer.Startswith, []string{"/Etc", "/usr"}, []string{"/Etc/x", "/usr"}, []string{"/etc/x", "/", "x/usr"}, "startswith ('/Etc', '/usr')"},
		{"endswith", lexer.Endswith, []string{".So"}, []string{"a.So"}, []string{"a.so", ".So.1"}, "endswith ('.So')"},
		{"contains", lexer.Contains, []string{"Cred", "tok"}, []string{"myCreds", "xtokx"}, []string{"creds", "TOK"}, "contains ('Cred', 'tok')"},
		{"matches", lexer.Matches, []string{"/Tmp/*.sh", "/x?"}, []string{"/Tmp/a.sh", "/xy"}, []string{"/tmp/a.sh", "/x", "/X1"}, "matches ('/Tmp/*.sh', '/x?')"},
		{"imatches", lexer.IMatches, []string{"?:\\Windows\\*.dll", "*.sys"}, []string{"C:\\WINDOWS\\a.dll", "x.SYS"}, []string{"c:\\temp\\a.dll", "a.exe"}, "imatches ('?:\\Windows\\*.dll', '*.sys')"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, ok := NewMatcher(tt.op, tt.vals)
			require.True(t, ok)
			for _, v := range tt.matches {
				assert.True(t, m.Match(v), v)
			}
			for _, v := range tt.rejects {
				assert.False(t, m.Match(v), v)
			}
			assert.Equal(t, tt.str, m.String())
		})
	}
}

func TestMatcherTypes(t *testing.T) {
	var tests = []struct {
		op  lexer.Token
		typ Matcher
	}{
		{lexer.Eq, ExactMatcher{}},
		{lexer.IEq, ExactMatcher{}},
		{lexer.In, MembershipMatcher{}},
		{lexer.IIn, MembershipMatcher{}},
		{lexer.Startswith, PrefixMatcher{}},
		{lexer.IStartswith, PrefixMatcher{}},
		{lexer.Endswith, SuffixMatcher{}},
		{lexer.IEndswith, SuffixMatcher{}},
		{lexer.Contains, ContainsMatcher{}},
		{lexer.IContains, ContainsMatcher{}},
		{lexer.Matches, PatternMatcher{}},
		{lexer.IMatches, PatternMatcher{}},
		{lexer.Intersects, IntersectsMatcher{}},
		{lexer.IIntersects, IntersectsMatcher{}},
	}
	for _, tt := range tests {
		t.Run(tt.op.String(), func(t *testing.T) {
			m, ok := NewMatcher(tt.op, []string{"a"})
			require.True(t, ok)
			assert.IsType(t, tt.typ, m)
		})
	}
}

func TestNewMatcherRejectsUnsupported(t *testing.T) {
	for _, op := range []lexer.Token{lexer.Fuzzy, lexer.IFuzzynorm, lexer.Neq, lexer.Lt, lexer.And} {
		_, ok := NewMatcher(op, []string{"a"})
		assert.False(t, ok, op.String())
	}
	// no operands
	_, ok := NewMatcher(lexer.Eq, nil)
	assert.False(t, ok)
	// the equality operator accepts a single operand
	_, ok = NewMatcher(lexer.Eq, []string{"a", "b"})
	assert.False(t, ok)
}

func TestNumberMatcher(t *testing.T) {
	tests := []struct {
		op      lexer.Token
		matches []string
		rejects []string
	}{
		{lexer.Eq, []string{"5", "05"}, []string{"4", "-5", "", "five"}},
		{lexer.Neq, []string{"4", "-5"}, []string{"5", "five"}},
		{lexer.Lt, []string{"4", "-9223372036854775808"}, []string{"5", "6"}},
		{lexer.Lte, []string{"4", "5"}, []string{"6"}},
		{lexer.Gt, []string{"6", "9223372036854775807"}, []string{"5", "4"}},
		{lexer.Gte, []string{"5", "6"}, []string{"4"}},
	}
	for _, tt := range tests {
		t.Run(tt.op.String(), func(t *testing.T) {
			m, ok := newNumberMatcher(tt.op, 5)
			require.True(t, ok)
			for _, v := range tt.matches {
				assert.True(t, m.Match(v), v)
			}
			for _, v := range tt.rejects {
				assert.False(t, m.Match(v), v)
			}
			assert.Equal(t, tt.op.String()+" 5", m.String())
		})
	}
	_, ok := newNumberMatcher(lexer.In, 5)
	assert.False(t, ok)
}

func TestMatcherDoesNotAliasOperands(t *testing.T) {
	vals := []string{"A", "B"}
	m, ok := NewMatcher(lexer.IIn, vals)
	require.True(t, ok)
	vals[0] = "Z"
	assert.True(t, m.Match("a"))
	assert.False(t, m.Match("z"))
}

func TestMembershipMatcherFold(t *testing.T) {
	long := strings.Repeat("A", 300)
	m, ok := NewMatcher(lexer.IIn, []string{"svchost.exe", "İstanbul", "K", strings.ToLower(long)})
	require.True(t, ok)

	tests := []struct {
		value   string
		matches bool
	}{
		{"svchost.exe", true},
		{"SvcHost.EXE", true},
		{"svchost.ex", false},
		{"", false},
		// non-ASCII values fold the way strings.ToLower does
		{"İSTANBUL", true},
		{"\u212a", true}, // Kelvin sign lowers to k
		{long, true},
		{long + "A", false},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.matches, m.Match(tt.value), tt.value)
	}
	assert.Zero(t, testing.AllocsPerRun(100, func() { m.Match("C:\\Windows\\System32\\SVCHOST.EXE") }))
}

func BenchmarkMembershipMatcher(b *testing.B) {
	m, ok := NewMatcher(lexer.IIn, []string{"svchost.exe", "lsass.exe", "services.exe", "wininit.exe"})
	require.True(b, ok)

	b.ReportAllocs()
	for b.Loop() {
		m.Match("C:\\Windows\\System32\\SVCHOST.EXE")
	}
}
