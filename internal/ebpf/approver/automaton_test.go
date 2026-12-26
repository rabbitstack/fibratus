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

package approver_test

import (
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/rabbitstack/fibratus/internal/ebpf/approver"
	"github.com/rabbitstack/fibratus/internal/ebpf/approver/approvertest"
	"github.com/rabbitstack/fibratus/pkg/util/wildcard"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// matches tells whether any of the patterns is found in the string. The name of a socket
// is the only string that isn't a path.
func matches(t testing.TB, attr approver.Attribute, s string, patterns ...approver.Pattern) bool {
	t.Helper()
	table := compile(t, approver.Approver{{Attribute: attr, Values: approver.Strings(patterns)}})
	return approvertest.Approves(table, openat, approvertest.Event{attr: s})
}

func TestPatterns(t *testing.T) {
	tests := []struct {
		pattern  string
		fold     bool
		matches  []string
		rejected []string
	}{
		{"", false, []string{""}, []string{"a"}},
		{"/etc/passwd", false, []string{"/etc/passwd"}, []string{"", "/etc/passw", "/etc/passwd-", "x/etc/passwd", "/ETC/passwd"}},
		{"/etc/passwd", true, []string{"/etc/passwd", "/ETC/Passwd"}, []string{"/etc/passw", "/etc/passwd-", "\x0fetc/passwd"}},
		{"/etc/*", false, []string{"/etc/", "/etc/x"}, []string{"/etc", "/et/x", "/x/etc/"}},
		{"*.sh", false, []string{".sh", "/tmp/x.sh", "/tmp/x.sh.sh"}, []string{"/tmp/x.sh.bak", "/tmp/x.s"}},
		{"*ssh*", true, []string{"ssh", "/root/.SSH/x", "/usr/bin/sshd", "sssh"}, []string{"", "/s/s/h", "ss"}},
		{"/home/*/.ssh/*", false, []string{"/home/a/.ssh/x", "/home/a/b/.ssh/", "/home//.ssh/"}, []string{"/home/a/.ssh", "/root/.ssh/x", "/x/home/a/.ssh/x"}},
		{"/a/*/b/*/c", false, []string{"/a/x/b/y/c", "/a/b/b/b/c"}, []string{"/a/x/b/y/cc", "/a/x/c", "/b/x/a/y/c"}},
		{"/tmp/?", false, []string{"/tmp/x", "/tmp/\xc3\xa9", "/tmp/\xff"}, []string{"/tmp/", "/tmp/xy"}},
		{"*?.py", false, []string{"x.py", "/x.py"}, []string{".py"}},
		{"/tmp/??/*", false, []string{"/tmp/ab/x", "/tmp/\xc3\xa9a/x"}, []string{"/tmp/a/x", "/tmp/abc/x"}},
		{"**", false, []string{"", "x"}, nil},
		{"a**b", false, []string{"ab", "axb"}, []string{"a", "b", "ba"}},
		{`\*\?\\`, false, []string{`*?\`}, []string{"ab", `x?\`}},
		{`tail\`, false, []string{`tail\`}, []string{"tail"}},
		{"caf\u00e9", false, []string{"caf\u00e9"}, []string{"caf\u00c9", "cafe", "caf\xc3"}},
		{"CAF\u00c9", true, []string{"caf\u00e9"}, []string{"caf"}},
		// these characters are the same as k, s and i if the case is ignored
		{"k", true, []string{"k", "K", "\u212a"}, []string{"l", "\x0b"}},
		{"s", true, []string{"s", "S", "\u017f"}, []string{"t"}},
		{"i", true, []string{"i", "I", "\u0130"}, []string{"j"}},
		{"\u212a", true, []string{"k", "K", "\u212a"}, nil},
		{"k", false, []string{"k"}, []string{"K", "\u212a"}},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%q", tt.pattern), func(t *testing.T) {
			p := approver.Pattern{Text: tt.pattern, Fold: tt.fold}
			for _, s := range tt.matches {
				assert.True(t, matches(t, approver.NetUnixPath, s, p), "%q", s)
			}
			for _, s := range tt.rejected {
				assert.False(t, matches(t, approver.NetUnixPath, s, p), "%q", s)
			}
		})
	}
}

// The programs don't know what becomes of a path that userspace cleans.
func TestUncleanPathsAreApproved(t *testing.T) {
	p := approver.Pattern{Text: "/etc/passwd"}
	for _, s := range []string{
		"/etc//passwd", "/etc/./passwd", "/etc/x/../passwd", "/etc/passwd/", "/etc/passwd/.", "/etc/passwd/x/..", "./etc", "//",
	} {
		assert.True(t, matches(t, approver.FilePath, s, p), "%q", s)
		assert.True(t, matches(t, approver.FilePathTarget, s, p), "%q", s)
		assert.False(t, matches(t, approver.NetUnixPath, s, p), "%q", s)
	}
	for _, s := range []string{"", "/", "/etc/passwd.", "/etc/.passwd", "/etc/..passwd", "/etc/passwd..", "/etc/x./passwd", ".", "..", "../etc"} {
		assert.False(t, matches(t, approver.FilePath, s, p), "%q", s)
	}
}

func TestManyPatterns(t *testing.T) {
	// the pieces of these patterns outnumber the progress bits
	patterns := make([]approver.Pattern, 0, 500)
	for i := range 500 {
		patterns = append(patterns, approver.Pattern{Text: fmt.Sprintf("/data%d/*/secret%d/*.key", i, i)})
	}
	table := compile(t, approver.Approver{{Attribute: approver.FilePath, Values: approver.Strings(patterns)}})
	for i := range 500 {
		evt := approvertest.Event{approver.FilePath: fmt.Sprintf("/data%d/x/secret%d/y.key", i, i)}
		require.True(t, approvertest.Approves(table, openat, evt), evt)
	}
	assert.False(t, approvertest.Approves(table, openat, approvertest.Event{approver.FilePath: "/usr/lib/libc.so.6"}))
}

// Patterns that need too much space are cut. That may approve more, but never less.
func TestOversizedPatterns(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2))
	tests := []struct {
		name     string
		patterns func() []approver.Pattern
	}{
		{"question marks that multiply the states", func() []approver.Pattern {
			return []approver.Pattern{{Text: "*a????????????????????b*"}, {Text: "*c????????????????d"}}
		}},
		{"long lists", func() []approver.Pattern {
			patterns := make([]approver.Pattern, 0, 20000)
			for range cap(patterns) {
				patterns = append(patterns, approver.Pattern{Text: fmt.Sprintf("/%x/%x", rnd.Uint64(), rnd.Uint64())})
			}
			return patterns
		}},
		{"a pattern that is longer than any file name", func() []approver.Pattern {
			return []approver.Pattern{{Text: "/" + strings.Repeat("x", 5000)}, {Text: "*" + strings.Repeat("y", 5000)}}
		}},
		{"more pieces than there are bits in a word", func() []approver.Pattern {
			return []approver.Pattern{{Text: strings.Repeat("ab*", 100)}}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			patterns := tt.patterns()
			table := compile(t,
				approver.Approver{{Attribute: approver.FilePath, Values: approver.Strings(patterns)}},
				approver.Approver{text(approver.FilePathTarget, "/etc/*")},
			)
			for _, p := range patterns {
				s := strings.NewReplacer("?", "z", "*", "/z").Replace(p.Text)
				evt := approvertest.Event{approver.FilePath: s, approver.FilePathTarget: "/usr/x"}
				require.True(t, approvertest.Approves(table, openat, evt), s)
			}
			evt := approvertest.Event{approver.FilePath: "0/0", approver.FilePathTarget: "/usr/x"}
			assert.False(t, approvertest.Approves(table, openat, evt), "the patterns have lost their effect")
		})
	}
}

// FuzzPatterns checks that the programs never miss a string that the rule engine
// matches. The patterns are separated by line feeds.
func FuzzPatterns(f *testing.F) {
	f.Add("/etc/*\n*.sh", "/etc/passwd", false)
	f.Add("/home/*/.ssh/*", "/HOME/a/.SSH/x", true)
	f.Add("*a?b*\n??", "xaYb", true)
	f.Add("\u212a*\ns?", "k\u017f\xff", true)
	f.Fuzz(func(t *testing.T, patterns, s string, fold bool) {
		if strings.Contains(s, "\x00") || len(patterns) > 200 {
			t.Skip()
		}
		var want, ascii bool
		var ps []approver.Pattern
		ascii = isASCII(patterns + s)
		for _, p := range strings.Split(patterns, "\n") {
			if strings.ContainsAny(p, "\\\ufffd") {
				t.Skip()
			}
			want = want || wildcard.Match(p, s, !fold)
			ps = append(ps, approver.Pattern{Text: p, Fold: fold})
		}
		got := matches(t, approver.NetUnixPath, s, ps...)
		if want && !got {
			t.Fatalf("%q doesn't match %q", s, patterns)
		}
		// the pieces of a pattern may overlap, which the programs don't notice
		if got && !want && ascii && !strings.Contains(strings.Trim(patterns, "*"), "*") {
			t.Fatalf("%q matches %q", s, patterns)
		}
	})
}

func isASCII(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r >= 0x80 })
}

func BenchmarkCompile(b *testing.B) {
	for _, n := range []int{10, 200} {
		patterns := make([]approver.Pattern, 0, 2*n)
		for i := range n {
			patterns = append(patterns,
				approver.Pattern{Text: fmt.Sprintf("/home/*/.config/app%d/*", i)},
				approver.Pattern{Text: fmt.Sprintf("/usr/local/bin/tool%d", i), Fold: true},
			)
		}
		b.Run(fmt.Sprintf("patterns=%d", 2*n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				compile(b, approver.Approver{{Attribute: approver.FilePath, Values: approver.Strings(patterns)}})
			}
		})
	}
}
