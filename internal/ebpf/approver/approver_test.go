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
	"math"
	"testing"

	"github.com/rabbitstack/fibratus/internal/ebpf/approver"
	"github.com/rabbitstack/fibratus/internal/ebpf/approver/approvertest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	openat = 257
	kill   = 62
)

func compile(t testing.TB, approvers ...approver.Approver) *approver.Table {
	t.Helper()
	table, err := approver.Compile(map[uint16][]approver.Approver{openat: approvers})
	require.NoError(t, err)
	return table
}

func number(attr approver.Attribute, values ...int64) approver.Condition {
	var n approver.Numbers
	for _, v := range values {
		n = append(n, approver.Range{From: v, To: v})
	}
	return approver.Condition{Attribute: attr, Values: n}
}

func text(attr approver.Attribute, patterns ...string) approver.Condition {
	var s approver.Strings
	for _, p := range patterns {
		s = append(s, approver.Pattern{Text: p})
	}
	return approver.Condition{Attribute: attr, Values: s}
}

func TestCompile(t *testing.T) {
	var creates approver.Flags
	creates.Accept(0, 0x40)
	table := compile(t,
		approver.Approver{number(approver.Retval, 3), text(approver.FilePath, "/etc/*")},
		approver.Approver{
			{Attribute: approver.FileFlags, Values: creates},
			text(approver.FilePath, "/tmp/*"),
			text(approver.FilePath, "*.sh"),
		},
	)
	tests := []struct {
		name  string
		evt   approvertest.Event
		wants bool
	}{
		{"meets all conditions of the first approver", approvertest.Event{approver.Retval: int64(3), approver.FileFlags: uint64(0), approver.FilePath: "/etc/passwd"}, true},
		{"has another path", approvertest.Event{approver.Retval: int64(3), approver.FileFlags: uint64(0), approver.FilePath: "/usr/passwd"}, false},
		{"has another return value", approvertest.Event{approver.Retval: int64(4), approver.FileFlags: uint64(0), approver.FilePath: "/etc/passwd"}, false},
		{"meets all conditions of the second approver", approvertest.Event{approver.Retval: int64(4), approver.FileFlags: uint64(0x40), approver.FilePath: "/tmp/x.sh"}, true},
		{"meets only one condition on the path", approvertest.Event{approver.Retval: int64(4), approver.FileFlags: uint64(0x40), approver.FilePath: "/tmp/x.py"}, false},
		{"meets conditions of different approvers", approvertest.Event{approver.Retval: int64(4), approver.FileFlags: uint64(0x40), approver.FilePath: "/etc/passwd"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.wants, approvertest.Approves(table, openat, tt.evt))
		})
	}
	assert.True(t, approvertest.Approves(table, kill, approvertest.Event{approver.Retval: int64(4)}), "the type has no approvers")
}

func TestCompileKeepsTypesApart(t *testing.T) {
	table, err := approver.Compile(map[uint16][]approver.Approver{
		openat: {{text(approver.FilePath, "/etc/*")}},
		kill:   {{number(approver.Signal, 9)}},
		2:      {{text(approver.FilePath, "/tmp/*.sh"), number(approver.Retval, 0)}},
	})
	require.NoError(t, err)

	assert.True(t, approvertest.Approves(table, openat, approvertest.Event{approver.FilePath: "/etc/x"}))
	assert.False(t, approvertest.Approves(table, openat, approvertest.Event{approver.FilePath: "/tmp/x.sh"}))
	assert.True(t, approvertest.Approves(table, 2, approvertest.Event{approver.FilePath: "/tmp/x.sh", approver.Retval: int64(0)}))
	assert.False(t, approvertest.Approves(table, 2, approvertest.Event{approver.FilePath: "/etc/x", approver.Retval: int64(0)}))
	assert.False(t, approvertest.Approves(table, 2, approvertest.Event{approver.FilePath: "/tmp/x.sh", approver.Retval: int64(9)}))
	assert.True(t, approvertest.Approves(table, kill, approvertest.Event{approver.Signal: int64(9)}))
	assert.False(t, approvertest.Approves(table, kill, approvertest.Event{approver.Signal: int64(15)}))
}

func TestCompileUnrestricted(t *testing.T) {
	tests := []struct {
		name      string
		approvers []approver.Approver
	}{
		{"no approvers", nil},
		{"an approver without conditions", []approver.Approver{{text(approver.FilePath, "/etc/*")}, {}}},
		{"a pattern that matches everything", []approver.Approver{{text(approver.FilePath, "/etc/*")}, {text(approver.FilePath, "*")}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			table := compile(t, tt.approvers...)
			assert.True(t, approvertest.Approves(table, openat, approvertest.Event{approver.FilePath: "/tmp/x"}))
		})
	}
}

func TestIsFiltered(t *testing.T) {
	table, err := approver.Compile(map[uint16][]approver.Approver{
		openat: {{number(approver.Retval, 0)}},
		1:      {{}, {number(approver.Retval, 0)}},
		1024:   nil,
	})
	require.NoError(t, err)
	assert.True(t, table.IsFiltered(openat))
	assert.False(t, table.IsFiltered(1), "one of the approvers accepts everything")
	assert.False(t, table.IsFiltered(1024))
}

func TestCompileErrors(t *testing.T) {
	_, err := approver.Compile(map[uint16][]approver.Approver{1024: {{number(approver.Retval, 0)}}})
	assert.ErrorContains(t, err, "exceeds")

	for _, c := range []approver.Condition{
		text(approver.Retval, "0"),
		number(approver.FileFlags, 0),
		number(approver.FilePath, 0),
		{Attribute: approver.NetUnixPath, Values: approver.Flags{}},
		{Attribute: 200, Values: approver.Strings{}},
		{Attribute: approver.Retval},
	} {
		_, err := approver.Compile(map[uint16][]approver.Approver{openat: {{c}}})
		assert.ErrorContains(t, err, "doesn't take")
	}
}

// Approvers that differ in one condition can be merged without approving anything else.
func TestCompileMergesApprovers(t *testing.T) {
	approvers := make([]approver.Approver, 0, 1000)
	for i := range int64(1000) {
		approvers = append(approvers, approver.Approver{
			number(approver.Retval, i%10),
			text(approver.FilePath, fmt.Sprintf("/data/%d/*", i)),
		})
	}
	table := compile(t, approvers...)
	for i := range int64(1000) {
		for ret := range int64(10) {
			evt := approvertest.Event{approver.Retval: ret, approver.FilePath: fmt.Sprintf("/data/%d/x", i)}
			require.Equal(t, ret == i%10, approvertest.Approves(table, openat, evt), evt)
		}
	}
}

// Merging approvers that have less in common approves more than necessary, but it must
// never approve less, and not everything either.
func TestCompileMergesDifferentApprovers(t *testing.T) {
	approvers := make([]approver.Approver, 0, 200)
	for i := range int64(200) {
		approvers = append(approvers, approver.Approver{
			number(approver.Retval, i),
			text(approver.FilePath, fmt.Sprintf("/data/%d/*", i)),
		})
	}
	table := compile(t, approvers...)
	approved := 0
	for i := range int64(200) {
		for ret := range int64(200) {
			evt := approvertest.Event{approver.Retval: ret, approver.FilePath: fmt.Sprintf("/data/%d/x", i)}
			ok := approvertest.Approves(table, openat, evt)
			if ret == i {
				require.True(t, ok, evt)
			}
			if ok {
				approved++
			}
		}
	}
	assert.Less(t, approved, 2000, "of 40000 combinations")
	assert.False(t, approvertest.Approves(table, openat, approvertest.Event{approver.Retval: int64(500), approver.FilePath: "/data/1/x"}))
}

func TestCompileNumbers(t *testing.T) {
	table := compile(t,
		approver.Approver{{Attribute: approver.Retval, Values: approver.Numbers{{From: math.MinInt64, To: -1}}}},
		approver.Approver{{Attribute: approver.Retval, Values: approver.Numbers{{From: 10, To: 20}, {From: 15, To: 30}, {From: 50, To: 50}}}},
		approver.Approver{{Attribute: approver.Retval, Values: approver.Numbers{{From: 1000, To: math.MaxInt64}}}},
		// both conditions have to hold
		approver.Approver{
			{Attribute: approver.Retval, Values: approver.Numbers{{From: 60, To: 80}}},
			{Attribute: approver.Retval, Values: approver.Numbers{{From: 70, To: 100}}},
		},
	)
	for v, want := range map[int64]bool{
		math.MinInt64: true, -13: true, -1: true, 0: false, 9: false, 10: true, 17: true, 30: true, 31: false,
		49: false, 50: true, 51: false, 60: false, 69: false, 70: true, 80: true, 81: false, 100: false, 999: false,
		1000: true, math.MaxInt64: true,
	} {
		assert.Equal(t, want, approvertest.Approves(table, openat, approvertest.Event{approver.Retval: v}), v)
	}
}

// A table that is too small for all ranges merges neighbouring ones.
func TestCompileManyNumbers(t *testing.T) {
	values := make([]int64, 1000)
	for i := range values {
		values[i] = int64(i) * 100
	}
	table := compile(t, approver.Approver{number(approver.NetDport, values...)})
	for _, v := range values {
		require.True(t, approvertest.Approves(table, openat, approvertest.Event{approver.NetDport: v}), v)
	}
}

func TestCompileFlags(t *testing.T) {
	var creates, truncates, both approver.Flags
	creates.Accept(0, 0x40)
	truncates.Accept(1, 0x02)
	both.Accept(0, 0x40)
	both.Accept(1, 0x02)

	table := compile(t, approver.Approver{{Attribute: approver.FileFlags, Values: both}})
	for v, want := range map[uint64]bool{0: false, 0x40: true, 0x200: true, 0x240: true, 0x41: false, 1 << 40: true} {
		assert.Equal(t, want, approvertest.Approves(table, openat, approvertest.Event{approver.FileFlags: v}), v)
	}

	// an approver without a condition doesn't depend on the flags
	table = compile(t,
		approver.Approver{{Attribute: approver.FileFlags, Values: creates}},
		approver.Approver{{Attribute: approver.FileFlags, Values: truncates}, number(approver.Retval, 3)},
		approver.Approver{number(approver.Retval, 4)},
	)
	approves := func(flags uint64, ret int64) bool {
		return approvertest.Approves(table, openat, approvertest.Event{approver.FileFlags: flags, approver.Retval: ret})
	}
	assert.True(t, approves(0x40, 0))
	assert.False(t, approves(0x200, 0))
	assert.True(t, approves(0x200, 3))
	assert.True(t, approves(0, 4))
	assert.False(t, approves(0, 5))
}
