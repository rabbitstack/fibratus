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

package ebpf_test

import (
	"math"
	"testing"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/ebpftest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func sample() ebpftest.Record {
	return ebpftest.Record{
		Header: ebpf.Header{Timestamp: 10, Ret: -2, PID: 42, TID: 43, Type: 257, CPU: 3, Flags: ebpf.FlagTruncated},
		Task: ebpf.Task{
			CgroupID: 7, StartBootTime: 5, PPID: 1, UID: 1000, GID: 1001,
			EUID: 0, EGID: 2, LoginUID: math.MaxUint32,
		},
		Comm:   "bash",
		Params: []any{int32(-100), uint64(math.MaxUint64), uint16(443), "/etc/passwd", "", ebpftest.Strs{"a", "", "b"}, int64(-1)},
	}
}

func TestDecode(t *testing.T) {
	want := sample()
	rec := want.Decode(t)

	want.Header.Len = rec.Header.Len
	assert.Equal(t, want.Header, rec.Header)
	assert.Equal(t, "bash", rec.Task.Comm())
	assert.Equal(t, uint64(7), rec.Task.CgroupID)
	assert.Equal(t, uint64(5), rec.Task.StartBootTime)
	assert.Equal(t, uint32(1), rec.Task.PPID)
	assert.Equal(t, uint32(1000), rec.Task.UID)
	assert.Equal(t, uint32(1001), rec.Task.GID)
	assert.Equal(t, uint32(0), rec.Task.EUID)
	assert.Equal(t, uint32(2), rec.Task.EGID)
	assert.Equal(t, uint32(math.MaxUint32), rec.Task.LoginUID)

	// every cursor starts over
	for range 2 {
		c := rec.Params()
		assert.Equal(t, int32(-100), c.I32())
		assert.Equal(t, uint64(math.MaxUint64), c.U64())
		assert.Equal(t, uint16(443), c.U16())
		assert.Equal(t, "/etc/passwd", c.Str())
		assert.Empty(t, c.Str())
		assert.Equal(t, []string{"a", "", "b"}, c.Strs())
		assert.Equal(t, int64(-1), c.I64())
		require.NoError(t, c.Err())
	}
}

func TestDecodeRejectsMalformedRecords(t *testing.T) {
	valid := sample().Encode()
	withLen := func(n byte) []byte {
		b := append([]byte(nil), valid...)
		b[36], b[37] = n, 0
		return b
	}
	tests := map[string][]byte{
		"empty":             nil,
		"header only":       valid[:40],
		"partial task":      valid[:95],
		"truncated params":  valid[:len(valid)-1],
		"length too short":  withLen(95),
		"length beyond end": withLen(255),
	}
	for name, b := range tests {
		t.Run(name, func(t *testing.T) {
			var rec ebpf.EventRecord
			require.ErrorIs(t, rec.Decode(b), ebpf.ErrShortRecord)
		})
	}
}

// The first failure sticks, so the values read afterwards can't be mistaken for
// data.
func TestCursorErrorIsSticky(t *testing.T) {
	tests := map[string]struct {
		params []any
		read   func(*ebpf.Cursor)
	}{
		"integer":             {[]any{uint16(1)}, func(c *ebpf.Cursor) { c.U32() }},
		"unterminated string": {[]any{[]byte("abc")}, func(c *ebpf.Cursor) { c.Str() }},
		"oversized blob":      {[]any{uint32(math.MaxUint32), uint32(1)}, func(c *ebpf.Cursor) { c.Blob() }},
		"missing strings":     {nil, func(c *ebpf.Cursor) { c.Strs() }},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			c := ebpftest.Record{Params: tt.params}.Decode(t).Params()
			tt.read(&c)
			require.ErrorIs(t, c.Err(), ebpf.ErrShortParams)
			assert.Zero(t, c.U16())
			assert.Empty(t, c.Str())
			assert.Nil(t, c.Strs())
			require.ErrorIs(t, c.Err(), ebpf.ErrShortParams)
		})
	}
}

func TestCursorTruncatedStrings(t *testing.T) {
	c := ebpftest.Record{Params: []any{uint32(5), []byte("ls\x00-l")}}.Decode(t).Params()
	assert.Equal(t, []string{"ls", "-l"}, c.Strs())
	require.NoError(t, c.Err())
}

func TestCursorImage(t *testing.T) {
	c := ebpftest.Record{Params: append([]any{uint64(17), uint32(56)},
		ebpftest.Image("/bin/ls", "/root", []string{"ls", "-l"}, nil)...)}.Decode(t).Params()
	assert.Equal(t, ebpf.Fork{Flags: 17, SyscallID: 56}, c.Fork())
	assert.Equal(t, ebpf.Image{Exe: "/bin/ls", Cwd: "/root", Args: []string{"ls", "-l"}}, c.Image())
	require.NoError(t, c.Err())
}

func FuzzDecode(f *testing.F) {
	f.Add(sample().Encode())
	f.Add(ebpftest.Record{Params: ebpftest.Image("/bin/ls", "/", []string{"ls"}, []string{"A=1"})}.Encode())
	f.Fuzz(func(t *testing.T, b []byte) {
		var rec ebpf.EventRecord
		if rec.Decode(b) != nil {
			return
		}
		_ = rec.Task.Comm()
		c := rec.Params()
		c.Fork()
		c.Image()
		c.Blob()
		c = rec.Params()
		c.Strs()
		c.Str()
		c.U16()
	})
}

func BenchmarkDecode(b *testing.B) {
	buf := sample().Encode()
	var rec ebpf.EventRecord
	b.ReportAllocs()
	for b.Loop() {
		if err := rec.Decode(buf); err != nil {
			b.Fatal(err)
		}
	}
}
