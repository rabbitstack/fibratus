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
		Header: ebpf.Header{
			Timestamp: 10, Ret: -2, PID: 42, TID: 43, PPID: 1, Type: 257, Syscall: 2, CPU: 3, Flags: ebpf.FlagTruncated,
		},
		Task: ebpf.Task{
			StartBootTime: 5, ExecID: 7, CapEffective: 1 << 40, UID: 1000, GID: 1001, EUID: 0, EGID: 2, SUID: 3, SGID: 4, PGID: 42, SID: 41,
		},
		Comm:   "bash",
		Params: []any{uint16(443), int32(-100), uint64(math.MaxUint64), "/etc/passwd", "", ebpftest.Strs{"a", "", "b"}, []byte("tail")},
	}
}

func TestDecode(t *testing.T) {
	want := sample()
	rec := want.Decode(t)

	want.Header.Len = rec.Header.Len
	assert.Equal(t, want.Header, rec.Header)
	assert.Equal(t, "bash", rec.Task.Comm())
	assert.Equal(t, uint64(5), rec.Task.StartBootTime)
	assert.Equal(t, uint64(7), rec.Task.ExecID)
	assert.Equal(t, uint64(1<<40), rec.Task.CapEffective)
	assert.Equal(t, uint32(1000), rec.Task.UID)
	assert.Equal(t, uint32(1001), rec.Task.GID)
	assert.Equal(t, uint32(0), rec.Task.EUID)
	assert.Equal(t, uint32(2), rec.Task.EGID)
	assert.Equal(t, uint32(3), rec.Task.SUID)
	assert.Equal(t, uint32(4), rec.Task.SGID)
	assert.Equal(t, uint32(42), rec.Task.PGID)
	assert.Equal(t, uint32(41), rec.Task.SID)

	want.TaskInfo = &ebpftest.TaskInfo{Exe: "/bin/bash"}
	rec = want.Decode(t)
	exe, _ := rec.ReadString(rec.Header.TaskInfo)
	assert.Equal(t, "/bin/bash", exe)
}

func TestDecodeRejectsMalformedRecords(t *testing.T) {
	valid := sample().Encode()
	withLen := func(n byte) []byte {
		b := append([]byte(nil), valid...)
		b[28], b[29] = n, 0
		return b
	}
	tests := map[string][]byte{
		"empty":             nil,
		"header only":       valid[:40],
		"partial task":      valid[:ebpf.ParamsOffset-1],
		"truncated params":  valid[:len(valid)-1],
		"length too short":  withLen(ebpf.ParamsOffset - 1),
		"length beyond end": withLen(255),
	}
	for name, b := range tests {
		t.Run(name, func(t *testing.T) {
			var rec ebpf.EventRecord
			require.ErrorIs(t, rec.Decode(b), ebpf.ErrShortRecord)
		})
	}
}

func TestRead(t *testing.T) {
	rec := sample().Decode(t)
	end := rec.Header.Len
	off := uint16(ebpf.ParamsOffset)

	assert.Equal(t, uint16(443), rec.ReadUint16(off))
	assert.Equal(t, int32(-100), int32(rec.ReadUint32(off+2)))
	assert.Equal(t, uint64(math.MaxUint64), rec.ReadUint64(off+6))
	s, off := rec.ReadString(off + 14)
	assert.Equal(t, "/etc/passwd", s)
	s, off = rec.ReadString(off)
	assert.Empty(t, s)
	strs, off := rec.ReadStrings(off)
	assert.Equal(t, []string{"a", "", "b"}, strs)
	assert.Equal(t, []byte("tail"), rec.ReadBytes(off, 4))
	assert.Equal(t, end, off+4)

	// the terminator of the last string is missing
	s, off = rec.ReadString(off)
	assert.Equal(t, "tail", s)
	assert.Equal(t, end, off)
}

func TestReadOutOfBounds(t *testing.T) {
	rec := ebpftest.Record{Params: []any{ebpftest.Strs{"ls", "-l"}}}.Decode(t)
	end := rec.Header.Len
	for _, off := range []uint16{end - 1, end, end + 1, math.MaxUint16} {
		assert.Zero(t, rec.ReadUint16(off), off)
		assert.Zero(t, rec.ReadUint32(off), off)
		assert.Zero(t, rec.ReadUint64(off), off)
		assert.Nil(t, rec.ReadBytes(off, 2), off)
		s, next := rec.ReadString(off)
		assert.Empty(t, s, off)
		assert.Equal(t, end, next, off)
		strs, next := rec.ReadStrings(off)
		assert.Empty(t, strs, off)
		assert.Equal(t, end, next, off)
	}
	assert.Nil(t, rec.ReadBytes(ebpf.ParamsOffset, math.MaxUint16))
}

func TestReadStrings(t *testing.T) {
	tests := map[string]struct {
		params []any
		want   []string
		size   uint16
	}{
		"empty sequence":     {[]any{ebpftest.Strs{}}, nil, 2},
		"empty string":       {[]any{ebpftest.Strs{""}}, []string{""}, 3},
		"missing terminator": {[]any{uint16(5), []byte("ls\x00-l")}, []string{"ls", "-l"}, 7},
		"size beyond end":    {[]any{uint16(100), "ls"}, nil, 5},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			rec := ebpftest.Record{Params: tt.params}.Decode(t)
			strs, next := rec.ReadStrings(ebpf.ParamsOffset)
			assert.Equal(t, tt.want, strs)
			assert.Equal(t, ebpf.ParamsOffset+tt.size, next)
		})
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(sample().Encode(), uint16(ebpf.ParamsOffset))
	f.Add(ebpftest.Record{TaskInfo: &ebpftest.TaskInfo{Exe: "/bin/ls", Args: []string{"ls"}}}.Encode(), uint16(ebpf.ParamsOffset+2))
	f.Fuzz(func(t *testing.T, b []byte, off uint16) {
		var rec ebpf.EventRecord
		if rec.Decode(b) != nil {
			return
		}
		_ = rec.Task.Comm()
		rec.ReadUint16(off)
		rec.ReadUint32(off)
		rec.ReadUint64(off)
		rec.ReadBytes(off, off)
		// a reader that follows the returned offsets must reach the end
		for next := off; next < rec.Header.Len; {
			_, n := rec.ReadString(next)
			require.Greater(t, n, next)
			require.LessOrEqual(t, n, rec.Header.Len)
			_, n = rec.ReadStrings(next)
			require.Greater(t, n, next)
			require.LessOrEqual(t, n, rec.Header.Len)
			next = n
		}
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
