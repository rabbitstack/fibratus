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

package ebpf

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeRoundTrip(t *testing.T) {
	in := EventRecord{
		Type: 1, PID: 2, TID: 3, TGID: 4, PPID: 5, UID: 6, GID: 7, SyscallID: 8,
		Retval: -9, Flags: 10, Arg0: 11, Arg1: 12, Arg2: 13, Arg3: 14,
		StartBootTime: 15, TimestampNs: 16, Truncated: 17,
	}
	copy(in.CommBuf[:], "bash")
	copy(in.FilenameBuf[:], "/bin/bash")
	copy(in.AuxBuf[:], "/tmp/aux")

	var buf bytes.Buffer
	require.NoError(t, binary.Write(&buf, binary.LittleEndian, in))
	require.Equal(t, RecordSize, buf.Len())
	require.Equal(t, RecordSize, binary.Size(in))

	var out EventRecord
	require.NoError(t, out.Decode(buf.Bytes()))
	assert.Equal(t, in, out)
	assert.Equal(t, "bash", out.Comm())
	assert.Equal(t, "/bin/bash", out.Filename())
	assert.Equal(t, "/tmp/aux", out.Aux())
}

func TestDecodeShortRecord(t *testing.T) {
	var r EventRecord
	require.ErrorIs(t, r.Decode(make([]byte, RecordSize-1)), ErrShortRecord)
}

func TestDecodeDoesNotAllocate(t *testing.T) {
	raw := make([]byte, RecordSize)
	var r EventRecord
	assert.Zero(t, testing.AllocsPerRun(100, func() { _ = r.Decode(raw) }))
}

func TestProcessID(t *testing.T) {
	assert.Equal(t, uint32(4), (&EventRecord{TGID: 4}).ProcessID())
	assert.Equal(t, uint32(2), (&EventRecord{PID: 2, TGID: 4}).ProcessID())
}

func TestCString(t *testing.T) {
	assert.Equal(t, "ab", CString([]byte{'a', 'b', 0, 'c'}))
	assert.Equal(t, "abc", CString([]byte("abc")))
	assert.Empty(t, CString(nil))
}

func BenchmarkDecode(b *testing.B) {
	raw := make([]byte, RecordSize)
	var r EventRecord
	b.ReportAllocs()
	for b.Loop() {
		_ = r.Decode(raw)
	}
}
