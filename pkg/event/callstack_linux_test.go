//go:build linux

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

package event

import (
	"encoding/binary"
	"math"
	"testing"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/ebpftest"
	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const readExec = unix.PROT_READ | unix.PROT_EXEC

func newRegion(start, end, offset uint64, flags uint32, path string) ebpftest.Region {
	return ebpftest.Region{
		StackRegion: ebpf.StackRegion{Start: start, End: end, Offset: offset, Ino: 7, Ctime: 70, Dev: 8, Flags: flags}, Path: path,
	}
}

// mprotectRecord has the callstack of a program that calls mprotect through a library.
func mprotectRecord() ebpftest.Record {
	r := newRecord(Mprotect, unix.SYS_MPROTECT, 0, "", uint64(4096), uint64(4096), uint32(5), int32(-1))
	r.Callstack = &ebpftest.Callstack{
		Regions: []ebpftest.Region{
			newRegion(0x7f0000100000, 0x7f0000200000, 0x26000, readExec, "/usr/lib/libc.so.6"),
			newRegion(0x7f0000300000, 0x7f0000301000, 0x1000, readExec, "/opt/lib.so"),
			newRegion(0x400000, 0x401000, 0, readExec, "/usr/bin/app"),
		},
		Addresses: []uint64{0x7f0000100017, 0x7f0000300020, 0x400100},
	}
	return r
}

func TestParseCallstack(t *testing.T) {
	file := callstack.FileID{Ino: 7, Ctime: 70, Dev: 8}
	want := callstack.Callstack{
		{Addr: 0x400100, Module: "/usr/bin/app", Symbol: "?", Protection: "RX", File: file, FileOffset: 0x100},
		{Addr: 0x7f0000300020, Module: "/opt/lib.so", Symbol: "?", Protection: "RX", File: file, FileOffset: 0x1020},
		{Addr: 0x7f0000100017, Module: "/usr/lib/libc.so.6", Symbol: "?", Protection: "RX", File: file, FileOffset: 0x26017},
	}
	rec := mprotectRecord()
	assert.Equal(t, want, parse(t, rec).Callstack)

	// only the caller of the syscall is guessed
	rec.Header.Flags = ebpf.FlagCallerGuessed
	want[1].Guessed = true
	assert.Equal(t, want, parse(t, rec).Callstack)

	// the caller wasn't found
	rec.Header.Flags = 0
	rec.Callstack.Addresses[1] = 0
	assert.Equal(t, callstack.Callstack{want[0], want[2]}, parse(t, rec).Callstack)

	// the frames don't outlive the event
	e := parse(t, rec)
	e.Reset()
	require.NoError(t, e.Parse(openatRecord().Decode(t), &ParamDecoder{}, ebpf.NewClock()))
	assert.True(t, e.Callstack.IsEmpty())
}

func TestParseCallstackRegions(t *testing.T) {
	tests := []struct {
		name       string
		region     ebpftest.Region
		addr       uint64
		module     string
		protection string
	}{
		{"file", newRegion(0x1000, 0x2000, 0, readExec, "/usr/bin/app"), 0x1010, "/usr/bin/app", "RX"},
		// the call is the last instruction of the region
		{"end of the region", newRegion(0x1000, 0x2000, 0, readExec, "/usr/bin/app"), 0x2000, "/usr/bin/app", "RX"},
		{"start of the region", newRegion(0x1000, 0x2000, 0, readExec, "/usr/bin/app"), 0x1000, "?", ""},
		{"no region", newRegion(0x1000, 0x2000, 0, readExec, "/usr/bin/app"), 0x3000, "?", ""},
		{"deleted file", newRegion(0x1000, 0x2000, 0, readExec|ebpf.RegionDeleted, "/tmp/app"), 0x1010, "/tmp/app (deleted)", "RX"},
		{"anonymous memory", newRegion(0x1000, 0x2000, 0, 7|ebpf.RegionAnon, ""), 0x1010, "unbacked", "RWX"},
		{"memory that is gone", newRegion(0x1009, 0x100a, 0, ebpf.RegionAnon, ""), 0x100a, "unbacked", ""},
		{"vdso", newRegion(0x1000, 0x2000, 0, readExec|ebpf.RegionSpecial, ""), 0x1010, "[vdso]", "RX"},
		{"path that can't be read", newRegion(0x1000, 0x2000, 0, unix.PROT_EXEC|ebpf.RegionDeleted, ""), 0x1010, "?", "X"},
		{"path that has been cut", newRegion(0x1000, 0x2000, 0, unix.PROT_WRITE|unix.PROT_EXEC, "...rary.so"), 0x1010, "...rary.so", "WX"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := mprotectRecord()
			rec.Callstack = &ebpftest.Callstack{Regions: []ebpftest.Region{tt.region}, Addresses: []uint64{tt.addr}}
			f := parse(t, rec).Callstack.FrameAt(0)
			assert.Equal(t, tt.addr, f.Addr.Uint64())
			assert.Equal(t, tt.module, f.Module)
			assert.Equal(t, tt.protection, f.Protection)
			assert.Equal(t, tt.module == "unbacked", f.IsUnbacked())
			assert.Equal(t, tt.module[0] == '/' || tt.module[0] == '.', f.File.Ino != 0)
		})
	}
}

func TestParseRejectsMalformedCallstacks(t *testing.T) {
	many := mprotectRecord()
	many.Callstack.Regions = make([]ebpftest.Region, ebpf.MaxRegions+1)
	// the record ends with the addresses, the number of the frames and the start of the regions
	setFrames := func(n uint16) func([]byte) {
		return func(b []byte) { binary.LittleEndian.PutUint16(b[len(b)-4:], n) }
	}
	setStart := func(off uint16) func([]byte) {
		return func(b []byte) { binary.LittleEndian.PutUint16(b[len(b)-2:], off) }
	}
	const addrs = 4 + 3*8

	tests := []struct {
		name   string
		rec    ebpftest.Record
		change func(b []byte)
		err    error
	}{
		{"too many frames", mprotectRecord(), setFrames(ebpf.MaxFrames + 1), errMalformedCallstack},
		{"more frames than there is room", mprotectRecord(), setFrames(ebpf.MaxFrames), errMalformedCallstack},
		{"too many regions", many, func([]byte) {}, errMalformedCallstack},
		{"regions in the header", mprotectRecord(), setStart(ebpf.ParamsOffset - 1), errMalformedCallstack},
		{"regions behind the record", mprotectRecord(), setStart(math.MaxUint16), errMalformedCallstack},
		{"region without an end", mprotectRecord(), func(b []byte) { setStart(uint16(len(b) - addrs - 10))(b) }, ErrShortBuffer},
		{"path without an end", mprotectRecord(), func(b []byte) { b[len(b)-addrs-1] = 'x' }, ErrShortBuffer},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := tt.rec.Encode()
			tt.change(b)
			var rec ebpf.EventRecord
			require.NoError(t, rec.Decode(b))
			require.ErrorIs(t, (&Event{}).Parse(&rec, &ParamDecoder{}, ebpf.NewClock()), tt.err)
		})
	}
}
