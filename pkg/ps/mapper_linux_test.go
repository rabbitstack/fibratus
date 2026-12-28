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

package ps

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/ebpftest"
	"github.com/rabbitstack/fibratus/pkg/event"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

var (
	sampleTask = ebpf.Task{
		UID: 1000, GID: 1001, EUID: 1002, EGID: 1003, SUID: 1004, SGID: 1005, PGID: 9, SID: 8,
		StartBootTime: uint64(time.Second), ExecID: 5,
	}
	sampleCredentials = pstypes.Credentials{
		RealUID: 1000, RealGID: 1001, EffectiveUID: 1002, EffectiveGID: 1003, SavedUID: 1004, SavedGID: 1005,
	}
)

func taskRecord(typ uint16, pars ...any) ebpftest.Record {
	return ebpftest.Record{
		Header: ebpf.Header{Type: typ, PID: 10, TID: 10, PPID: 1, Timestamp: 99},
		Task:   sampleTask,
		Comm:   "ls",
		Params: pars,
		TaskInfo: &ebpftest.TaskInfo{
			Exe:                 "/bin/ls",
			Args:                []string{"ls", "-l", "a b"},
			Cwd:                 "/root",
			CapEffective:        1 << 21,
			ParentStartBootTime: 3,
			TTY:                 "pts12",
			LoginUID:            1000,
			Envs:                []string{"HOME=/root", "EMPTY=", "bogus", "HOME=/evil", "A=b=c"},
			ExeIno:              4711,
			ExeDev:              8<<20 | 257,
			ExeCtime:            uint64(2 * time.Second),
			ExeMtime:            uint64(time.Second),
			ExeFlags:            ebpf.ExeFlagWritable | ebpf.ExeFlagMemfd,
		},
	}
}

func TestMapperProc(t *testing.T) {
	clock := ebpf.NewClock()
	m := NewMapper(clock)

	tests := map[string]ebpftest.Record{
		"scan": taskRecord(ebpf.RecordProcess),
		"exec": taskRecord(uint16(event.Execve)),
		"fork": taskRecord(uint16(event.Clone), uint64(unix.SIGCHLD)),
	}
	for name, rec := range tests {
		t.Run(name, func(t *testing.T) {
			proc, err := m.Proc(rec.Decode(t))
			require.NoError(t, err)
			var executed time.Time
			if name == "exec" {
				executed = clock.Time(99)
			}
			assert.Equal(t, &pstypes.PS{
				PID: 10, Ppid: 1, Name: "ls", Exe: "/bin/ls", Cwd: "/root", Cmdline: "ls -l a b",
				Args:                []string{"ls", "-l", "a b"},
				Envs:                map[string]string{"HOME": "/root", "EMPTY": "", "A": "b=c"},
				Credentials:         sampleCredentials,
				PGID:                9,
				SessionID:           8,
				TTY:                 "pts/12",
				LoginUID:            1000,
				CapEffective:        1 << 21,
				ExeInode:            pstypes.Inode{Ino: 4711, Dev: 0x100801, Ctime: time.Unix(2, 0), Mtime: time.Unix(1, 0)},
				IsExeWritable:       true,
				IsExeMemfd:          true,
				ExecTime:            executed,
				ExecID:              5,
				ParentStartBootTime: 3,
				StartBootTime:       uint64(time.Second),
				StartTime:           clock.Time(uint64(time.Second)),
				CaptureBootTime:     99,
			}, proc)
		})
	}
}

func TestMapperExecutable(t *testing.T) {
	m := NewMapper(ebpf.NewClock())
	proc := func(info ebpftest.TaskInfo) *pstypes.PS {
		rec := taskRecord(uint16(event.Execve))
		rec.TaskInfo = &info
		proc, err := m.Proc(rec.Decode(t))
		require.NoError(t, err)
		return proc
	}

	assert.True(t, proc(ebpftest.TaskInfo{ExeFlags: ebpf.ExeFlagWritable}).IsExeWritable)
	assert.False(t, proc(ebpftest.TaskInfo{ExeFlags: ebpf.ExeFlagWritable}).IsExeMemfd)
	assert.True(t, proc(ebpftest.TaskInfo{ExeFlags: ebpf.ExeFlagMemfd}).IsExeMemfd)
	assert.False(t, proc(ebpftest.TaskInfo{ExeFlags: ebpf.ExeFlagMemfd}).IsExeWritable)

	assert.Zero(t, proc(ebpftest.TaskInfo{}).ExeInode, "the file is unknown")
	before1970 := time.Date(1969, 7, 20, 20, 17, 40, 123456789, time.UTC)
	mtime := proc(ebpftest.TaskInfo{ExeIno: 1, ExeMtime: uint64(before1970.UnixNano())}).ExeInode.Mtime
	assert.True(t, before1970.Equal(mtime), mtime)
	assert.Equal(t, int64(0), proc(ebpftest.TaskInfo{ExeIno: 1}).ExeInode.Mtime.Unix())
}

func TestTTYName(t *testing.T) {
	for name, want := range map[string]string{"": "", "tty1": "tty1", "ttyS0": "ttyS0", "pts0": "pts/0", "pts107": "pts/107"} {
		assert.Equal(t, want, ttyName(name))
	}
}

func TestMapperRejectsRecordsWithoutTaskInfo(t *testing.T) {
	m := NewMapper(ebpf.NewClock())

	thread := taskRecord(uint16(event.Clone), uint64(unix.CLONE_THREAD))
	thread.TaskInfo = nil
	_, err := m.Proc(thread.Decode(t))
	require.ErrorContains(t, err, "no task info")

	short := thread.Decode(t)
	short.Header.TaskInfo = ebpf.ParamsOffset
	_, err = m.Proc(short)
	require.ErrorIs(t, err, event.ErrShortBuffer)

	short.Header.TaskInfo = short.Header.Len + 1
	_, err = m.Proc(short)
	require.ErrorIs(t, err, event.ErrShortBuffer)
}

func FuzzMapperProc(f *testing.F) {
	f.Add(taskRecord(ebpf.RecordProcess).Encode())
	f.Add(taskRecord(uint16(event.Clone), uint64(unix.SIGCHLD)).Encode())
	m := NewMapper(ebpf.NewClock())
	f.Fuzz(func(t *testing.T, b []byte) {
		b = bytes.Clone(b)
		var rec ebpf.EventRecord
		if rec.Decode(b) != nil {
			return
		}
		proc, err := m.Proc(&rec)
		if err != nil {
			return
		}
		// the ring buffer reuses the memory of the record
		want := fmt.Sprintf("%+v", proc)
		clear(b)
		require.Equal(t, want, fmt.Sprintf("%+v", proc))
	})
}

// eventOf parses the record the way the probe does.
func eventOf(t *testing.T, rec ebpftest.Record, clock *ebpf.Clock) *event.Event {
	t.Helper()
	evt := &event.Event{}
	require.NoError(t, evt.Parse(rec.Decode(t), &event.ParamDecoder{}, clock))
	return evt
}

func TestMapperPartialProc(t *testing.T) {
	clock := ebpf.NewClock()
	evt := eventOf(t, ebpftest.Record{
		Header: ebpf.Header{Type: uint16(event.Kill), PID: 10, TID: 11, PPID: 1, Timestamp: 99},
		Task:   sampleTask,
		Comm:   "sshd",
		Params: []any{int32(1), int32(9)},
	}, clock)

	want := &pstypes.PS{
		PID: 10, Ppid: 1, Name: "sshd", Credentials: sampleCredentials, PGID: 9, SessionID: 8,
		LoginUID:        pstypes.NoLoginUID,
		StartBootTime:   uint64(time.Second),
		StartTime:       clock.Time(uint64(time.Second)),
		CaptureBootTime: 99,
	}
	assert.Equal(t, want, NewMapper(clock).PartialProc(evt))
}

func TestIdentityOf(t *testing.T) {
	evt := eventOf(t, ebpftest.Record{
		Header: ebpf.Header{Type: uint16(event.Kill), PID: 10, TID: 11},
		Task:   ebpf.Task{StartBootTime: 7, ExecID: 5},
		Params: []any{int32(1), int32(9)},
	}, ebpf.NewClock())
	assert.Equal(t, Identity{PID: 10, StartBootTime: 7}, IdentityOf(evt))
	evt.PS = &pstypes.PS{ExecID: 5}
	assert.Equal(t, Identity{PID: 10, StartBootTime: 7, ExecID: 5}, IdentityOf(evt))
}

func TestMapperMmap(t *testing.T) {
	clock := ebpf.NewClock()
	evt := eventOf(t, ebpftest.Record{
		Header: ebpf.Header{Type: uint16(event.Mmap), PID: 10, TID: 10, Ret: 0x7000, Timestamp: 99},
		Params: []any{"/lib/a.so", uint64(0x7000), uint64(4096), uint32(unix.PROT_READ), uint32(unix.MAP_PRIVATE), int32(3), uint64(0)},
	}, clock)
	require.True(t, evt.IsMapFile())
	assert.Equal(t, pstypes.Mmap{
		BaseAddress: 0x7000, Size: 4096, Protection: unix.PROT_READ, Type: "file", File: "/lib/a.so",
	}, NewMapper(clock).Mmap(evt))
}

func BenchmarkMapperProc(b *testing.B) {
	m := NewMapper(ebpf.NewClock())
	rec := taskRecord(uint16(event.Execve)).Decode(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := m.Proc(rec); err != nil {
			b.Fatal(err)
		}
	}
}
