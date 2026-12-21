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
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/ebpftest"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func newRecord(typ uint32, ret int64, pars ...any) ebpftest.Record {
	return ebpftest.Record{
		Header: ebpf.Header{Type: typ, PID: 4242, TID: 4242, Ret: ret, Timestamp: 111, CPU: 2},
		Task:   ebpf.Task{PPID: 1, UID: 1000, GID: 1000, EUID: 0, EGID: 100, StartBootTime: 123456789},
		Comm:   "bash",
		Params: pars,
	}
}

func execveRecord() ebpftest.Record {
	return newRecord(unix.SYS_EXECVE, -int64(unix.ENOENT), int32(unix.AT_FDCWD), "bin/bash", "/usr", ebpftest.Strs{"bash", "-l"})
}

func openatRecord() ebpftest.Record {
	return newRecord(unix.SYS_OPENAT, 3, int32(unix.AT_FDCWD), uint64(unix.O_CREAT|unix.O_WRONLY), uint32(0o644),
		"../etc/passwd", "", "/etc/passwd")
}

func parse(t testing.TB, r ebpftest.Record) *Event {
	t.Helper()
	e := &Event{}
	require.NoError(t, e.Parse(r.Decode(t), ebpf.NewClock()))
	return e
}

func parseExecve(t *testing.T) *Event { return parse(t, execveRecord()) }

func TestParseGolden(t *testing.T) {
	evt := parseExecve(t)
	got := struct {
		Name   string            `json:"name"`
		PID    uint32            `json:"pid"`
		Tid    uint32            `json:"tid"`
		CPU    uint8             `json:"cpu"`
		Params map[string]string `json:"params"`
	}{Name: evt.Name(), PID: evt.PID, Tid: evt.Tid, CPU: evt.CPU, Params: map[string]string{}}
	for _, par := range evt.Params.WithoutNulls() {
		got.Params[par.Name()] = evt.GetParamAsString(par.Name())
	}
	buf, err := json.MarshalIndent(got, "", "  ")
	require.NoError(t, err)
	want, err := os.ReadFile(filepath.Join("_fixtures", "execve.json"))
	require.NoError(t, err)
	assert.JSONEq(t, string(want), string(buf))
}

func TestParseParams(t *testing.T) {
	v4 := func(a, b, c, d byte) []byte { return []byte{a, b, c, d} }
	v6 := func(last byte) []byte { return append(make([]byte, 15), last) }
	const cwd = int32(unix.AT_FDCWD)

	tests := []struct {
		name string
		rec  ebpftest.Record
		typ  Type
		want map[string]string
		// absent lists the parameters that must not be set
		absent []string
	}{
		{
			name: "exec",
			rec:  newRecord(ebpf.RecordExec, 0, ebpftest.Image("/bin/ls", "/", []string{"ls"}, nil)...),
			typ:  Execve,
			want: map[string]string{params.SyscallID: "59", params.Retval: "0"},
			// completed from the process state
			absent: []string{params.Exe, params.Cmdline, params.Truncated},
		},
		{
			name: "failed execveat of a descriptor",
			rec:  newRecord(unix.SYS_EXECVEAT, -13, int32(5), "", "/memfd:x", ebpftest.Strs{"x"}),
			typ:  Execve,
			want: map[string]string{params.Exe: "/memfd:x", params.Cmdline: "x", params.SyscallID: "322"},
		},
		{
			name: "fork",
			rec:  newRecord(ebpf.RecordFork, 4242, uint64(unix.CLONE_VM|unix.CLONE_VFORK|uint64(unix.SIGCHLD)), uint32(unix.SYS_CLONE)),
			typ:  Clone,
			want: map[string]string{params.CloneFlags: "CLONE_VM|CLONE_VFORK|SIGCHLD", params.SyscallID: "56"},
		},
		{
			name:   "fork by the kernel",
			rec:    newRecord(ebpf.RecordFork, 4242, uint64(0), uint32(0)),
			typ:    Clone,
			want:   map[string]string{params.CloneFlags: "0"},
			absent: []string{params.SyscallID},
		},
		{
			name: "exit",
			rec:  newRecord(ebpf.RecordProcessExit, 3<<8),
			typ:  Exit,
			want: map[string]string{params.ExitStatus: "768"},
		},
		{
			name: "openat",
			rec:  openatRecord(),
			typ:  Openat,
			want: map[string]string{
				params.DirFD: "AT_FDCWD", params.FilePath: "/etc/passwd", params.FileRawPath: "../etc/passwd",
				params.FileFlags: "O_WRONLY|O_CREAT", params.FileMode: "0644", params.FD: "3",
			},
		},
		{
			name:   "failed open",
			rec:    newRecord(unix.SYS_OPEN, -2, cwd, uint64(0), uint32(0), "a/../b", "/tmp", ""),
			typ:    Openat,
			want:   map[string]string{params.FilePath: "/tmp/b", params.FileRawPath: "a/../b", params.FileFlags: "O_RDONLY", params.Retval: "-2"},
			absent: []string{params.FD},
		},
		{
			name: "failed open relative to an unknown directory",
			rec:  newRecord(unix.SYS_OPENAT, -9, int32(77), uint64(0), uint32(0), "x", "", ""),
			typ:  Openat,
			want: map[string]string{params.FilePath: "x", params.DirFD: "77"},
		},
		{
			name: "unlinkat",
			rec:  newRecord(unix.SYS_UNLINKAT, 0, int32(4), uint32(unix.AT_REMOVEDIR), "sub", "/var/log"),
			typ:  Unlink,
			want: map[string]string{params.FilePath: "/var/log/sub", params.FileRawPath: "sub", params.FileFlags: "AT_REMOVEDIR"},
		},
		{
			name: "renameat2",
			rec:  newRecord(unix.SYS_RENAMEAT2, 0, int32(4), cwd, uint32(unix.RENAME_NOREPLACE), "a", "/x", "/y//b", ""),
			typ:  Rename,
			want: map[string]string{
				params.DirFD: "4", params.NewDirFD: "AT_FDCWD", params.FilePath: "/x/a", params.FileRawPath: "a",
				params.FileNewPath: "/y/b", params.FileNewRawPath: "/y//b", params.FileFlags: "RENAME_NOREPLACE",
			},
		},
		{
			name: "connect",
			rec: newRecord(unix.SYS_CONNECT, 0, int32(3), uint32(0), uint16(unix.AF_INET),
				v4(10, 0, 0, 1), uint16(40000), v4(1, 2, 3, 4), uint16(443)),
			typ: Connect,
			want: map[string]string{
				params.SockFamily: "AF_INET", params.NetSIP: "10.0.0.1", params.NetSport: "40000",
				params.NetDIP: "1.2.3.4", params.NetDport: "443", params.FD: "3",
			},
			absent: []string{params.SockFlags, params.SockPath, params.NewFD},
		},
		{
			name: "connect from unbound socket",
			rec: newRecord(unix.SYS_CONNECT, -101, int32(3), uint32(0), uint16(unix.AF_INET6),
				v6(0), uint16(0), v6(1), uint16(53)),
			typ:    Connect,
			want:   map[string]string{params.NetDIP: "::1", params.NetDport: "53"},
			absent: []string{params.NetSIP, params.NetSport},
		},
		{
			name: "connect to UNIX socket",
			rec:  newRecord(unix.SYS_CONNECT, 0, int32(3), uint32(0), uint16(unix.AF_UNIX), "@fibratus"),
			typ:  Connect,
			want: map[string]string{params.SockFamily: "AF_UNIX", params.SockPath: "@fibratus"},
		},
		{
			name: "connect with other family",
			rec:  newRecord(unix.SYS_CONNECT, 0, int32(3), uint32(0), uint16(unix.AF_NETLINK)),
			typ:  Connect,
			want: map[string]string{params.SockFamily: "AF_NETLINK"},
		},
		{
			// the peer initiated the connection
			name: "accept4",
			rec: newRecord(unix.SYS_ACCEPT4, 9, int32(3), uint32(unix.SOCK_CLOEXEC), uint16(unix.AF_INET),
				v4(10, 0, 0, 1), uint16(22), v4(1, 2, 3, 4), uint16(50000)),
			typ: Accept,
			want: map[string]string{
				params.NetSIP: "1.2.3.4", params.NetSport: "50000", params.NetDIP: "10.0.0.1", params.NetDport: "22",
				params.NewFD: "9", params.SockFlags: "SOCK_CLOEXEC",
			},
		},
		{
			name: "failed accept",
			rec: newRecord(unix.SYS_ACCEPT, -11, int32(3), uint32(0), uint16(unix.AF_INET),
				v4(0, 0, 0, 0), uint16(22), v4(0, 0, 0, 0), uint16(0)),
			typ:    Accept,
			want:   map[string]string{params.NetDport: "22"},
			absent: []string{params.NetSIP, params.NetSport, params.NewFD},
		},
		{
			name: "mmap of a file",
			rec: newRecord(unix.SYS_MMAP, 0x7f0000000000, uint64(0x7f0000000000), uint64(4096),
				uint32(unix.PROT_READ|unix.PROT_EXEC), uint32(unix.MAP_PRIVATE|unix.MAP_DENYWRITE), int32(3), uint64(0x1000), "/lib/libc.so.6"),
			typ: Mmap,
			want: map[string]string{
				params.MemBaseAddress: "7f0000000000", params.MemRegionSize: "4096", params.MemProtect: "PROT_READ|PROT_EXEC",
				params.MmapFlags: "MAP_PRIVATE|MAP_DENYWRITE", params.FilePath: "/lib/libc.so.6", params.MmapOffset: "4096",
			},
		},
		{
			name: "anonymous mmap",
			rec: newRecord(unix.SYS_MMAP, 0x1000, uint64(0x1000), uint64(4096), uint32(0),
				uint32(unix.MAP_PRIVATE|unix.MAP_ANONYMOUS), int32(-1), uint64(0), ""),
			typ:    Mmap,
			want:   map[string]string{params.FD: "-1", params.MemProtect: "PROT_NONE"},
			absent: []string{params.FilePath},
		},
		{
			name: "process_vm_readv",
			rec:  newRecord(unix.SYS_PROCESS_VM_READV, 8, int32(99), uint32(0), uint64(0xdead), uint64(8), uint64(0)),
			typ:  ProcessVMRead,
			want: map[string]string{params.TargetProcessID: "99", params.MemBaseAddress: "dead", params.MemRegionSize: "8"},
		},
		{
			// the sign of the target selects the scope of the signal
			name: "kill process group",
			rec:  newRecord(unix.SYS_KILL, 0, int32(-4242), int32(unix.SIGKILL)),
			typ:  Kill,
			want: map[string]string{params.TargetProcessID: "-4242", params.Signal: "SIGKILL"},
		},
		{
			name: "real-time signal",
			rec:  newRecord(unix.SYS_TGKILL, 0, int32(7), int32(40)),
			typ:  Kill,
			want: map[string]string{params.Signal: "40"},
		},
		{
			name: "ptrace",
			rec:  newRecord(unix.SYS_PTRACE, 0, int64(unix.PTRACE_ATTACH), int32(99), uint32(0), uint64(0xbeef), uint64(1)),
			typ:  Ptrace,
			want: map[string]string{params.PtraceRequest: "PTRACE_ATTACH", params.TargetProcessID: "99", params.PtraceAddr: "beef", params.PtraceData: "1"},
		},
		{
			name: "prctl",
			rec:  newRecord(unix.SYS_PRCTL, 0, int32(unix.PR_SET_DUMPABLE), uint32(0), uint64(1), uint64(2), uint64(3), uint64(4)),
			typ:  Prctl,
			want: map[string]string{
				params.PrctlOption: "PR_SET_DUMPABLE", params.PrctlArg2: "1", params.PrctlArg3: "2", params.PrctlArg4: "3", params.PrctlArg5: "4",
			},
		},
		{
			name: "unknown prctl option",
			rec:  newRecord(unix.SYS_PRCTL, -22, int32(-1), uint32(0), uint64(0), uint64(0), uint64(0), uint64(0)),
			typ:  Prctl,
			want: map[string]string{params.PrctlOption: "-1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			evt := parse(t, tt.rec)
			assert.Equal(t, tt.typ, evt.Type)
			for name, want := range tt.want {
				assert.Equal(t, want, evt.GetParamAsString(name), name)
			}
			for _, name := range tt.absent {
				assert.False(t, evt.Params.Contains(name), name)
			}
			// a parameter missing from the schema would be lost
			assert.Equal(t, GetTypeInfo(tt.typ).ParamCount(), evt.Params.Size())
		})
	}
}

// Symbolic names are for humans. Filters compare the raw values.
func TestParseKeepsRawValues(t *testing.T) {
	evt := parse(t, openatRecord())
	assert.Equal(t, uint64(unix.O_CREAT|unix.O_WRONLY), evt.Params.GetUint64ByName(params.FileFlags))
	assert.Equal(t, uint64(0o644), evt.Params.GetUint64ByName(params.FileMode))
	assert.Equal(t, int64(unix.AT_FDCWD), evt.Params.GetInt64ByName(params.DirFD))
}

func TestParseRejectsInvalidRecords(t *testing.T) {
	for _, typ := range []uint32{ebpf.RecordThreadExit, ebpf.RecordProcess, ebpf.RecordThread, unix.SYS_READ, unix.SYS_CHDIR, 1 << 20} {
		require.Errorf(t, (&Event{}).Parse(newRecord(typ, 0).Decode(t), ebpf.NewClock()), "type %d", typ)
	}
	for _, typ := range AllTypes() {
		for _, nr := range typ.Syscalls() {
			err := (&Event{}).Parse(newRecord(nr, 0).Decode(t), ebpf.NewClock())
			require.ErrorIsf(t, err, ebpf.ErrShortParams, "%s without parameters", typ)
		}
	}
}

func TestRecordTypes(t *testing.T) {
	for _, typ := range AllTypes() {
		for _, nr := range typ.Syscalls() {
			assert.Equal(t, typ, RecordType(nr))
		}
	}
	assert.Equal(t, Execve, RecordType(ebpf.RecordExec))
	assert.Equal(t, Clone, RecordType(ebpf.RecordFork))
	assert.Equal(t, Exit, RecordType(ebpf.RecordProcessExit))
	// zero is the number of the read syscall
	assert.Equal(t, Unknown, RecordType(0))
}

func TestParseCommonParams(t *testing.T) {
	rec := openatRecord()
	rec.Header.Flags = ebpf.FlagTruncated | ebpf.FlagUnreadable
	var ts unix.Timespec
	require.NoError(t, unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts))
	rec.Header.Timestamp = uint64(ts.Nano())

	evt := parse(t, rec)
	assert.WithinDuration(t, time.Now(), evt.Timestamp, time.Second)
	assert.Equal(t, uint8(2), evt.CPU)
	assert.Equal(t, uint32(1000), evt.Params.GetUint32ByName(params.UID))
	assert.Equal(t, uint32(100), evt.Params.GetUint32ByName(params.EGID))
	assert.True(t, evt.Params.Contains(params.EUID))
	assert.Equal(t, "TRUNCATED|UNREADABLE", evt.GetParamAsString(params.Truncated))
}

func TestParseReusedEventDoesNotLeakParams(t *testing.T) {
	e := parse(t, openatRecord())
	e.Reset()
	require.NoError(t, e.Parse(newRecord(ebpf.RecordProcessExit, 0).Decode(t), ebpf.NewClock()))
	assert.False(t, e.Params.Contains(params.FilePath))
	assert.Equal(t, GetTypeInfo(Exit).ParamCount(), e.Params.Size())
}

// The identifiers tell processes and threads apart. The flags are read from
// user memory, which other threads may alter.
func TestParseCloneThreadSemantics(t *testing.T) {
	thread := newRecord(ebpf.RecordFork, 4242, uint64(0), uint32(unix.SYS_CLONE3))
	thread.Header.TID++
	assert.True(t, parse(t, thread).IsCreateThread())

	proc := newRecord(ebpf.RecordFork, 4242, uint64(unix.CLONE_THREAD), uint32(unix.SYS_CLONE3))
	assert.True(t, parse(t, proc).IsCreateProcess())

	// a failed clone is reported by the caller, so the flags are all there is
	failed := newRecord(unix.SYS_CLONE, -11, uint64(0), uint32(unix.SYS_CLONE))
	failed.Header.TID++
	assert.True(t, parse(t, failed).IsCreateProcess())
}

func FuzzParse(f *testing.F) {
	f.Add(execveRecord().Encode())
	f.Add(openatRecord().Encode())
	f.Add(newRecord(unix.SYS_CONNECT, 0, int32(3), uint32(0), uint16(unix.AF_UNIX), "/run/x").Encode())
	clock := ebpf.NewClock()
	f.Fuzz(func(_ *testing.T, b []byte) {
		var rec ebpf.EventRecord
		if rec.Decode(b) != nil {
			return
		}
		evt := &Event{}
		if evt.Parse(&rec, clock) == nil {
			_ = evt.Params.String()
			_ = evt.MarshalJSON()
		}
	})
}

func BenchmarkParse(b *testing.B) {
	records := map[string]ebpftest.Record{"execve": execveRecord(), "openat": openatRecord()}
	for name, r := range records {
		b.Run(name, func(b *testing.B) {
			buf, rec, clock, e := r.Encode(), &ebpf.EventRecord{}, ebpf.NewClock(), &Event{}
			b.ReportAllocs()
			for b.Loop() {
				e.Reset()
				if err := rec.Decode(buf); err != nil {
					b.Fatal(err)
				}
				if err := e.Parse(rec, clock); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// The decoder writes the common parameters by position.
func TestSchemasStartWithCommonParams(t *testing.T) {
	for _, typ := range AllTypes() {
		pars := Params(nil).Init(typ)
		require.GreaterOrEqual(t, len(pars), params.CommonLen, typ.String())
		assert.Equal(t, params.Truncated, pars.Name(params.TruncatedIndex), typ.String())
	}
}
