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

func newRecord(typ Type, nr uint16, ret int64, pars ...any) ebpftest.Record {
	return ebpftest.Record{
		Header: ebpf.Header{Type: uint16(typ), Syscall: nr, PID: 4242, TID: 4242, PPID: 1, Ret: ret, Timestamp: 111, CPU: 2},
		Task:   ebpf.Task{UID: 1000, GID: 1000, EUID: 0, EGID: 100, StartBootTime: 123456789, ExecID: 7},
		Comm:   "bash",
		Params: pars,
	}
}

func execveRecord() ebpftest.Record {
	r := newRecord(Execve, unix.SYS_EXECVE, 0)
	r.Image = &ebpftest.Image{Exe: "/usr/bin/bash", Args: []string{"bash", "-l"}, Cwd: "/", Envs: []string{"HOME=/root"}}
	return r
}

func openatRecord() ebpftest.Record {
	return newRecord(Openat, unix.SYS_OPENAT, 3, "/etc/passwd", int32(unix.AT_FDCWD), uint64(unix.O_CREAT|unix.O_WRONLY), int32(0o644))
}

func dnsRecord() ebpftest.Record {
	return newRecord(DNSLookup, 0, 0, "example.org", uint16(1), uint16(unix.AF_INET),
		[]byte{127, 0, 0, 53}, uint16(53), []byte{127, 0, 0, 1}, uint16(40000), int32(0),
		ebpftest.DNSAnswers{{Type: 5, Data: "www.example.org"}, {Type: 1, Data: "\x01\x02\x03\x04"}})
}

func parse(t testing.TB, r ebpftest.Record) *Event {
	t.Helper()
	e := &Event{}
	require.NoError(t, e.Parse(r.Decode(t), &ParamDecoder{}, ebpf.NewClock()))
	return e
}

func TestParseGolden(t *testing.T) {
	evt := parse(t, execveRecord())
	got := struct {
		Name   string            `json:"name"`
		PID    uint32            `json:"pid"`
		Tid    uint32            `json:"tid"`
		CPU    uint16            `json:"cpu"`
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
		name  string
		rec   ebpftest.Record
		flags uint16
		want  map[string]string
		// absent lists the parameters that must not be set
		absent []string
	}{
		{
			name:   "execve",
			rec:    execveRecord(),
			want:   map[string]string{params.Exe: "/usr/bin/bash", params.Cmdline: "bash -l", params.SyscallID: "59", params.Retval: "0"},
			absent: []string{params.Truncated},
		},
		{
			name:  "failed execveat",
			rec:   newRecord(Execve, unix.SYS_EXECVEAT, -2, "/tmp/../nope", ebpftest.Strs{"nope", "a b"}),
			flags: ebpf.FlagUserPath,
			want: map[string]string{
				params.Exe: "/nope", params.Cmdline: "nope a b", params.SyscallID: "322", params.Retval: "-2",
			},
			absent: []string{params.Truncated},
		},
		{
			name:   "fork",
			rec:    newRecord(Clone, unix.SYS_VFORK, 4242, uint64(unix.CLONE_VM|unix.CLONE_VFORK)|uint64(unix.SIGCHLD)),
			want:   map[string]string{params.CloneFlags: "CLONE_VM|CLONE_VFORK|SIGCHLD", params.SyscallID: "58"},
			absent: []string{params.Exe, params.Cmdline}, // completed from the process state
		},
		{
			name:   "fork by the kernel",
			rec:    newRecord(Clone, 0, 4242, uint64(0)),
			want:   map[string]string{params.CloneFlags: "0"},
			absent: []string{params.SyscallID},
		},
		{
			name: "exit",
			rec:  newRecord(Exit, unix.SYS_EXIT_GROUP, 3<<8),
			want: map[string]string{params.ExitStatus: "3", params.Retval: "768"},
		},
		{
			name: "chdir",
			rec:  newRecord(Chdir, unix.SYS_FCHDIR, 0, "/tmp"),
			want: map[string]string{params.FilePath: "/tmp"},
		},
		{
			name: "openat",
			rec:  openatRecord(),
			want: map[string]string{
				params.DirFD: "AT_FDCWD", params.FilePath: "/etc/passwd",
				params.FileFlags: "O_WRONLY|O_CREAT", params.FileMode: "0644", params.FD: "3",
			},
		},
		{
			name:   "failed open",
			rec:    newRecord(Openat, unix.SYS_OPEN, -2, "/tmp/a/.././b", cwd, uint64(0), int32(-1)),
			flags:  ebpf.FlagUserPath,
			want:   map[string]string{params.FilePath: "/tmp/b", params.FileFlags: "O_RDONLY", params.Retval: "-2"},
			absent: []string{params.FD, params.FileMode},
		},
		{
			name: "path from the kernel is not altered",
			rec:  newRecord(Openat, unix.SYS_OPEN, 3, "pipe:[1]", cwd, uint64(0), int32(-1)),
			want: map[string]string{params.FilePath: "pipe:[1]"},
		},
		{
			name:   "unreadable path",
			rec:    newRecord(Openat, unix.SYS_OPENAT, -14, "", int32(77), uint64(0), int32(-1)),
			flags:  ebpf.FlagUnreadable | ebpf.FlagUserPath,
			want:   map[string]string{params.DirFD: "77", params.Truncated: "UNREADABLE"},
			absent: []string{params.FilePath},
		},
		{
			name: "unlinkat",
			rec:  newRecord(Unlink, unix.SYS_UNLINKAT, 0, "/var/log/sub", int32(4)),
			want: map[string]string{params.FilePath: "/var/log/sub", params.DirFD: "4"},
		},
		{
			name: "rmdir",
			rec:  newRecord(Rmdir, unix.SYS_RMDIR, 0, "/var/log/sub", cwd),
			want: map[string]string{params.FilePath: "/var/log/sub", params.DirFD: "AT_FDCWD"},
		},
		{
			name: "mkdirat",
			rec:  newRecord(Mkdir, unix.SYS_MKDIRAT, 0, "/tmp/.x", int32(4), int32(0o1777)),
			want: map[string]string{params.FilePath: "/tmp/.x", params.DirFD: "4", params.FileMode: "01777"},
		},
		{
			name: "symlink",
			rec:  newRecord(Symlink, unix.SYS_SYMLINK, 0, "/tmp/link", "/etc//shadow", cwd),
			want: map[string]string{params.FilePath: "/tmp/link", params.LinkTarget: "/etc/shadow", params.DirFD: "AT_FDCWD"},
		},
		{
			name: "relative symlink",
			rec:  newRecord(Symlink, unix.SYS_SYMLINKAT, 0, "/tmp/sub/link", "../../etc/shadow", int32(4)),
			want: map[string]string{params.FilePath: "/tmp/sub/link", params.LinkTarget: "/etc/shadow"},
		},
		{
			name:   "symlink without target",
			rec:    newRecord(Symlink, unix.SYS_SYMLINK, -2, "/tmp/link", "", cwd),
			want:   map[string]string{params.FilePath: "/tmp/link"},
			absent: []string{params.LinkTarget},
		},
		{
			name: "mount",
			// the source is not a path, so it must not be altered
			rec:   newRecord(Mount, unix.SYS_MOUNT, -1, "//server/share", "/mnt//x", "cifs", uint64(unix.MS_NOSUID|unix.MS_NODEV)),
			flags: ebpf.FlagUserPath,
			want: map[string]string{
				params.MountSource: "//server/share", params.MountTarget: "/mnt/x", params.MountType: "cifs", params.MountFlags: "MS_NOSUID|MS_NODEV",
			},
		},
		{
			name:   "altered mount",
			rec:    newRecord(Mount, unix.SYS_MOUNT, 0, "", "/", "", uint64(unix.MS_REC|unix.MS_PRIVATE)),
			want:   map[string]string{params.MountTarget: "/", params.MountFlags: "MS_REC|MS_PRIVATE"},
			absent: []string{params.MountSource, params.MountType},
		},
		{
			name: "duplicate of a connected socket",
			rec: newRecord(Dup, unix.SYS_DUP2, 0, "socket:[42]", int32(3), uint32(0), uint16(unix.AF_INET),
				v4(1, 2, 3, 4), uint16(443), v4(10, 0, 0, 1), uint16(40000)),
			want: map[string]string{
				params.FilePath: "socket:[42]", params.FD: "3", params.NewFD: "0", params.SockFamily: "AF_INET",
				params.NetDIP: "1.2.3.4", params.NetDport: "443", params.NetSIP: "10.0.0.1", params.NetSport: "40000",
			},
			absent: []string{params.FileFlags},
		},
		{
			name: "duplicate of a listening socket",
			rec: newRecord(Dup, unix.SYS_DUP, 4, "socket:[42]", int32(3), uint32(0), uint16(unix.AF_INET6),
				v6(0), uint16(0), v6(1), uint16(22)),
			want:   map[string]string{params.NetSIP: "::1", params.NetSport: "22", params.NewFD: "4"},
			absent: []string{params.NetDIP, params.NetDport},
		},
		{
			name:   "duplicate of a file",
			rec:    newRecord(Dup, unix.SYS_DUP3, 9, "/etc/passwd", int32(3), uint32(unix.O_CLOEXEC), uint16(0)),
			want:   map[string]string{params.FilePath: "/etc/passwd", params.FileFlags: "O_CLOEXEC", params.NewFD: "9"},
			absent: []string{params.SockFamily, params.NetDIP, params.NetDport, params.NetSIP, params.NetSport},
		},
		{
			name:   "duplicate of a closed descriptor",
			rec:    newRecord(Dup, unix.SYS_DUP, -9, "", int32(99), uint32(0), uint16(0)),
			want:   map[string]string{params.FD: "99", params.Retval: "-9"},
			absent: []string{params.FilePath, params.NewFD},
		},
		{
			name: "renameat2",
			rec:  newRecord(Rename, unix.SYS_RENAMEAT2, 0, "/x/a", "/y/b", int32(4), cwd, uint32(unix.RENAME_NOREPLACE)),
			want: map[string]string{
				params.FilePath: "/x/a", params.FileNewPath: "/y/b", params.DirFD: "4", params.NewDirFD: "AT_FDCWD",
				params.FileFlags: "RENAME_NOREPLACE",
			},
		},
		{
			name: "connect",
			rec: newRecord(Connect, unix.SYS_CONNECT, 0, uint16(unix.AF_INET),
				v4(1, 2, 3, 4), uint16(443), v4(10, 0, 0, 1), uint16(40000), "", int32(3)),
			want: map[string]string{
				params.SockFamily: "AF_INET", params.NetSIP: "10.0.0.1", params.NetSport: "40000",
				params.NetDIP: "1.2.3.4", params.NetDport: "443", params.FD: "3",
			},
			absent: []string{params.SockPath},
		},
		{
			name: "connect from unbound socket",
			rec: newRecord(Connect, unix.SYS_CONNECT, -101, uint16(unix.AF_INET6),
				v6(1), uint16(53), v6(0), uint16(0), "", int32(3)),
			want:   map[string]string{params.NetDIP: "::1", params.NetDport: "53", params.FD: "3"},
			absent: []string{params.NetSIP, params.NetSport},
		},
		{
			name:   "connect to UNIX socket",
			rec:    newRecord(Connect, unix.SYS_CONNECT, 0, uint16(unix.AF_UNIX), "@fibratus", int32(3)),
			want:   map[string]string{params.SockFamily: "AF_UNIX", params.SockPath: "@fibratus", params.FD: "3"},
			absent: []string{params.NetDIP, params.NetDport, params.NetSIP, params.NetSport},
		},
		{
			name: "accept4",
			rec: newRecord(Accept, unix.SYS_ACCEPT4, 9, uint16(unix.AF_INET),
				v4(10, 0, 0, 1), uint16(22), v4(1, 2, 3, 4), uint16(50000), "", int32(3), uint32(unix.SOCK_CLOEXEC)),
			want: map[string]string{
				params.NetSIP: "1.2.3.4", params.NetSport: "50000", params.NetDIP: "10.0.0.1", params.NetDport: "22",
				params.FD: "3", params.NewFD: "9", params.SockFlags: "SOCK_CLOEXEC",
			},
		},
		{
			name: "failed accept",
			rec: newRecord(Accept, unix.SYS_ACCEPT, -11, uint16(unix.AF_INET),
				v4(0, 0, 0, 0), uint16(22), v4(0, 0, 0, 0), uint16(0), "", int32(3), uint32(0)),
			want:   map[string]string{params.NetDIP: "0.0.0.0", params.NetDport: "22"},
			absent: []string{params.NetSIP, params.NetSport, params.NewFD, params.SockFlags},
		},
		{
			name: "DNS lookup",
			rec:  dnsRecord(),
			want: map[string]string{
				params.DNSName: "example.org", params.DNSRR: "A", params.SockFamily: "AF_INET", params.NetDIP: "127.0.0.53",
				params.NetDport: "53", params.NetSIP: "127.0.0.1", params.NetSport: "40000", params.DNSRcode: "NOERROR",
				params.DNSAnswers: "www.example.org,1.2.3.4",
			},
			absent: []string{params.SyscallID, params.Retval}, // no syscall is behind it
		},
		{
			name: "DNS lookup without a reply",
			rec: newRecord(DNSLookup, 0, 0, ".", uint16(65280), uint16(unix.AF_INET6),
				v6(1), uint16(53), v6(2), uint16(40000), int32(-1), ebpftest.DNSAnswers{}),
			want:   map[string]string{params.DNSName: ".", params.DNSRR: "65280", params.NetDIP: "::1", params.NetSIP: "::2"},
			absent: []string{params.DNSRcode, params.DNSAnswers},
		},
		{
			name: "DNS lookup of texts",
			rec: newRecord(DNSLookup, 0, 0, "example.org", uint16(16), uint16(unix.AF_INET6),
				v6(1), uint16(53), v6(2), uint16(40000), int32(3),
				ebpftest.DNSAnswers{{Type: 28, Data: string(v6(3))}, {Type: 16, Data: "v=\x1b[2J\u009b\n\xff"}, {Type: 16}}),
			flags: ebpf.FlagTruncated,
			want: map[string]string{
				params.DNSRR: "TXT", params.DNSRcode: "NXDOMAIN", params.DNSAnswers: "::3,v=?[2J??\ufffd,", params.Truncated: "TRUNCATED",
			},
		},
		{
			name: "mmap of a file",
			rec: newRecord(Mmap, unix.SYS_MMAP, 0x7f0000000000, "/lib/libc.so.6", uint64(0x7f0000000000), uint64(4096),
				uint32(unix.PROT_READ|unix.PROT_EXEC), uint32(unix.MAP_PRIVATE|unix.MAP_DENYWRITE), int32(3), uint64(0x1000)),
			want: map[string]string{
				params.MemBaseAddress: "7f0000000000", params.MemRegionSize: "4096", params.MemProtect: "PROT_READ|PROT_EXEC",
				params.MmapFlags: "MAP_PRIVATE|MAP_DENYWRITE", params.FilePath: "/lib/libc.so.6", params.FD: "3", params.MmapOffset: "4096",
			},
		},
		{
			name: "anonymous mmap",
			rec: newRecord(Mmap, unix.SYS_MMAP, 0x1000, "", uint64(0x1000), uint64(4096), uint32(0),
				uint32(unix.MAP_PRIVATE|unix.MAP_ANONYMOUS), int32(-1), uint64(0)),
			want:   map[string]string{params.MemProtect: "PROT_NONE", params.MmapOffset: "0"},
			absent: []string{params.FilePath, params.FD},
		},
		{
			name: "process_vm_readv",
			rec:  newRecord(ProcessVMRead, unix.SYS_PROCESS_VM_READV, 8, int32(99), uint64(0xdead), uint64(8)),
			want: map[string]string{params.TargetProcessID: "99", params.MemBaseAddress: "dead", params.MemRegionSize: "8"},
		},
		{
			name: "memfd_create",
			rec:  newRecord(MemfdCreate, unix.SYS_MEMFD_CREATE, 5, "payload", uint32(unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)),
			want: map[string]string{params.MemfdName: "payload", params.MemfdFlags: "MFD_CLOEXEC|MFD_ALLOW_SEALING", params.FD: "5"},
		},
		{
			name: "finit_module",
			rec: newRecord(InitModule, unix.SYS_FINIT_MODULE, 0, "dummy", "numdummies=0", "/lib/modules/dummy.ko",
				uint32(unix.MODULE_INIT_IGNORE_VERMAGIC)),
			want: map[string]string{
				params.ModuleName: "dummy", params.ModuleParams: "numdummies=0", params.FilePath: "/lib/modules/dummy.ko",
				params.ModuleFlags: "MODULE_INIT_IGNORE_VERMAGIC",
			},
		},
		{
			name:   "module rejected by the kernel",
			rec:    newRecord(InitModule, unix.SYS_INIT_MODULE, -8, "", "", "", uint32(0)),
			want:   map[string]string{params.Retval: "-8"},
			absent: []string{params.ModuleName, params.ModuleParams, params.FilePath, params.ModuleFlags},
		},
		{
			// the sign of the target selects the scope of the signal
			name: "kill process group",
			rec:  newRecord(Kill, unix.SYS_KILL, 0, int32(-4242), int32(unix.SIGKILL)),
			want: map[string]string{params.TargetProcessID: "-4242", params.Signal: "SIGKILL"},
		},
		{
			name: "real-time signal",
			rec:  newRecord(Kill, unix.SYS_TGKILL, 0, int32(7), int32(40)),
			want: map[string]string{params.Signal: "40", params.SyscallID: "234"},
		},
		{
			name: "ptrace",
			rec:  newRecord(Ptrace, unix.SYS_PTRACE, 0, int32(unix.PTRACE_ATTACH), int32(99), uint64(0xbeef), uint64(1)),
			want: map[string]string{params.PtraceRequest: "PTRACE_ATTACH", params.TargetProcessID: "99", params.PtraceAddr: "beef", params.PtraceData: "1"},
		},
		{
			name: "prctl",
			rec:  newRecord(Prctl, unix.SYS_PRCTL, 0, int32(unix.PR_SET_DUMPABLE), uint64(1), uint64(2), uint64(3), uint64(4)),
			want: map[string]string{
				params.PrctlOption: "PR_SET_DUMPABLE", params.PrctlArg2: "1", params.PrctlArg3: "2", params.PrctlArg4: "3", params.PrctlArg5: "4",
			},
		},
		{
			name: "unknown prctl option",
			rec:  newRecord(Prctl, unix.SYS_PRCTL, -22, int32(-1), uint64(0), uint64(0), uint64(0), uint64(0)),
			want: map[string]string{params.PrctlOption: "-1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.rec.Header.Flags = tt.flags
			evt := parse(t, tt.rec)
			assert.Equal(t, Type(tt.rec.Header.Type), evt.Type)
			for name, want := range tt.want {
				assert.Equal(t, want, evt.GetParamAsString(name), name)
			}
			for _, name := range tt.absent {
				assert.False(t, evt.Params.Contains(name), name)
			}
			// a parameter missing from the schema would be lost
			assert.Equal(t, GetTypeInfo(evt.Type).ParamCount(), evt.Params.Size())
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
	for _, typ := range []Type{Unknown, unix.SYS_READ, DNSLookup - 1, MaxEvent, Type(ebpf.RecordProcess), Type(ebpf.RecordThread), 1<<16 - 1} {
		require.Errorf(t, (&Event{}).Parse(newRecord(typ, 0, 0).Decode(t), &ParamDecoder{}, ebpf.NewClock()), "type %d", typ)
	}
	for _, typ := range AllTypes() {
		err := (&Event{}).Parse(newRecord(typ, 0, 0).Decode(t), &ParamDecoder{}, ebpf.NewClock())
		if typ == Exit || typ == ExitThread {
			require.NoErrorf(t, err, "the header tells it all about %s", typ)
			continue
		}
		require.ErrorIsf(t, err, ErrShortBuffer, "%s without parameters", typ)
	}
}

func TestParseCommonParams(t *testing.T) {
	rec := openatRecord()
	rec.Header.Flags = ebpf.FlagTruncated | ebpf.FlagUnreadable
	rec.Header.TID++
	var ts unix.Timespec
	require.NoError(t, unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts))
	rec.Header.Timestamp = uint64(ts.Nano())

	evt := parse(t, rec)
	assert.WithinDuration(t, time.Now(), evt.Time(), time.Second)
	assert.Equal(t, uint32(4242), evt.PID)
	assert.Equal(t, uint32(4243), evt.Tid)
	assert.Equal(t, uint16(2), evt.CPU)
	for name, want := range map[string]string{
		params.ProcessID: "4242", params.ThreadID: "4243", params.ProcessParentID: "1", params.ProcessName: "bash",
		params.UID: "1000", params.GID: "1000", params.EUID: "0", params.EGID: "100", params.SyscallID: "257",
		params.Retval: "3", params.StartBootTime: "123456789", params.Truncated: "TRUNCATED|UNREADABLE",
	} {
		assert.Equal(t, want, evt.GetParamAsString(name), name)
	}
}

func TestParseReusedEventDoesNotLeakParams(t *testing.T) {
	e := parse(t, openatRecord())
	e.Reset()
	require.NoError(t, e.Parse(newRecord(Exit, 0, 0).Decode(t), &ParamDecoder{}, ebpf.NewClock()))
	assert.False(t, e.Params.Contains(params.FilePath))
	assert.Equal(t, GetTypeInfo(Exit).ParamCount(), e.Params.Size())
}

func TestCursor(t *testing.T) {
	r := newRecord(Openat, 0, 0, uint16(1), uint32(2), uint64(3), int32(-4), []byte{5, 6}, "seven", "", ebpftest.Strs{"8", "", "9"}).Decode(t)
	c := NewCursor(r, ebpf.ParamsOffset)
	assert.Equal(t, uint16(1), c.U16())
	assert.Equal(t, uint32(2), c.U32())
	assert.Equal(t, uint64(3), c.U64())
	assert.Equal(t, int32(-4), c.I32())
	assert.Equal(t, []byte{5, 6}, c.Bytes(2))
	assert.Equal(t, "seven", c.Str())
	assert.Empty(t, c.Str())
	assert.Equal(t, []string{"8", "", "9"}, c.Strs())
	assert.Zero(t, c.Remaining())
	require.NoError(t, c.Err())

	assert.Equal(t, r.Header.Len, c.Offset())
	assert.Empty(t, c.Str())
	require.ErrorIs(t, c.Err(), ErrShortBuffer)
}

func TestCursorErrorIsSticky(t *testing.T) {
	reads := map[string]func(*Cursor) any{
		"U16":   func(c *Cursor) any { return c.U16() },
		"U32":   func(c *Cursor) any { return c.U32() },
		"U64":   func(c *Cursor) any { return c.U64() },
		"Bytes": func(c *Cursor) any { return c.Bytes(2) },
		"Strs":  func(c *Cursor) any { return c.Strs() },

		"DNSAnswers": func(c *Cursor) any { return c.DNSAnswers() },
	}
	r := newRecord(Openat, 0, 0, []byte{1}).Decode(t)
	for name, read := range reads {
		t.Run(name, func(t *testing.T) {
			c := NewCursor(r, ebpf.ParamsOffset)
			assert.Empty(t, read(c))
			require.ErrorIs(t, c.Err(), ErrShortBuffer)
			// the remaining byte must not be taken for a parameter
			assert.Empty(t, c.Str())
			assert.Zero(t, c.Remaining())
		})
	}

	// the size of the sequence exceeds the record
	c := NewCursor(newRecord(Openat, 0, 0, uint16(100), "ls").Decode(t), ebpf.ParamsOffset)
	assert.Empty(t, c.Strs())
	require.ErrorIs(t, c.Err(), ErrShortBuffer)

	// the second answer exceeds the sequence, but not the record
	c = NewCursor(newRecord(DNSLookup, 0, 0, uint16(11), uint16(16), uint16(1), "a", uint16(16), uint16(5), "hello").Decode(t), ebpf.ParamsOffset)
	assert.Empty(t, c.DNSAnswers())
	require.ErrorIs(t, c.Err(), ErrShortBuffer)

	require.ErrorIs(t, NewCursor(r, r.Header.Len+1).Err(), ErrShortBuffer)
}

func FuzzParse(f *testing.F) {
	f.Add(execveRecord().Encode())
	f.Add(dnsRecord().Encode())
	f.Add(openatRecord().Encode())
	f.Add(newRecord(Connect, unix.SYS_CONNECT, 0, uint16(unix.AF_UNIX), "/run/x", int32(3)).Encode())
	f.Add(newRecord(Accept, unix.SYS_ACCEPT, 4, uint16(unix.AF_INET), []byte{1, 2, 3, 4}, uint16(1), []byte{1, 2, 3, 4}, uint16(2), "", int32(3), uint32(0)).Encode())
	f.Add(newRecord(Symlink, unix.SYS_SYMLINK, 0, "/tmp/sub/link", "../../etc/shadow", int32(4)).Encode())
	clock := ebpf.NewClock()
	f.Fuzz(func(_ *testing.T, b []byte) {
		var rec ebpf.EventRecord
		if rec.Decode(b) != nil {
			return
		}
		evt := &Event{}
		if evt.Parse(&rec, &ParamDecoder{}, clock) == nil {
			_ = evt.Params.String()
			_ = evt.MarshalJSON()
		}
	})
}

func BenchmarkParse(b *testing.B) {
	records := map[string]ebpftest.Record{
		"execve": execveRecord(),
		"openat": openatRecord(),
		"kill":   newRecord(Kill, unix.SYS_KILL, 0, int32(1), int32(9)),
	}
	for name, r := range records {
		b.Run(name, func(b *testing.B) {
			buf, rec, clock := r.Encode(), &ebpf.EventRecord{}, ebpf.NewClock()
			d, e := &ParamDecoder{}, &Event{}
			b.ReportAllocs()
			for b.Loop() {
				e.Reset()
				if err := rec.Decode(buf); err != nil {
					b.Fatal(err)
				}
				if err := e.Parse(rec, d, clock); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
