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
	"net/netip"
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
		CapEffective: 1 << unix.CAP_SYS_ADMIN, StartBootTime: uint64(time.Second), ExecID: 5,
	}
	sampleCredentials = pstypes.Credentials{
		RealUID: 1000, RealGID: 1001, EffectiveUID: 1002, EffectiveGID: 1003, SavedUID: 1004, SavedGID: 1005,
		CapEffective: 1 << unix.CAP_SYS_ADMIN,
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
			ParentStartBootTime: 3,
			TTY:                 "pts12",
			LoginUID:            1000,
			Envs:                []string{"HOME=/root", "EMPTY=", "bogus", "HOME=/evil", "A=b=c"},
			ExeIno:              4711,
			ExeDev:              8<<20 | 257,
			ExeCtime:            uint64(2 * time.Second),
			ExeMtime:            uint64(time.Second),
			ExeFSType:           "ext4",
			ExeDevice:           "/dev/sda1",
			ExeFlags:            ebpf.ExeFlagWritable | ebpf.ExeFlagMemfd,
			Container:           4711,
			Streams: [3]ebpftest.Stream{
				{Mode: unix.S_IFCHR | 0o666, Flags: unix.O_RDWR, Ino: 7, Path: "/dev/null"},
				{},
				{
					Mode: unix.S_IFSOCK | 0o777, Ino: 8, Path: "socket:[8]", Family: unix.AF_INET, Protocol: unix.IPPROTO_TCP,
					Local: netip.MustParseAddrPort("10.0.0.1:40000"), Remote: netip.MustParseAddrPort("192.0.2.1:4444"),
				},
			},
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
				Args:          []string{"ls", "-l", "a b"},
				Envs:          map[string]string{"HOME": "/root", "EMPTY": "", "A": "b=c"},
				Credentials:   sampleCredentials,
				PGID:          9,
				SessionID:     8,
				TTY:           "pts/12",
				LoginUID:      1000,
				ExeInode:      pstypes.Inode{Ino: 4711, Dev: 0x100801, Ctime: time.Unix(2, 0), Mtime: time.Unix(1, 0), FSType: "ext4", Device: "/dev/sda1"},
				IsExeWritable: true,
				IsExeMemfd:    true,
				InContainer:   true,
				ExecTime:      executed,
				Stdin:         pstypes.StreamInfo{Mode: unix.S_IFCHR | 0o666, Flags: unix.O_RDWR, Ino: 7, Path: "/dev/null"},
				Stderr: pstypes.StreamInfo{Mode: unix.S_IFSOCK | 0o777, Ino: 8, Path: "socket:[8]", Socket: &pstypes.SocketInfo{
					Family: unix.AF_INET, Protocol: unix.IPPROTO_TCP,
					Local: netip.MustParseAddrPort("10.0.0.1:40000"), Remote: netip.MustParseAddrPort("192.0.2.1:4444"),
				}},
				ExecID:              5,
				ParentStartBootTime: 3,
				StartBootTime:       uint64(time.Second),
				StartTime:           clock.Time(uint64(time.Second)),
				CaptureBootTime:     99,
			}, proc)
		})
	}
}

// The sensor may run in a container too. The processes next to it aren't strangers.
func TestMapperContainer(t *testing.T) {
	m := NewMapper(ebpf.NewClock())
	for namespace, want := range map[uint32]bool{0: false, m.pidNamespace: false, m.pidNamespace + 1: true} {
		rec := taskRecord(uint16(event.Execve))
		rec.TaskInfo.Container = namespace
		proc, err := m.Proc(rec.Decode(t))
		require.NoError(t, err)
		assert.Equal(t, want, proc.InContainer, namespace)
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

	remote := proc(ebpftest.TaskInfo{ExeIno: 1, ExeFSType: "fuse", ExeSubtype: "sshfs", ExeDevice: "user@host:/"}).ExeInode
	assert.Equal(t, "fuse.sshfs", remote.FSType)
	assert.Equal(t, "user@host:/", remote.Device)
}

func TestMapperStreams(t *testing.T) {
	const socket = unix.S_IFSOCK | 0o777
	addr := netip.MustParseAddrPort
	tests := map[string]struct {
		raw  ebpftest.Stream
		want pstypes.StreamInfo
	}{
		"closed": {},
		"file": {
			ebpftest.Stream{Mode: unix.S_IFREG | 0o640, Flags: unix.O_WRONLY | unix.O_APPEND | openLargeFile, Ino: 1, Path: "/var/log/app"},
			pstypes.StreamInfo{Mode: unix.S_IFREG | 0o640, Flags: unix.O_WRONLY | unix.O_APPEND, Ino: 1, Path: "/var/log/app"},
		},
		"anonymous inode": {
			ebpftest.Stream{Mode: 0o600, Path: "anon_inode:[eventfd]"},
			pstypes.StreamInfo{Mode: 0o600, Path: "anon_inode:[eventfd]"},
		},
		"anonymous inode of a recent kernel": {
			ebpftest.Stream{Mode: unix.S_IFREG | 0o600, Path: "anon_inode:[eventfd]"},
			pstypes.StreamInfo{Mode: 0o600, Path: "anon_inode:[eventfd]"},
		},
		"IPv6": {
			ebpftest.Stream{Mode: socket, Family: unix.AF_INET6, Protocol: 6, Local: addr("[::1]:1"), Remote: addr("[2001:db8::1]:2")},
			pstypes.StreamInfo{Mode: socket, Socket: &pstypes.SocketInfo{
				Family: unix.AF_INET6, Protocol: 6, Local: addr("[::1]:1"), Remote: addr("[2001:db8::1]:2"),
			}},
		},
		"IPv4 peer of an IPv6 socket": {
			ebpftest.Stream{
				Mode: socket, Family: unix.AF_INET6, Protocol: 6, Local: addr("[::ffff:10.0.0.1]:1"), Remote: addr("[::ffff:192.0.2.1]:2"),
			},
			pstypes.StreamInfo{Mode: socket, Socket: &pstypes.SocketInfo{
				Family: unix.AF_INET6, Protocol: 6, Local: addr("10.0.0.1:1"), Remote: addr("192.0.2.1:2"),
			}},
		},
		"unconnected": {
			ebpftest.Stream{Mode: socket, Family: unix.AF_INET, Protocol: 17, Local: addr("0.0.0.0:53"), Remote: addr("0.0.0.0:0")},
			pstypes.StreamInfo{Mode: socket, Socket: &pstypes.SocketInfo{Family: unix.AF_INET, Protocol: 17, Local: addr("0.0.0.0:53")}},
		},
		"unconnected IPv6": {
			ebpftest.Stream{Mode: socket, Family: unix.AF_INET6, Protocol: 17, Local: addr("[::]:53"), Remote: addr("[::]:0")},
			pstypes.StreamInfo{Mode: socket, Socket: &pstypes.SocketInfo{Family: unix.AF_INET6, Protocol: 17, Local: addr("[::]:53")}},
		},
		"UNIX": {
			ebpftest.Stream{Mode: socket, Family: unix.AF_UNIX, UnixPath: "/run/systemd/journal/stdout"},
			pstypes.StreamInfo{Mode: socket, Socket: &pstypes.SocketInfo{Family: unix.AF_UNIX, Path: "/run/systemd/journal/stdout"}},
		},
		"other family": {
			ebpftest.Stream{Mode: socket, Family: unix.AF_NETLINK, Protocol: unix.NETLINK_AUDIT},
			pstypes.StreamInfo{Mode: socket, Socket: &pstypes.SocketInfo{Family: unix.AF_NETLINK, Protocol: unix.NETLINK_AUDIT}},
		},
	}
	m := NewMapper(ebpf.NewClock())
	marker := ebpftest.Stream{Mode: unix.S_IFREG, Path: "/behind"}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			rec := taskRecord(uint16(event.Execve))
			rec.TaskInfo.Streams = [3]ebpftest.Stream{tt.raw, tt.raw, marker}
			proc, err := m.Proc(rec.Decode(t))
			require.NoError(t, err)
			assert.Equal(t, tt.want, proc.Stdin)
			assert.Equal(t, tt.want, proc.Stdout)
			assert.Equal(t, "/behind", proc.Stderr.Path)
		})
	}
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
	sockets := taskRecord(uint16(event.Execve))
	sockets.TaskInfo.Streams = [3]ebpftest.Stream{
		{Mode: unix.S_IFSOCK, Family: unix.AF_UNIX, UnixPath: "@name"},
		{Mode: unix.S_IFSOCK, Family: unix.AF_INET6, Local: netip.MustParseAddrPort("[::1]:1"), Remote: netip.MustParseAddrPort("[::1]:2")},
		{Mode: unix.S_IFSOCK, Family: unix.AF_NETLINK},
	}
	f.Add(sockets.Encode())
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
		describe := func() string {
			return fmt.Sprintf("%+v %+v %+v %+v", proc, proc.Stdin.Socket, proc.Stdout.Socket, proc.Stderr.Socket)
		}
		want := describe()
		clear(b)
		require.Equal(t, want, describe())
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

// mappingRecord tells that the file takes up the pages from the first to the last one. If the
// name is empty, there is nothing executable in there.
func mappingRecord(pid, tid uint32, start, first, last uint64, file string) ebpftest.Record {
	const page = 4096
	protect := uint32(unix.PROT_READ | unix.PROT_EXEC)
	if file == "" {
		protect = 0
	}
	return ebpftest.Record{
		Header: ebpf.Header{Type: uint16(event.Mapping), PID: pid, TID: tid},
		Task:   ebpf.Task{StartBootTime: start, ExecID: 1},
		Params: []any{file, first * page, (last - first + 1) * page, protect, uint32(unix.MAP_PRIVATE)},
	}
}

func TestMapperMmap(t *testing.T) {
	clock := ebpf.NewClock()
	rec := mappingRecord(10, 10, 5, 2, 3, "/lib/a.so")
	want := pstypes.Mmap{
		BaseAddress: 0x2000, Size: 0x2000, Protection: unix.PROT_READ | unix.PROT_EXEC, Type: "PRIVATE", File: "/lib/a.so",
	}
	assert.Equal(t, want, NewMapper(clock).Mmap(eventOf(t, rec, clock)))

	rec.Params[4], want.Type = uint32(unix.MAP_SHARED), "SHARED"
	assert.Equal(t, want, NewMapper(clock).Mmap(eventOf(t, rec, clock)))

	assert.Empty(t, NewMapper(clock).Mmap(eventOf(t, mappingRecord(10, 10, 5, 2, 3, ""), clock)).File)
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
