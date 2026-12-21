//go:build linux

/*
 * Copyright 2026 by Mostafa Moradian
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
	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/pkg/util/colorizer"
	"golang.org/x/sys/unix"
)

// Source identifies a Linux event source.
type Source uint8

const (
	// RawSyscallTracepoint identifies events from the raw syscall tracepoint.
	RawSyscallTracepoint Source = iota
)

// Type identifies a Linux event type.
type Type uint16

const (
	Unknown Type = iota
	Execve
	Exit
	Clone
	Openat
	Unlink
	Rename
	Connect
	Accept
	Mmap
	ProcessVMRead
	ProcessVMWrite
	Kill
	Ptrace
	Prctl
	MaxEvent
)

// syscalls maps the event types to the native syscalls that produce them. The
// successful executions, forks and exits don't come from syscalls.
var syscalls = [MaxEvent][]uint32{
	Execve:         {unix.SYS_EXECVE, unix.SYS_EXECVEAT},
	Clone:          {unix.SYS_CLONE, unix.SYS_CLONE3, unix.SYS_FORK, unix.SYS_VFORK},
	Openat:         {unix.SYS_OPENAT, unix.SYS_OPENAT2, unix.SYS_OPEN, unix.SYS_CREAT},
	Unlink:         {unix.SYS_UNLINK, unix.SYS_UNLINKAT},
	Rename:         {unix.SYS_RENAME, unix.SYS_RENAMEAT, unix.SYS_RENAMEAT2},
	Connect:        {unix.SYS_CONNECT},
	Accept:         {unix.SYS_ACCEPT, unix.SYS_ACCEPT4},
	Mmap:           {unix.SYS_MMAP},
	ProcessVMRead:  {unix.SYS_PROCESS_VM_READV},
	ProcessVMWrite: {unix.SYS_PROCESS_VM_WRITEV},
	Kill:           {unix.SYS_KILL, unix.SYS_TKILL, unix.SYS_TGKILL},
	Ptrace:         {unix.SYS_PTRACE},
	Prctl:          {unix.SYS_PRCTL},
}

// recordTypes is the inverse of syscalls, extended with the records that don't
// stem from a syscall. It is indexed by the record type.
var recordTypes = func() [ebpf.RecordExec + 1]Type {
	var types [ebpf.RecordExec + 1]Type
	for typ, nrs := range syscalls {
		for _, nr := range nrs {
			types[nr] = Type(typ)
		}
	}
	types[ebpf.RecordProcessExit] = Exit
	types[ebpf.RecordFork] = Clone
	types[ebpf.RecordExec] = Execve
	return types
}()

// RecordType returns the event type of the eBPF record type. Unknown is
// returned for records that don't constitute an event.
func RecordType(typ uint32) Type {
	if typ >= uint32(len(recordTypes)) {
		return Unknown
	}
	return recordTypes[typ]
}

// Syscalls returns the numbers of the syscalls that produce the event type.
func (t Type) Syscalls() []uint32 { return syscalls[t] }

// String returns the event type string representation.
func (t Type) String() string { return table[t].Name }

// OnlyState determines whether the event type is solely used for state management.
func (t Type) OnlyState() bool { return false }

func (t Type) color() string {
	return colorizer.SpanBold(colorizer.White, t.String())
}

func (t Type) arrow() string {
	return colorizer.SpanBold(colorizer.Gray, "› ")
}
