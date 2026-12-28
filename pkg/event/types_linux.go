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
	"strconv"

	"github.com/rabbitstack/fibratus/pkg/util/colorizer"
	"golang.org/x/sys/unix"
)

// Source identifies a Linux event source.
type Source uint8

const (
	// RawSyscallTracepoint identifies events from the raw syscall tracepoint.
	RawSyscallTracepoint Source = iota
	// SchedTracepoint identifies events from the scheduler tracepoints.
	SchedTracepoint
	// CgroupHook identifies events from the network hooks of the control groups.
	CgroupHook
	// FunctionHook identifies events from the hooks of kernel functions.
	FunctionHook
)

const (
	// OnlyState determines if the event type is only used for state management.
	OnlyState InfoFlags = 1 << iota
)

// Type identifies a Linux event type. Most events are named after a syscall and go
// by its number in the x86-64 table. The syscalls that serve the same purpose
// share an event. For example, open, creat and openat2 are reported as openat,
// and the syscall_id parameter tells which of them it was. The numbers of all other
// events start at 1024.
//
// The eBPF programs stamp the records with the type. The numbers have to match
// enum event_type in internal/ebpf/c/definitions/events.h.
type Type uint16

const (
	// Unknown is the zero type. It is the number of the read syscall, which has no
	// event.
	Unknown        Type = 0
	Mmap           Type = unix.SYS_MMAP
	Mprotect       Type = unix.SYS_MPROTECT
	Munmap         Type = unix.SYS_MUNMAP
	Pipe           Type = unix.SYS_PIPE
	Connect        Type = unix.SYS_CONNECT
	Accept         Type = unix.SYS_ACCEPT
	Dup            Type = unix.SYS_DUP
	Bind           Type = unix.SYS_BIND
	Clone          Type = unix.SYS_CLONE
	Execve         Type = unix.SYS_EXECVE
	ExitThread     Type = unix.SYS_EXIT
	Kill           Type = unix.SYS_KILL
	Chdir          Type = unix.SYS_CHDIR
	Rename         Type = unix.SYS_RENAME
	Mkdir          Type = unix.SYS_MKDIR
	Rmdir          Type = unix.SYS_RMDIR
	Unlink         Type = unix.SYS_UNLINK
	Symlink        Type = unix.SYS_SYMLINK
	Chmod          Type = unix.SYS_CHMOD
	Chown          Type = unix.SYS_CHOWN
	Ptrace         Type = unix.SYS_PTRACE
	Setuid         Type = unix.SYS_SETUID
	Setgid         Type = unix.SYS_SETGID
	Setsid         Type = unix.SYS_SETSID
	Capset         Type = unix.SYS_CAPSET
	Prctl          Type = unix.SYS_PRCTL
	Chroot         Type = unix.SYS_CHROOT
	Mount          Type = unix.SYS_MOUNT
	InitModule     Type = unix.SYS_INIT_MODULE
	DeleteModule   Type = unix.SYS_DELETE_MODULE
	Exit           Type = unix.SYS_EXIT_GROUP
	Keyctl         Type = unix.SYS_KEYCTL
	Openat         Type = unix.SYS_OPENAT
	ProcessVMRead  Type = unix.SYS_PROCESS_VM_READV
	ProcessVMWrite Type = unix.SYS_PROCESS_VM_WRITEV
	Seccomp        Type = unix.SYS_SECCOMP
	MemfdCreate    Type = unix.SYS_MEMFD_CREATE
	BPF            Type = unix.SYS_BPF

	// DNSLookup is not tied to a syscall, because there are many ways to send and
	// receive the messages.
	DNSLookup Type = 1024
	// Mapping tells what a region of the memory holds from now on. Many syscalls can change
	// that, and the kernel does so on its own when a program is executed.
	Mapping Type = 1025

	// MaxEvent exceeds the numbers of all events.
	MaxEvent Type = 1026
)

// IsKnown reports whether there is an event of this type.
func (t Type) IsKnown() bool { return t < MaxEvent && table[t].Name != "" }

// String returns the event type string representation.
func (t Type) String() string {
	if !t.IsKnown() {
		return "unknown(" + strconv.Itoa(int(t)) + ")"
	}
	return table[t].Name
}

// OnlyState determines whether the event type is solely used for state management.
func (t Type) OnlyState() bool { return t < MaxEvent && table[t].Flags&OnlyState != 0 }

func (t Type) color() string {
	return colorizer.SpanBold(colorizer.White, t.String())
}

func (t Type) arrow() string {
	return colorizer.SpanBold(colorizer.Gray, "› ")
}
