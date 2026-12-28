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
	"cmp"
	"slices"

	"github.com/rabbitstack/fibratus/pkg/event/params"
)

// table is indexed by the event type. The entries of the numbers without an event are
// empty.
var table = [MaxEvent]Info{
	Execve:         {Name: "execve", Category: Process, Source: SchedTracepoint, Description: "Executes a program", Params: params.ExecveDescriptor},
	Exit:           {Name: "exit", Category: Process, Source: SchedTracepoint, Description: "Exit all threads in a process", Params: params.ExitDescriptor},
	ExitThread:     {Name: "exit_thread", Category: Process, Source: SchedTracepoint, Description: "Keeps the threads in the process state current. Never published to the event stream", Flags: OnlyState, Params: params.ExitThreadDescriptor},
	Clone:          {Name: "clone", Category: Process, Source: SchedTracepoint, Description: "Creates a child process", Params: params.CloneDescriptor},
	Chdir:          {Name: "chdir", Category: Process, Source: RawSyscallTracepoint, Description: "Keeps the working directory in the process state current. Never published to the event stream", Flags: OnlyState, Params: params.ChdirDescriptor},
	Openat:         {Name: "openat", Category: File, Source: RawSyscallTracepoint, Description: "Opens or creates a file", Params: params.OpenatDescriptor},
	Unlink:         {Name: "unlink", Category: File, Source: RawSyscallTracepoint, Description: "Removes a file", Params: params.UnlinkDescriptor},
	Rename:         {Name: "rename", Category: File, Source: RawSyscallTracepoint, Description: "Renames a file or directory", Params: params.RenameDescriptor},
	Mkdir:          {Name: "mkdir", Category: File, Source: RawSyscallTracepoint, Description: "Creates a directory", Params: params.MkdirDescriptor},
	Rmdir:          {Name: "rmdir", Category: File, Source: RawSyscallTracepoint, Description: "Removes a directory", Params: params.RmdirDescriptor},
	Symlink:        {Name: "symlink", Category: File, Source: RawSyscallTracepoint, Description: "Creates a symbolic link", Params: params.SymlinkDescriptor},
	Chmod:          {Name: "chmod", Category: File, Source: RawSyscallTracepoint, Description: "Changes the permissions of a file", Params: params.ChmodDescriptor},
	Chown:          {Name: "chown", Category: File, Source: RawSyscallTracepoint, Description: "Changes the owner of a file", Params: params.ChownDescriptor},
	Chroot:         {Name: "chroot", Category: File, Source: RawSyscallTracepoint, Description: "Changes the root directory of a process", Params: params.ChrootDescriptor},
	Mount:          {Name: "mount", Category: File, Source: RawSyscallTracepoint, Description: "Mounts a file system or alters a mount", Params: params.MountDescriptor},
	Dup:            {Name: "dup", Category: File, Source: RawSyscallTracepoint, Description: "Duplicates a file descriptor", Params: params.DupDescriptor},
	Pipe:           {Name: "pipe", Category: File, Source: RawSyscallTracepoint, Description: "Creates a pipe", Params: params.PipeDescriptor},
	Connect:        {Name: "connect", Category: Network, Source: RawSyscallTracepoint, Description: "Initiates a socket connection", Params: params.ConnectDescriptor},
	Accept:         {Name: "accept", Category: Network, Source: RawSyscallTracepoint, Description: "Accepts a socket connection", Params: params.AcceptDescriptor},
	Bind:           {Name: "bind", Category: Network, Source: RawSyscallTracepoint, Description: "Binds a socket to a local address", Params: params.BindDescriptor},
	DNSLookup:      {Name: "dns", Category: Network, Subcategory: DNS, Source: CgroupHook, Description: "Looks up a name in the DNS", Params: params.DNSDescriptor},
	Mmap:           {Name: "mmap", Category: Memory, Source: RawSyscallTracepoint, Description: "Maps files or devices into memory", Params: params.MmapDescriptor},
	Munmap:         {Name: "munmap", Category: Memory, Source: RawSyscallTracepoint, Description: "Removes a memory mapping", Params: params.MunmapDescriptor},
	Mprotect:       {Name: "mprotect", Category: Memory, Source: RawSyscallTracepoint, Description: "Changes the protection of memory", Params: params.MprotectDescriptor},
	Mapping:        {Name: "mapping", Category: Memory, Source: FunctionHook, Description: "Keeps the executable files in the process state current. Never published to the event stream", Flags: OnlyState, Params: params.MappingDescriptor},
	ProcessVMRead:  {Name: "process_vm_read", Category: Memory, Source: RawSyscallTracepoint, Description: "Reads memory from another process", Params: params.ProcessVMDescriptor},
	ProcessVMWrite: {Name: "process_vm_write", Category: Memory, Source: RawSyscallTracepoint, Description: "Writes memory into another process", Params: params.ProcessVMDescriptor},
	MemfdCreate:    {Name: "memfd_create", Category: Memory, Source: RawSyscallTracepoint, Description: "Creates an anonymous file in memory", Params: params.MemfdCreateDescriptor},
	InitModule:     {Name: "init_module", Category: Module, Source: RawSyscallTracepoint, Description: "Loads a kernel module", Params: params.InitModuleDescriptor},
	DeleteModule:   {Name: "delete_module", Category: Module, Source: RawSyscallTracepoint, Description: "Unloads a kernel module", Params: params.DeleteModuleDescriptor},
	BPF:            {Name: "bpf", Category: Module, Source: RawSyscallTracepoint, Description: "Loads and manages eBPF programs and maps", Params: params.BPFDescriptor},
	Kill:           {Name: "kill", Category: Process, Source: RawSyscallTracepoint, Description: "Sends a signal to a process", Params: params.KillDescriptor},
	Ptrace:         {Name: "ptrace", Category: Process, Source: RawSyscallTracepoint, Description: "Traces or controls another process", Params: params.PtraceDescriptor},
	Prctl:          {Name: "prctl", Category: Process, Source: RawSyscallTracepoint, Description: "Performs a process-control operation", Params: params.PrctlDescriptor},
	Setuid:         {Name: "setuid", Category: Process, Source: RawSyscallTracepoint, Description: "Changes the user a process runs as", Params: params.SetuidDescriptor},
	Setgid:         {Name: "setgid", Category: Process, Source: RawSyscallTracepoint, Description: "Changes the group a process runs as", Params: params.SetgidDescriptor},
	Setsid:         {Name: "setsid", Category: Process, Source: RawSyscallTracepoint, Description: "Starts a session", Params: params.SetsidDescriptor},
	Capset:         {Name: "capset", Category: Process, Source: RawSyscallTracepoint, Description: "Changes the capabilities of a process", Params: params.CapsetDescriptor},
	Seccomp:        {Name: "seccomp", Category: Process, Source: RawSyscallTracepoint, Description: "Restricts the syscalls a process can make", Params: params.SeccompDescriptor},
	Keyctl:         {Name: "keyctl", Category: Process, Source: RawSyscallTracepoint, Description: "Manages the keys that are kept in the kernel", Params: params.KeyctlDescriptor},
}

// GetTypesInfo returns event types metadata.
func GetTypesInfo() []Info {
	// work on a copy, otherwise the in-place deletion and sorting
	// would corrupt the table which is indexed by the event type
	t := slices.Clone(table[:])
	t = slices.DeleteFunc(t, func(info Info) bool {
		return info.Flags&OnlyState != 0 || info.Name == ""
	})
	slices.SortFunc(t, func(a, b Info) int {
		return cmp.Or(cmp.Compare(a.Category, b.Category), cmp.Compare(a.Name, b.Name))
	})
	return t
}
