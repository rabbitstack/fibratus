//go:build linux

/*
 * Copyright 2026 by Mostafa Moradian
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

package params

const (
	// CloneFlags is the bitmask supplied to clone(2).
	CloneFlags = "clone_flags"
	// UID is the real Linux user identifier.
	UID = "uid"
	// GID is the real Linux group identifier.
	GID = "gid"
	// EUID is the effective Linux user identifier.
	EUID = "euid"
	// EGID is the effective Linux group identifier.
	EGID = "egid"
	// SUID is the saved Linux user identifier.
	SUID = "suid"
	// SGID is the saved Linux group identifier.
	SGID = "sgid"
	// Caps is the set of effective capabilities of the thread in hexadecimal notation. All
	// events have it, so spelling out the names would take up too much space.
	Caps = "caps"
	// PGID is the process group. It goes by the PID of the process that created it.
	PGID = "pgid"
	// SID is the session. It goes by the PID of the process that created it.
	SID = "sid"
	// SyscallID is the raw architecture-specific syscall number.
	SyscallID = "syscall_id"
	// Retval is the syscall return value.
	Retval = "retval"
	// StartBootTime is the process start time measured from system boot, in nanoseconds.
	StartBootTime = "start_boot_time"
	// DirFD is a directory file descriptor, including AT_FDCWD.
	DirFD = "dirfd"
	// NewDirFD is the destination directory file descriptor for renameat.
	NewDirFD = "new_dirfd"
	// FileNewPath is the destination path of a rename.
	FileNewPath = "file_new_path"
	// LinkTarget is the path a symbolic link points to.
	LinkTarget = "link_target"
	// FileFlags is the flags bitmask supplied to openat, renameat2, dup3 or pipe2.
	FileFlags = "file_flags"
	// FileMode holds the permissions that a file or directory gets.
	FileMode = "file_mode"
	// FileUID is the user who owns the file, or -1 if the user stays the same.
	FileUID = "file_uid"
	// FileGID is the group that owns the file, or -1 if the group stays the same.
	FileGID = "file_gid"
	// MountSource is the device, the directory or whatever else is mounted.
	MountSource = "mount_source"
	// MountTarget is the directory the source is mounted on.
	MountTarget = "mount_target"
	// MountType is the type of the mounted file system.
	MountType = "mount_type"
	// MountFlags is the flags bitmask supplied to mount.
	MountFlags = "mount_flags"
	// FD is a file descriptor.
	FD = "fd"
	// NewFD is the file descriptor returned by accept or dup.
	NewFD = "new_fd"
	// ReadFD is the file descriptor of the end of a pipe that is read from.
	ReadFD = "read_fd"
	// WriteFD is the file descriptor of the end of a pipe that is written to.
	WriteFD = "write_fd"
	// SockFamily is the socket address family (AF_INET, AF_INET6, AF_UNIX).
	SockFamily = "sock_family"
	// SockFlags is the flags bitmask supplied to accept4.
	SockFlags = "sock_flags"
	// SockPath is the filesystem path of an AF_UNIX socket.
	SockPath = "sock_path"
	// DNSName is the name that is looked up in the DNS. All events have the name of the
	// process, so the one that is used on Windows is taken.
	DNSName = "dns_name"
	// MmapFlags is the raw mmap flags bitmask.
	MmapFlags = "mmap_flags"
	// MmapOffset is the file offset of a memory mapping.
	MmapOffset = "mmap_offset"
	// OldProtect is the protection the memory had before mprotect. If the region spans
	// several mappings, it has the rights of all of them.
	OldProtect = "old_protect"
	// MemfdName is the name of an anonymous file that lives in memory.
	MemfdName = "memfd_name"
	// MemfdFlags is the flags bitmask supplied to memfd_create.
	MemfdFlags = "memfd_flags"
	// ModuleName is the name of a kernel module.
	ModuleName = "module_name"
	// ModuleParams holds the parameters a kernel module is loaded with.
	ModuleParams = "module_params"
	// ModuleFlags is the flags bitmask supplied to finit_module or delete_module.
	ModuleFlags = "module_flags"
	// BPFCmd is the command supplied to bpf.
	BPFCmd = "bpf_cmd"
	// BPFProgType is the type of an eBPF program.
	BPFProgType = "bpf_prog_type"
	// BPFProgName is the name of an eBPF program.
	BPFProgName = "bpf_prog_name"
	// BPFMapType is the type of an eBPF map.
	BPFMapType = "bpf_map_type"
	// BPFMapName is the name of an eBPF map.
	BPFMapName = "bpf_map_name"
	// Signal is a POSIX signal number.
	Signal = "signal"
	// PtraceRequest is the ptrace request code.
	PtraceRequest = "ptrace_request"
	// PtraceAddr is the ptrace address argument.
	PtraceAddr = "ptrace_addr"
	// PtraceData is the ptrace data argument.
	PtraceData = "ptrace_data"
	// PrctlOption is the prctl option code.
	PrctlOption = "prctl_option"
	// PrctlArg2 to PrctlArg5 are the prctl arguments. Their meaning depends on
	// the option.
	PrctlArg2 = "prctl_arg2"
	PrctlArg3 = "prctl_arg3"
	PrctlArg4 = "prctl_arg4"
	PrctlArg5 = "prctl_arg5"
	// NewUID, NewEUID and NewSUID are the real, effective and saved user identifiers
	// that a process ends up with. If the syscall fails, they are the ones it asked
	// for, or -1 for those it wanted to keep.
	NewUID  = "new_uid"
	NewEUID = "new_euid"
	NewSUID = "new_suid"
	// NewGID, NewEGID and NewSGID are the same for the group.
	NewGID  = "new_gid"
	NewEGID = "new_egid"
	NewSGID = "new_sgid"
	// CapEffective, CapPermitted and CapInheritable are the sets of capabilities that a
	// thread ends up with, or the ones it asked for if capset fails.
	CapEffective   = "cap_effective"
	CapPermitted   = "cap_permitted"
	CapInheritable = "cap_inheritable"
	// SeccompOperation is the operation supplied to seccomp.
	SeccompOperation = "seccomp_operation"
	// SeccompFlags is the flags bitmask supplied to seccomp.
	SeccompFlags = "seccomp_flags"
	// KeyctlOperation is the operation supplied to keyctl.
	KeyctlOperation = "keyctl_operation"
	// KeyctlArg2 to KeyctlArg5 are the keyctl arguments. Their meaning depends on the
	// operation.
	KeyctlArg2 = "keyctl_arg2"
	KeyctlArg3 = "keyctl_arg3"
	KeyctlArg4 = "keyctl_arg4"
	KeyctlArg5 = "keyctl_arg5"
	// Truncated tells if some parameters are incomplete, either because they
	// exceeded the size limit or because their memory was not readable.
	Truncated = "truncated"
)
