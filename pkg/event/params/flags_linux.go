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

package params

import (
	"strconv"

	"golang.org/x/sys/unix"
)

// In all tables, the flags made of multiple bits precede the flags they overlap
// with.

// CloneBits maps the clone flags to their names.
var CloneBits = Flags{
	{Name: "CLONE_NEWTIME", Value: unix.CLONE_NEWTIME},
	{Name: "CLONE_VM", Value: unix.CLONE_VM},
	{Name: "CLONE_FS", Value: unix.CLONE_FS},
	{Name: "CLONE_FILES", Value: unix.CLONE_FILES},
	{Name: "CLONE_SIGHAND", Value: unix.CLONE_SIGHAND},
	{Name: "CLONE_PIDFD", Value: unix.CLONE_PIDFD},
	{Name: "CLONE_PTRACE", Value: unix.CLONE_PTRACE},
	{Name: "CLONE_VFORK", Value: unix.CLONE_VFORK},
	{Name: "CLONE_PARENT", Value: unix.CLONE_PARENT},
	{Name: "CLONE_THREAD", Value: unix.CLONE_THREAD},
	{Name: "CLONE_NEWNS", Value: unix.CLONE_NEWNS},
	{Name: "CLONE_SYSVSEM", Value: unix.CLONE_SYSVSEM},
	{Name: "CLONE_SETTLS", Value: unix.CLONE_SETTLS},
	{Name: "CLONE_PARENT_SETTID", Value: unix.CLONE_PARENT_SETTID},
	{Name: "CLONE_CHILD_CLEARTID", Value: unix.CLONE_CHILD_CLEARTID},
	{Name: "CLONE_DETACHED", Value: unix.CLONE_DETACHED},
	{Name: "CLONE_UNTRACED", Value: unix.CLONE_UNTRACED},
	{Name: "CLONE_CHILD_SETTID", Value: unix.CLONE_CHILD_SETTID},
	{Name: "CLONE_NEWCGROUP", Value: unix.CLONE_NEWCGROUP},
	{Name: "CLONE_NEWUTS", Value: unix.CLONE_NEWUTS},
	{Name: "CLONE_NEWIPC", Value: unix.CLONE_NEWIPC},
	{Name: "CLONE_NEWUSER", Value: unix.CLONE_NEWUSER},
	{Name: "CLONE_NEWPID", Value: unix.CLONE_NEWPID},
	{Name: "CLONE_NEWNET", Value: unix.CLONE_NEWNET},
	{Name: "CLONE_IO", Value: unix.CLONE_IO},
	{Name: "CLONE_CLEAR_SIGHAND", Value: unix.CLONE_CLEAR_SIGHAND},
	{Name: "CLONE_INTO_CGROUP", Value: unix.CLONE_INTO_CGROUP},
}

// OpenFlags maps the flags of the open family of syscalls to their names. The
// access mode is not a bitmask, so it is not part of them.
var OpenFlags = Flags{
	{Name: "O_TMPFILE", Value: unix.O_TMPFILE},
	{Name: "O_SYNC", Value: unix.O_SYNC},
	{Name: "O_CREAT", Value: unix.O_CREAT},
	{Name: "O_EXCL", Value: unix.O_EXCL},
	{Name: "O_NOCTTY", Value: unix.O_NOCTTY},
	{Name: "O_TRUNC", Value: unix.O_TRUNC},
	{Name: "O_APPEND", Value: unix.O_APPEND},
	{Name: "O_NONBLOCK", Value: unix.O_NONBLOCK},
	{Name: "O_DSYNC", Value: unix.O_DSYNC},
	{Name: "O_ASYNC", Value: unix.O_ASYNC},
	{Name: "O_DIRECT", Value: unix.O_DIRECT},
	{Name: "O_DIRECTORY", Value: unix.O_DIRECTORY},
	{Name: "O_NOFOLLOW", Value: unix.O_NOFOLLOW},
	{Name: "O_NOATIME", Value: unix.O_NOATIME},
	{Name: "O_CLOEXEC", Value: unix.O_CLOEXEC},
	{Name: "O_PATH", Value: unix.O_PATH},
	// unix.O_LARGEFILE is zero on amd64, but programs still pass it
	{Name: "O_LARGEFILE", Value: 0x8000},
}

// RenameFlags maps the renameat2 flags to their names.
var RenameFlags = Flags{
	{Name: "RENAME_NOREPLACE", Value: unix.RENAME_NOREPLACE},
	{Name: "RENAME_EXCHANGE", Value: unix.RENAME_EXCHANGE},
	{Name: "RENAME_WHITEOUT", Value: unix.RENAME_WHITEOUT},
}

// MountBits maps the mount flags to their names.
var MountBits = Flags{
	{Name: "MS_RDONLY", Value: unix.MS_RDONLY},
	{Name: "MS_NOSUID", Value: unix.MS_NOSUID},
	{Name: "MS_NODEV", Value: unix.MS_NODEV},
	{Name: "MS_NOEXEC", Value: unix.MS_NOEXEC},
	{Name: "MS_SYNCHRONOUS", Value: unix.MS_SYNCHRONOUS},
	{Name: "MS_REMOUNT", Value: unix.MS_REMOUNT},
	{Name: "MS_MANDLOCK", Value: unix.MS_MANDLOCK},
	{Name: "MS_DIRSYNC", Value: unix.MS_DIRSYNC},
	{Name: "MS_NOSYMFOLLOW", Value: unix.MS_NOSYMFOLLOW},
	{Name: "MS_NOATIME", Value: unix.MS_NOATIME},
	{Name: "MS_NODIRATIME", Value: unix.MS_NODIRATIME},
	{Name: "MS_BIND", Value: unix.MS_BIND},
	{Name: "MS_MOVE", Value: unix.MS_MOVE},
	{Name: "MS_REC", Value: unix.MS_REC},
	{Name: "MS_SILENT", Value: unix.MS_SILENT},
	{Name: "MS_POSIXACL", Value: unix.MS_POSIXACL},
	{Name: "MS_UNBINDABLE", Value: unix.MS_UNBINDABLE},
	{Name: "MS_PRIVATE", Value: unix.MS_PRIVATE},
	{Name: "MS_SLAVE", Value: unix.MS_SLAVE},
	{Name: "MS_SHARED", Value: unix.MS_SHARED},
	{Name: "MS_RELATIME", Value: unix.MS_RELATIME},
	{Name: "MS_I_VERSION", Value: unix.MS_I_VERSION},
	{Name: "MS_STRICTATIME", Value: unix.MS_STRICTATIME},
	{Name: "MS_LAZYTIME", Value: unix.MS_LAZYTIME},
}

// SocketFlags maps the accept4 flags to their names.
var SocketFlags = Flags{
	{Name: "SOCK_CLOEXEC", Value: unix.SOCK_CLOEXEC},
	{Name: "SOCK_NONBLOCK", Value: unix.SOCK_NONBLOCK},
}

// ProtectFlags maps the protection of memory mappings to their names.
var ProtectFlags = Flags{
	{Name: "PROT_NONE", Value: unix.PROT_NONE},
	{Name: "PROT_READ", Value: unix.PROT_READ},
	{Name: "PROT_WRITE", Value: unix.PROT_WRITE},
	{Name: "PROT_EXEC", Value: unix.PROT_EXEC},
	{Name: "PROT_GROWSDOWN", Value: unix.PROT_GROWSDOWN},
	{Name: "PROT_GROWSUP", Value: unix.PROT_GROWSUP},
}

// MapFlags maps the mmap flags to their names.
var MapFlags = Flags{
	{Name: "MAP_SHARED_VALIDATE", Value: unix.MAP_SHARED_VALIDATE},
	{Name: "MAP_SHARED", Value: unix.MAP_SHARED},
	{Name: "MAP_PRIVATE", Value: unix.MAP_PRIVATE},
	{Name: "MAP_FIXED", Value: unix.MAP_FIXED},
	{Name: "MAP_ANONYMOUS", Value: unix.MAP_ANONYMOUS},
	{Name: "MAP_32BIT", Value: unix.MAP_32BIT},
	{Name: "MAP_GROWSDOWN", Value: unix.MAP_GROWSDOWN},
	{Name: "MAP_DENYWRITE", Value: unix.MAP_DENYWRITE},
	{Name: "MAP_EXECUTABLE", Value: unix.MAP_EXECUTABLE},
	{Name: "MAP_LOCKED", Value: unix.MAP_LOCKED},
	{Name: "MAP_NORESERVE", Value: unix.MAP_NORESERVE},
	{Name: "MAP_POPULATE", Value: unix.MAP_POPULATE},
	{Name: "MAP_NONBLOCK", Value: unix.MAP_NONBLOCK},
	{Name: "MAP_STACK", Value: unix.MAP_STACK},
	{Name: "MAP_HUGETLB", Value: unix.MAP_HUGETLB},
	{Name: "MAP_SYNC", Value: unix.MAP_SYNC},
	{Name: "MAP_FIXED_NOREPLACE", Value: unix.MAP_FIXED_NOREPLACE},
}

// MemfdBits maps the memfd_create flags to their names.
var MemfdBits = Flags{
	{Name: "MFD_CLOEXEC", Value: unix.MFD_CLOEXEC},
	{Name: "MFD_ALLOW_SEALING", Value: unix.MFD_ALLOW_SEALING},
	{Name: "MFD_HUGETLB", Value: unix.MFD_HUGETLB},
	{Name: "MFD_NOEXEC_SEAL", Value: unix.MFD_NOEXEC_SEAL},
	{Name: "MFD_EXEC", Value: unix.MFD_EXEC},
}

// ModuleInitFlags maps the finit_module flags to their names.
var ModuleInitFlags = Flags{
	{Name: "MODULE_INIT_IGNORE_MODVERSIONS", Value: unix.MODULE_INIT_IGNORE_MODVERSIONS},
	{Name: "MODULE_INIT_IGNORE_VERMAGIC", Value: unix.MODULE_INIT_IGNORE_VERMAGIC},
	{Name: "MODULE_INIT_COMPRESSED_FILE", Value: unix.MODULE_INIT_COMPRESSED_FILE},
}

// Capabilities maps the sets of capabilities to their names.
var Capabilities = Flags{
	{Name: "CAP_CHOWN", Value: 1 << unix.CAP_CHOWN},
	{Name: "CAP_DAC_OVERRIDE", Value: 1 << unix.CAP_DAC_OVERRIDE},
	{Name: "CAP_DAC_READ_SEARCH", Value: 1 << unix.CAP_DAC_READ_SEARCH},
	{Name: "CAP_FOWNER", Value: 1 << unix.CAP_FOWNER},
	{Name: "CAP_FSETID", Value: 1 << unix.CAP_FSETID},
	{Name: "CAP_KILL", Value: 1 << unix.CAP_KILL},
	{Name: "CAP_SETGID", Value: 1 << unix.CAP_SETGID},
	{Name: "CAP_SETUID", Value: 1 << unix.CAP_SETUID},
	{Name: "CAP_SETPCAP", Value: 1 << unix.CAP_SETPCAP},
	{Name: "CAP_LINUX_IMMUTABLE", Value: 1 << unix.CAP_LINUX_IMMUTABLE},
	{Name: "CAP_NET_BIND_SERVICE", Value: 1 << unix.CAP_NET_BIND_SERVICE},
	{Name: "CAP_NET_BROADCAST", Value: 1 << unix.CAP_NET_BROADCAST},
	{Name: "CAP_NET_ADMIN", Value: 1 << unix.CAP_NET_ADMIN},
	{Name: "CAP_NET_RAW", Value: 1 << unix.CAP_NET_RAW},
	{Name: "CAP_IPC_LOCK", Value: 1 << unix.CAP_IPC_LOCK},
	{Name: "CAP_IPC_OWNER", Value: 1 << unix.CAP_IPC_OWNER},
	{Name: "CAP_SYS_MODULE", Value: 1 << unix.CAP_SYS_MODULE},
	{Name: "CAP_SYS_RAWIO", Value: 1 << unix.CAP_SYS_RAWIO},
	{Name: "CAP_SYS_CHROOT", Value: 1 << unix.CAP_SYS_CHROOT},
	{Name: "CAP_SYS_PTRACE", Value: 1 << unix.CAP_SYS_PTRACE},
	{Name: "CAP_SYS_PACCT", Value: 1 << unix.CAP_SYS_PACCT},
	{Name: "CAP_SYS_ADMIN", Value: 1 << unix.CAP_SYS_ADMIN},
	{Name: "CAP_SYS_BOOT", Value: 1 << unix.CAP_SYS_BOOT},
	{Name: "CAP_SYS_NICE", Value: 1 << unix.CAP_SYS_NICE},
	{Name: "CAP_SYS_RESOURCE", Value: 1 << unix.CAP_SYS_RESOURCE},
	{Name: "CAP_SYS_TIME", Value: 1 << unix.CAP_SYS_TIME},
	{Name: "CAP_SYS_TTY_CONFIG", Value: 1 << unix.CAP_SYS_TTY_CONFIG},
	{Name: "CAP_MKNOD", Value: 1 << unix.CAP_MKNOD},
	{Name: "CAP_LEASE", Value: 1 << unix.CAP_LEASE},
	{Name: "CAP_AUDIT_WRITE", Value: 1 << unix.CAP_AUDIT_WRITE},
	{Name: "CAP_AUDIT_CONTROL", Value: 1 << unix.CAP_AUDIT_CONTROL},
	{Name: "CAP_SETFCAP", Value: 1 << unix.CAP_SETFCAP},
	{Name: "CAP_MAC_OVERRIDE", Value: 1 << unix.CAP_MAC_OVERRIDE},
	{Name: "CAP_MAC_ADMIN", Value: 1 << unix.CAP_MAC_ADMIN},
	{Name: "CAP_SYSLOG", Value: 1 << unix.CAP_SYSLOG},
	{Name: "CAP_WAKE_ALARM", Value: 1 << unix.CAP_WAKE_ALARM},
	{Name: "CAP_BLOCK_SUSPEND", Value: 1 << unix.CAP_BLOCK_SUSPEND},
	{Name: "CAP_AUDIT_READ", Value: 1 << unix.CAP_AUDIT_READ},
	{Name: "CAP_PERFMON", Value: 1 << unix.CAP_PERFMON},
	{Name: "CAP_BPF", Value: 1 << unix.CAP_BPF},
	{Name: "CAP_CHECKPOINT_RESTORE", Value: 1 << unix.CAP_CHECKPOINT_RESTORE},
}

// SeccompFilterFlags maps the seccomp flags to their names.
var SeccompFilterFlags = Flags{
	{Name: "SECCOMP_FILTER_FLAG_TSYNC", Value: unix.SECCOMP_FILTER_FLAG_TSYNC},
	{Name: "SECCOMP_FILTER_FLAG_LOG", Value: unix.SECCOMP_FILTER_FLAG_LOG},
	{Name: "SECCOMP_FILTER_FLAG_SPEC_ALLOW", Value: unix.SECCOMP_FILTER_FLAG_SPEC_ALLOW},
	{Name: "SECCOMP_FILTER_FLAG_NEW_LISTENER", Value: unix.SECCOMP_FILTER_FLAG_NEW_LISTENER},
	{Name: "SECCOMP_FILTER_FLAG_TSYNC_ESRCH", Value: unix.SECCOMP_FILTER_FLAG_TSYNC_ESRCH},
	{Name: "SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV", Value: unix.SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV},
	{Name: "SECCOMP_FILTER_FLAG_RESTART_BEFORE_RECV", Value: 0x40},
}

// TruncatedFlags maps the reasons for incomplete parameters to their names.
var TruncatedFlags = Flags{
	{Name: "TRUNCATED", Value: 1 << 0},
	{Name: "UNREADABLE", Value: 1 << 1},
}

// Format returns the names of all flags in the bitmask, separated by pipes. In
// contrast to String, the bits without a name are not lost, but appended in
// hexadecimal notation. An empty bitmask is rendered as zero, unless there is a
// name for it.
func (flags Flags) Format(value uint64) string {
	unnamed := value
	for _, flag := range flags {
		if flag.Value == 0 && value == 0 {
			return flag.Name
		}
		if value&flag.Value == flag.Value {
			unnamed &^= flag.Value
		}
	}
	names := flags.String(value)
	switch {
	case unnamed == 0 && names != "":
		return names
	case names == "":
		return FormatBits(unnamed)
	default:
		return names + "|" + FormatBits(unnamed)
	}
}

// FormatBits renders the bitmask in hexadecimal notation.
func FormatBits(v uint64) string {
	if v == 0 {
		return "0"
	}
	return "0x" + strconv.FormatUint(v, 16)
}

// FormatOpenFlags renders the access mode followed by the flags.
func FormatOpenFlags(v uint64) string {
	var mode string
	switch v & unix.O_ACCMODE {
	case unix.O_RDONLY:
		mode = "O_RDONLY"
	case unix.O_WRONLY:
		mode = "O_WRONLY"
	case unix.O_RDWR:
		mode = "O_RDWR"
	default:
		mode = "O_ACCMODE"
	}
	v &^= unix.O_ACCMODE
	if v == 0 {
		return mode
	}
	return mode + "|" + OpenFlags.Format(v)
}

// formatCloneFlags renders the flags followed by the signal the parent gets when
// the child exits. The signal occupies the lowest byte, but it never uses the
// highest bit, which stands for CLONE_NEWTIME.
func formatCloneFlags(v uint64) string {
	sig, flags := v&0x7f, v&^0x7f
	switch {
	case sig == 0:
		return CloneBits.Format(flags)
	case flags == 0:
		return signalName(uint32(sig))
	default:
		return CloneBits.Format(flags) + "|" + signalName(uint32(sig))
	}
}

// signalName returns the name of the signal, or its number if it has none.
func signalName(sig uint32) string {
	if name, ok := Signals[sig]; ok {
		return name
	}
	return strconv.FormatUint(uint64(sig), 10)
}

// formatWaitStatus renders the exit code of the process, or the signal that has
// terminated it.
func formatWaitStatus(v uint64) string {
	status := unix.WaitStatus(v)
	if status.Signaled() {
		return signalName(uint32(status.Signal()))
	}
	return strconv.Itoa(status.ExitStatus())
}

// FormatFileMode renders the permission bits in the octal notation.
func FormatFileMode(v uint64) string {
	if v == 0 {
		return "0"
	}
	return "0" + strconv.FormatUint(v, 8)
}
