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

// UnlinkFlags maps the unlinkat flags to their names.
var UnlinkFlags = Flags{
	{Name: "AT_REMOVEDIR", Value: unix.AT_REMOVEDIR},
}

// RenameFlags maps the renameat2 flags to their names.
var RenameFlags = Flags{
	{Name: "RENAME_NOREPLACE", Value: unix.RENAME_NOREPLACE},
	{Name: "RENAME_EXCHANGE", Value: unix.RENAME_EXCHANGE},
	{Name: "RENAME_WHITEOUT", Value: unix.RENAME_WHITEOUT},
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
		return formatBits(unnamed)
	default:
		return names + "|" + formatBits(unnamed)
	}
}

func formatBits(v uint64) string {
	if v == 0 {
		return "0"
	}
	return "0x" + strconv.FormatUint(v, 16)
}

// formatOpenFlags renders the access mode followed by the flags.
func formatOpenFlags(v uint64) string {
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
	if sig == 0 {
		return CloneBits.Format(flags)
	}
	name, ok := Signals[uint32(sig)]
	if !ok {
		name = strconv.FormatUint(sig, 10)
	}
	if flags == 0 {
		return name
	}
	return CloneBits.Format(flags) + "|" + name
}

// formatFileMode renders the permission bits in the octal notation.
func formatFileMode(v uint64) string {
	if v == 0 {
		return "0"
	}
	return "0" + strconv.FormatUint(v, 8)
}
