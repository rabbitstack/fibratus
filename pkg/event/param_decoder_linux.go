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
	"fmt"
	"path/filepath"
	"strings"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/util/hostname"
	"golang.org/x/sys/unix"
)

// Parse populates the event from the eBPF record. The event must be pristine,
// either freshly allocated or reset. Nothing in the event aliases the record,
// so the record can be reused as soon as the method returns.
//
// The image of a process that forks or executes a program belongs to the
// process state, which is the business of the process mapper.
func (e *Event) Parse(r *ebpf.EventRecord, clock *ebpf.Clock) error {
	typ := RecordType(r.Header.Type)
	if typ == Unknown {
		return fmt.Errorf("unknown eBPF record type: %d", r.Header.Type)
	}

	e.Type = typ
	e.PID = r.Header.PID
	e.Tid = r.Header.TID
	e.CPU = uint8(r.Header.CPU)
	e.Host = hostname.Get()
	e.Timestamp = clock.Time(r.Header.Timestamp)
	e.Params = e.Params.Init(typ)

	e.Params.Set(params.ProcessIDIndex, params.U32(e.PID))
	e.Params.Set(params.ThreadIDIndex, params.U32(e.Tid))
	e.Params.Set(params.ProcessParentIDIndex, params.U32(r.Task.PPID))
	e.Params.Set(params.ProcessNameIndex, params.Str(r.Task.Comm()))
	e.Params.Set(params.UIDIndex, params.U32(r.Task.UID))
	e.Params.Set(params.GIDIndex, params.U32(r.Task.GID))
	e.Params.Set(params.EUIDIndex, params.U32(r.Task.EUID))
	e.Params.Set(params.EGIDIndex, params.U32(r.Task.EGID))
	e.Params.Set(params.RetvalIndex, params.I64(r.Header.Ret))
	e.Params.Set(params.StartBootTimeIndex, params.U64(r.Task.StartBootTime))
	if r.Header.Flags != 0 {
		e.Params.Set(params.TruncatedIndex, params.U32(r.Header.Flags))
	}

	cur := r.Params()
	e.parseParams(r, &cur)
	if err := cur.Err(); err != nil {
		return fmt.Errorf("decoding %s: %w", typ, err)
	}

	return nil
}

// parseParams decodes the parameters specific to the event type. The order of
// the reads must match the order of the writes in the eBPF programs.
func (e *Event) parseParams(r *ebpf.EventRecord, c *ebpf.Cursor) {
	syscallID := r.Header.Type

	switch r.Header.Type {
	case ebpf.RecordExec:
		// also stands for execveat, as both end up in the same place
		syscallID = unix.SYS_EXECVE

	case unix.SYS_EXECVE, unix.SYS_EXECVEAT:
		// only failures are reported by the syscall
		c.I32() // dirfd
		path, base := c.Str(), c.Str()
		if path == "" && r.Header.Type == unix.SYS_EXECVEAT {
			// AT_EMPTY_PATH executes the descriptor itself
			path = base
		}
		e.setSyscallParam(params.Exe, params.Str(joinPath(base, path)))
		e.setSyscallParam(params.Cmdline, params.Str(strings.Join(c.Strs(), " ")))

	case ebpf.RecordProcessExit:
		syscallID = unix.SYS_EXIT_GROUP
		e.setSyscallParam(params.ExitStatus, params.I64(r.Header.Ret))

	case ebpf.RecordFork, unix.SYS_CLONE, unix.SYS_CLONE3, unix.SYS_FORK, unix.SYS_VFORK:
		fork := c.Fork()
		syscallID = fork.SyscallID
		// The flags are read from user memory in the case of clone3. A thread
		// must never be mistaken for a process, since that would overwrite the
		// process state.
		if r.Header.Type == ebpf.RecordFork {
			fork.Flags &^= unix.CLONE_THREAD
			if e.Tid != e.PID {
				fork.Flags |= unix.CLONE_THREAD
			}
		}
		e.setSyscallParam(params.CloneFlags, params.U64(fork.Flags))

	case unix.SYS_OPEN, unix.SYS_CREAT, unix.SYS_OPENAT, unix.SYS_OPENAT2:
		e.setSyscallParam(params.DirFD, params.I64(int64(c.I32())))
		e.setSyscallParam(params.FileFlags, params.U64(c.U64()))
		e.setSyscallParam(params.FileMode, params.U64(uint64(c.U32())))
		raw, base, resolved := c.Str(), c.Str(), c.Str()
		e.setSyscallParam(params.FileRawPath, params.Str(raw))
		if resolved == "" {
			resolved = joinPath(base, raw)
		}
		e.setSyscallParam(params.FilePath, params.Str(resolved))
		if r.Header.Ret >= 0 {
			e.setSyscallParam(params.FD, params.I64(r.Header.Ret))
		}

	case unix.SYS_UNLINK, unix.SYS_UNLINKAT:
		e.setSyscallParam(params.DirFD, params.I64(int64(c.I32())))
		e.setSyscallParam(params.FileFlags, params.U64(uint64(c.U32())))
		raw, base := c.Str(), c.Str()
		e.setSyscallParam(params.FileRawPath, params.Str(raw))
		e.setSyscallParam(params.FilePath, params.Str(joinPath(base, raw)))

	case unix.SYS_RENAME, unix.SYS_RENAMEAT, unix.SYS_RENAMEAT2:
		e.setSyscallParam(params.DirFD, params.I64(int64(c.I32())))
		e.setSyscallParam(params.NewDirFD, params.I64(int64(c.I32())))
		e.setSyscallParam(params.FileFlags, params.U64(uint64(c.U32())))
		raw, base := c.Str(), c.Str()
		e.setSyscallParam(params.FileRawPath, params.Str(raw))
		e.setSyscallParam(params.FilePath, params.Str(joinPath(base, raw)))
		raw, base = c.Str(), c.Str()
		e.setSyscallParam(params.FileNewRawPath, params.Str(raw))
		e.setSyscallParam(params.FileNewPath, params.Str(joinPath(base, raw)))

	case unix.SYS_CONNECT, unix.SYS_ACCEPT, unix.SYS_ACCEPT4:
		e.setSyscallParam(params.FD, params.I64(int64(c.I32())))
		if flags := c.U32(); flags != 0 {
			e.setSyscallParam(params.SockFlags, params.U64(uint64(flags)))
		}
		if e.Type == Accept && r.Header.Ret >= 0 {
			e.setSyscallParam(params.NewFD, params.I64(r.Header.Ret))
		}
		e.parseSocket(c)

	case unix.SYS_MMAP:
		e.setSyscallParam(params.MemBaseAddress, params.U64(c.U64()))
		e.setSyscallParam(params.MemRegionSize, params.U64(c.U64()))
		e.setSyscallParam(params.MemProtect, params.U32(c.U32()))
		e.setSyscallParam(params.MmapFlags, params.U64(uint64(c.U32())))
		e.setSyscallParam(params.FD, params.I64(int64(c.I32())))
		e.setSyscallParam(params.MmapOffset, params.U64(c.U64()))
		if path := c.Str(); path != "" {
			e.setSyscallParam(params.FilePath, params.Str(path))
		}

	case unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV:
		e.setSyscallParam(params.TargetProcessID, params.I64(int64(c.I32())))
		c.U32() // padding
		e.setSyscallParam(params.MemBaseAddress, params.U64(c.U64()))
		e.setSyscallParam(params.MemRegionSize, params.U64(c.U64()))
		e.setSyscallParam(params.MmapFlags, params.U64(c.U64()))

	case unix.SYS_KILL, unix.SYS_TKILL, unix.SYS_TGKILL:
		e.setSyscallParam(params.TargetProcessID, params.I64(int64(c.I32())))
		e.setSyscallParam(params.Signal, params.I32(c.I32()))

	case unix.SYS_PTRACE:
		e.setSyscallParam(params.PtraceRequest, params.I64(c.I64()))
		e.setSyscallParam(params.TargetProcessID, params.I64(int64(c.I32())))
		c.U32() // padding
		e.setSyscallParam(params.PtraceAddr, params.U64(c.U64()))
		e.setSyscallParam(params.PtraceData, params.U64(c.U64()))

	case unix.SYS_PRCTL:
		e.setSyscallParam(params.PrctlOption, params.I64(int64(c.I32())))
		c.U32() // padding
		e.setSyscallParam(params.PrctlArg2, params.U64(c.U64()))
		e.setSyscallParam(params.PrctlArg3, params.U64(c.U64()))
		e.setSyscallParam(params.PrctlArg4, params.U64(c.U64()))
		e.setSyscallParam(params.PrctlArg5, params.U64(c.U64()))
	}

	// tasks created by the kernel have no syscall to report
	if syscallID != 0 {
		e.Params.Set(params.SyscallIDIndex, params.U32(syscallID))
	}
}

// setSyscallParam sets a parameter that comes after the common ones.
func (e *Event) setSyscallParam(name string, v params.Value) {
	pars := e.Params[params.CommonLen:]
	pars.SetByName(name, v)
}

// parseSocket decodes the endpoints of a socket. The source is always the side
// that initiated the connection, which is the remote peer for accept.
func (e *Event) parseSocket(c *ebpf.Cursor) {
	family := c.U16()
	e.setSyscallParam(params.SockFamily, params.U16(family))

	var local, remote params.Value
	var lport, rport uint16
	switch family {
	case unix.AF_INET:
		local, lport = params.IPv4LE(c.U32()), c.U16()
		remote, rport = params.IPv4LE(c.U32()), c.U16()
	case unix.AF_INET6:
		local, lport = params.IPAddr(c.Bytes(16)), c.U16()
		remote, rport = params.IPAddr(c.Bytes(16)), c.U16()
	case unix.AF_UNIX:
		if path := c.Str(); path != "" {
			e.setSyscallParam(params.SockPath, params.Str(path))
		}
		return
	default:
		return
	}

	if e.Type == Accept {
		if e.Params.Value(params.RetvalIndex).Int64() < 0 {
			// there is no peer, and local belongs to the listener
			e.setSyscallParam(params.NetDIP, local)
			e.setSyscallParam(params.NetDport, params.U16(lport))
			return
		}
		local, remote, lport, rport = remote, local, rport, lport
	}
	if lport != 0 {
		// zero means the connection failed before the socket was bound
		e.setSyscallParam(params.NetSIP, local)
		e.setSyscallParam(params.NetSport, params.U16(lport))
	}
	e.setSyscallParam(params.NetDIP, remote)
	e.setSyscallParam(params.NetDport, params.U16(rport))
}

// joinPath resolves the path given to a syscall against the directory it is
// relative to. An empty path stays empty.
func joinPath(base, path string) string {
	switch {
	case path == "":
		return ""
	case path[0] == '/':
		return filepath.Clean(path)
	case base == "":
		// the directory is not known
		return path
	default:
		return filepath.Join(base, path)
	}
}
