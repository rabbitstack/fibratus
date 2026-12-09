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
	"encoding/binary"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/sys/ebpf"
	"github.com/rabbitstack/fibratus/pkg/util/hostname"
	"golang.org/x/sys/unix"
)

// ParamDecoder turns eBPF records into event parameters. It also owns the
// conversion of the kernel clocks into wall-clock time. It is safe for
// concurrent use.
type ParamDecoder struct {
	// monoOffset is CLOCK_REALTIME - CLOCK_MONOTONIC, in nanoseconds.
	monoOffset atomic.Int64
	// bootOffset is CLOCK_REALTIME - CLOCK_BOOTTIME, in nanoseconds.
	bootOffset atomic.Int64
}

// NewParamDecoder creates a decoder synchronized with the system clocks.
func NewParamDecoder() *ParamDecoder {
	d := &ParamDecoder{}
	d.SyncClocks()
	return d
}

// SyncClocks samples the offsets between the kernel clocks and the wall clock.
// Call it periodically to follow clock adjustments and system suspension.
func (d *ParamDecoder) SyncClocks() {
	if off, ok := clockOffset(unix.CLOCK_MONOTONIC); ok {
		d.monoOffset.Store(off)
	}
	if off, ok := clockOffset(unix.CLOCK_BOOTTIME); ok {
		d.bootOffset.Store(off)
	}
}

func clockOffset(clock int32) (int64, bool) {
	var real, other unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_REALTIME, &real); err != nil {
		return 0, false
	}
	if err := unix.ClockGettime(clock, &other); err != nil {
		return 0, false
	}
	return real.Nano() - other.Nano(), true
}

// Timestamp converts a bpf_ktime_get_ns reading into wall-clock time. A zero
// reading yields the zero time.
func (d *ParamDecoder) Timestamp(ns uint64) time.Time {
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, int64(ns)+d.monoOffset.Load())
}

// StartTime converts a process start time measured from boot into wall-clock
// time. A zero reading yields the zero time.
func (d *ParamDecoder) StartTime(startBootTime uint64) time.Time {
	if startBootTime == 0 {
		return time.Time{}
	}
	return time.Unix(0, int64(startBootTime)+d.bootOffset.Load())
}

// Parse populates the event from the eBPF record. The event must be pristine,
// either freshly allocated or reset. Nothing in the event aliases the record,
// so the record can be reused as soon as the method returns.
func (e *Event) Parse(r *ebpf.EventRecord, d *ParamDecoder) error {
	typ := Type(r.Type)
	if r.Type >= uint32(MaxEvent) || typ == Unknown {
		return fmt.Errorf("unknown eBPF event type: %d", r.Type)
	}

	e.Type = typ
	e.PID = r.ProcessID()
	e.Tid = r.TID
	e.Host = hostname.Get()
	e.Timestamp = d.Timestamp(r.TimestampNs)
	e.Params = e.Params.Init(typ)

	comm := r.Comm()
	flags := r.Flags

	e.SetParam(params.ProcessID, params.U32(e.PID))
	e.SetParam(params.ThreadID, params.U32(e.Tid))
	e.SetParam(params.ProcessParentID, params.U32(r.PPID))
	e.SetParam(params.ProcessName, params.Str(comm))
	e.SetParam(params.UID, params.U32(r.UID))
	e.SetParam(params.GID, params.U32(r.GID))
	e.SetParam(params.SyscallID, params.U32(r.SyscallID))
	e.SetParam(params.Retval, params.I64(r.Retval))
	e.SetParam(params.StartBootTime, params.U64(r.StartBootTime))

	switch typ {
	case Execve:
		name := r.Filename()
		if name == "" {
			name = comm
		}
		e.SetParam(params.Exe, params.Str(name))
		e.SetParam(params.Cmdline, params.Str(name))
	case Exit:
		e.SetParam(params.ExitStatus, params.I64(r.Retval))
	case Clone:
		// Tasks created inside the kernel, such as io_uring workers, don't go
		// through a clone syscall and carry no flags. A thread must never be
		// mistaken for a process, since that would overwrite the process state.
		if r.Retval >= 0 && r.TID != e.PID {
			flags |= unix.CLONE_THREAD
		}
		e.SetParam(params.CloneFlags, params.U64(flags))
	case Openat:
		e.SetParam(params.DirFD, params.I64(int64(r.Arg0)))
		e.SetParam(params.FilePath, params.Str(r.Filename()))
		e.SetParam(params.FileFlags, params.U64(flags))
		e.SetParam(params.FileMode, params.U64(r.Arg1))
		if r.Retval >= 0 {
			e.SetParam(params.FD, params.I64(r.Retval))
		}
	case Unlink:
		e.SetParam(params.DirFD, params.I64(int64(r.Arg0)))
		e.SetParam(params.FilePath, params.Str(r.Filename()))
		e.SetParam(params.FileFlags, params.U64(flags))
	case Rename:
		e.SetParam(params.DirFD, params.I64(int64(r.Arg0)))
		e.SetParam(params.NewDirFD, params.I64(int64(r.Arg1)))
		e.SetParam(params.FilePath, params.Str(r.Filename()))
		e.SetParam(params.FileNewPath, params.Str(r.Aux()))
		e.SetParam(params.FileFlags, params.U64(flags))
	case Connect, Accept:
		e.parseSocket(r)
	case Mmap:
		var addr uint64
		if r.Retval >= 0 {
			addr = uint64(r.Retval)
		}
		e.SetParam(params.MemBaseAddress, params.U64(addr))
		e.SetParam(params.MemRegionSize, params.U64(r.Arg1))
		e.SetParam(params.MemProtect, params.U32(uint32(r.Arg2)))
		e.SetParam(params.MmapFlags, params.U64(flags))
		// the descriptor is a C int
		e.SetParam(params.FD, params.I64(int64(int32(r.Arg3))))
		e.SetParam(params.MmapOffset, params.U64(r.Arg0))
	case ProcessVMRead, ProcessVMWrite:
		e.SetParam(params.TargetProcessID, params.I64(int64(int32(r.Arg0))))
		e.SetParam(params.MemBaseAddress, params.U64(r.Arg2))
		e.SetParam(params.MemRegionSize, params.U64(r.Arg3))
		e.SetParam(params.MmapFlags, params.U64(flags))
	case Kill:
		e.SetParam(params.TargetProcessID, params.I64(int64(int32(r.Arg0))))
		e.SetParam(params.Signal, params.I32(int32(r.Arg1)))
	case Ptrace:
		e.SetParam(params.PtraceRequest, params.I64(int64(r.Arg0)))
		e.SetParam(params.TargetProcessID, params.I64(int64(int32(r.Arg1))))
		e.SetParam(params.PtraceAddr, params.U64(r.Arg2))
		e.SetParam(params.PtraceData, params.U64(r.Arg3))
	case Prctl:
		e.SetParam(params.PrctlOption, params.I64(int64(r.Arg0)))
	}

	if r.Truncated != 0 {
		e.SetParam(params.Truncated, params.U32(r.Truncated))
	}

	return nil
}

func (e *Event) parseSocket(r *ebpf.EventRecord) {
	e.SetParam(params.FD, params.I64(int64(int32(r.Arg0))))
	if e.Type == Accept && r.Retval >= 0 {
		e.SetParam(params.NewFD, params.I64(r.Retval))
	}
	if r.Flags != 0 {
		e.SetParam(params.SockFlags, params.U64(r.Flags))
	}

	family, ip, port, path := parseSockaddr(r.AuxBuf[:])
	e.SetParam(params.SockFamily, params.U16(family))
	if path != "" {
		e.SetParam(params.SockPath, params.Str(path))
		return
	}
	if ip == nil {
		return
	}
	if e.Type == Connect {
		e.SetParam(params.NetDIP, params.IPAddr(ip))
		e.SetParam(params.NetDport, params.U16(port))
		return
	}
	// for accept the address belongs to the remote peer
	e.SetParam(params.NetSIP, params.IPAddr(ip))
	e.SetParam(params.NetSport, params.U16(port))
}

// parseSockaddr decodes the raw sockaddr structure. Abstract UNIX socket
// names, which start with a NUL byte, are rendered with the conventional "@"
// prefix.
func parseSockaddr(b []byte) (family uint16, ip net.IP, port uint16, path string) {
	if len(b) < 2 {
		return 0, nil, 0, ""
	}
	family = binary.LittleEndian.Uint16(b[0:2])
	switch family {
	case unix.AF_INET:
		if len(b) >= 8 {
			port = binary.BigEndian.Uint16(b[2:4])
			ip = net.IPv4(b[4], b[5], b[6], b[7]).To4()
		}
	case unix.AF_INET6:
		if len(b) >= 24 {
			port = binary.BigEndian.Uint16(b[2:4])
			ip = net.IP(append([]byte(nil), b[8:24]...))
		}
	case unix.AF_UNIX:
		switch {
		case len(b) > 3 && b[2] == 0 && b[3] != 0:
			path = "@" + ebpf.CString(b[3:])
		case len(b) > 2:
			path = ebpf.CString(b[2:])
		}
	}
	return family, ip, port, path
}
