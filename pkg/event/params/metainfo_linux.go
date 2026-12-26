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
	"slices"

	"github.com/rabbitstack/fibratus/internal/ebpf"
)

// WireFormat describes how a param is laid out in the raw event buffer.
// The zero value means the param is not in the buffer. It is either built
// from the record header or appended in the post enrichment lifecycle.
type WireFormat uint8

const (
	WireNone    WireFormat = iota // not in the buffer
	WireU16                       // unsigned 16-bit integer
	WireU32                       // unsigned 32-bit integer
	WireU64                       // unsigned 64-bit integer
	WireI32                       // signed 32-bit integer
	WireFD                        // int32 file descriptor, negative if there is none
	WireString                    // NUL-terminated string, empty if there is none
	WirePath                      // NUL-terminated path, empty if there is none
	WireStrings                   // uint16 size prefix + NUL-terminated strings, joined by spaces
	WireFamily                    // uint16 address family, which determines the format of the IPs and ports
	WireIP                        // 4 or 16 bytes, absent if the family has no IPs
	WirePort                      // uint16 in host byte order, absent if the family has no IPs
)

// ParamInfo describes the event parameter.
type ParamInfo struct {
	BaseParamInfo

	WireFormat WireFormat // how to read it from the buffer

	// Optional designates the parameter that is left unset if its value is zero,
	// because zero stands for the absence of the value.
	Optional bool

	// FromRecord builds the parameter value by directly accessing the raw event
	// record. The null value leaves the parameter unset.
	FromRecord func(rec *ebpf.EventRecord) Value

	// Format renders the values that are neither a plain bitmask nor a plain
	// enumeration. It takes precedence over Flags and Enum.
	Format func(uint64) string
}

// Parameter schemas. Every event starts with the common parameters. They are
// followed by the parameters specific to the event, which are declared in the
// order the eBPF programs store them. The parameters that are appended from the
// process state are listed at the end.

// SyscallCommonDescriptor represents the parameters shared by all events. They
// come from the header and the task context, which precede the event buffer.
var SyscallCommonDescriptor = []ParamInfo{
	{Name: ProcessID, Type: PID, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Header.PID) }},
	{Name: ThreadID, Type: TID, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Header.TID) }},
	{Name: ProcessParentID, Type: PID, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Header.PPID) }},
	{Name: ProcessName, Type: String, FromRecord: func(rec *ebpf.EventRecord) Value { return Str(rec.Task.Comm()) }},
	{Name: UID, Type: Uint32, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Task.UID) }},
	{Name: GID, Type: Uint32, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Task.GID) }},
	{Name: EUID, Type: Uint32, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Task.EUID) }},
	{Name: EGID, Type: Uint32, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Task.EGID) }},
	{Name: SyscallID, Type: Uint32, FromRecord: func(rec *ebpf.EventRecord) Value {
		if rec.Header.Syscall == 0 {
			return Value{}
		}
		return U32(uint32(rec.Header.Syscall))
	}},
	{Name: Retval, Type: Int64, FromRecord: func(rec *ebpf.EventRecord) Value { return I64(rec.Header.Ret) }},
	{Name: StartBootTime, Type: Uint64, FromRecord: func(rec *ebpf.EventRecord) Value { return U64(rec.Task.StartBootTime) }},
	{Name: Truncated, Type: Flags32, Flags: TruncatedFlags, FromRecord: func(rec *ebpf.EventRecord) Value {
		flags := rec.Header.Flags & (ebpf.FlagTruncated | ebpf.FlagUnreadable)
		if flags == 0 {
			return Value{}
		}
		return U32(uint32(flags))
	}},
}

// newDescriptor is the return value of the syscalls that create a descriptor.
func newDescriptor(rec *ebpf.EventRecord) Value {
	if rec.Header.Ret < 0 {
		return Value{}
	}
	return I64(rec.Header.Ret)
}

// ExecveDescriptor represents the parameters schema for the execution of a
// program. If it succeeds, the parameters describe the new program. Otherwise,
// they contain the arguments of the syscall.
var ExecveDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: Exe, Type: Path, WireFormat: WirePath},
		{Name: Cmdline, Type: String, WireFormat: WireStrings},
	},
)

var ExitDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: ExitStatus, Type: Int64, FromRecord: func(rec *ebpf.EventRecord) Value { return I64(rec.Header.Ret) }},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// ExitThreadDescriptor represents the parameters schema for the end of a thread
// whose process stays alive.
var ExitThreadDescriptor = SyscallCommonDescriptor

var ChdirDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: FilePath, Type: Path, WireFormat: WirePath},
	},
)

// CloneDescriptor represents the parameters schema for the creation of processes
// and threads. If it succeeds, the common parameters describe the child.
var CloneDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: CloneFlags, Type: Flags64, WireFormat: WireU64, Flags: CloneBits, Format: formatCloneFlags},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var OpenatDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: FilePath, Type: Path, WireFormat: WirePath},
		{Name: DirFD, Type: Enum, WireFormat: WireI32, Enum: DirFDs},
		{Name: FileFlags, Type: Flags64, WireFormat: WireU64, Flags: OpenFlags, Format: formatOpenFlags},
		{Name: FileMode, Type: Uint32, WireFormat: WireU32, Format: formatFileMode},
		{Name: FD, Type: Int64, FromRecord: newDescriptor},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var UnlinkDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: FilePath, Type: Path, WireFormat: WirePath},
		{Name: DirFD, Type: Enum, WireFormat: WireI32, Enum: DirFDs},
		{Name: FileFlags, Type: Flags32, WireFormat: WireU32, Flags: UnlinkFlags},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var RenameDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: FilePath, Type: Path, WireFormat: WirePath},
		{Name: FileNewPath, Type: Path, WireFormat: WirePath},
		{Name: DirFD, Type: Enum, WireFormat: WireI32, Enum: DirFDs},
		{Name: NewDirFD, Type: Enum, WireFormat: WireI32, Enum: DirFDs},
		{Name: FileFlags, Type: Flags32, WireFormat: WireU32, Flags: RenameFlags},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// ConnectDescriptor represents the parameters schema for outbound connections.
// The source is the local endpoint. It is not known if the connection failed
// before the kernel has picked one.
var ConnectDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: SockFamily, Type: Enum, WireFormat: WireFamily, Enum: SocketFamilies},
		{Name: NetDIP, Type: IP, WireFormat: WireIP},
		{Name: NetDport, Type: Port, WireFormat: WirePort},
		{Name: NetSIP, Type: IP, WireFormat: WireIP, Optional: true},
		{Name: NetSport, Type: Port, WireFormat: WirePort, Optional: true},
		{Name: SockPath, Type: Path, WireFormat: WireString},
		{Name: FD, Type: Int64, WireFormat: WireFD},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// AcceptDescriptor represents the parameters schema for inbound connections. The
// source is the side that initiated the connection, which is the remote endpoint.
// There is none if no connection was accepted.
var AcceptDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: SockFamily, Type: Enum, WireFormat: WireFamily, Enum: SocketFamilies},
		{Name: NetDIP, Type: IP, WireFormat: WireIP},
		{Name: NetDport, Type: Port, WireFormat: WirePort},
		{Name: NetSIP, Type: IP, WireFormat: WireIP, Optional: true},
		{Name: NetSport, Type: Port, WireFormat: WirePort, Optional: true},
		{Name: SockPath, Type: Path, WireFormat: WireString},
		{Name: FD, Type: Int64, WireFormat: WireFD},
		{Name: SockFlags, Type: Flags32, WireFormat: WireU32, Flags: SocketFlags, Optional: true},
		{Name: NewFD, Type: Int64, FromRecord: newDescriptor},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// MmapDescriptor represents the parameters schema for memory mappings. The path
// and the descriptor are absent for anonymous mappings.
var MmapDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: FilePath, Type: Path, WireFormat: WirePath},
		{Name: MemBaseAddress, Type: Address, WireFormat: WireU64},
		{Name: MemRegionSize, Type: Uint64, WireFormat: WireU64},
		{Name: MemProtect, Type: Flags32, WireFormat: WireU32, Flags: ProtectFlags},
		{Name: MmapFlags, Type: Flags32, WireFormat: WireU32, Flags: MapFlags},
		{Name: FD, Type: Int64, WireFormat: WireFD},
		{Name: MmapOffset, Type: Uint64, WireFormat: WireU64},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// ProcessVMDescriptor represents the parameters schema for the access to the
// memory of another process. The address and the size stem from the first of the
// remote memory areas.
var ProcessVMDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: TargetProcessID, Type: Int64, WireFormat: WireI32},
		{Name: MemBaseAddress, Type: Address, WireFormat: WireU64},
		{Name: MemRegionSize, Type: Uint64, WireFormat: WireU64},
		{Name: MmapFlags, Type: Uint64, WireFormat: WireU64},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var KillDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: TargetProcessID, Type: Int64, WireFormat: WireI32},
		{Name: Signal, Type: Enum, WireFormat: WireI32, Enum: Signals},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var PtraceDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: PtraceRequest, Type: Enum, WireFormat: WireI32, Enum: PtraceRequests},
		{Name: TargetProcessID, Type: Int64, WireFormat: WireI32},
		{Name: PtraceAddr, Type: Address, WireFormat: WireU64},
		{Name: PtraceData, Type: Uint64, WireFormat: WireU64},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var PrctlDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: PrctlOption, Type: Enum, WireFormat: WireI32, Enum: PrctlOptions},
		{Name: PrctlArg2, Type: Uint64, WireFormat: WireU64},
		{Name: PrctlArg3, Type: Uint64, WireFormat: WireU64},
		{Name: PrctlArg4, Type: Uint64, WireFormat: WireU64},
		{Name: PrctlArg5, Type: Uint64, WireFormat: WireU64},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)
