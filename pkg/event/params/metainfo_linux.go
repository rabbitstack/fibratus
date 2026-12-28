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
	WireNone       WireFormat = iota // not in the buffer
	WireU16                          // unsigned 16-bit integer
	WireU32                          // unsigned 32-bit integer
	WireU64                          // unsigned 64-bit integer
	WireI32                          // signed 32-bit integer
	WireOptI32                       // signed 32-bit integer, negative if there is none
	WireID                           // user or group identifier, which stays the same if all bits are set
	WireString                       // NUL-terminated string, empty if there is none
	WirePath                         // NUL-terminated path, empty if there is none
	WireLinkTarget                   // NUL-terminated path, relative to the directory of the preceding path
	WireStrings                      // uint16 size prefix + NUL-terminated strings, joined by spaces
	WireFamily                       // uint16 address family, which determines the format of the IPs and ports
	WireIP                           // 4 or 16 bytes, absent if the family has no IPs
	WirePort                         // uint16 in host byte order, absent if the family has no IPs
	WireDNSAnswers                   // uint16 size prefix + records, each of which has a uint16 type and uint16 size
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

// The positions of the common parameters, which are the same in all events. What the
// probe reads from every event is worth addressing by position, because looking up the
// name takes longer the further back the parameter is.
const (
	ProcessIDIdx = iota
	ThreadIDIdx
	ProcessParentIDIdx
	ProcessNameIdx
	UIDIdx
	GIDIdx
	EUIDIdx
	EGIDIdx
	SUIDIdx
	SGIDIdx
	CapsIdx
	PGIDIdx
	SIDIdx
	StartBootTimeIdx
	TruncatedIdx
)

// CommonDescriptor represents the parameters shared by all events. They come from the
// header and the task context, which precede the event buffer.
var CommonDescriptor = []ParamInfo{
	ProcessIDIdx:       {Name: ProcessID, Type: PID, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Header.PID) }},
	ThreadIDIdx:        {Name: ThreadID, Type: TID, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Header.TID) }},
	ProcessParentIDIdx: {Name: ProcessParentID, Type: PID, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Header.PPID) }},
	ProcessNameIdx:     {Name: ProcessName, Type: String, FromRecord: func(rec *ebpf.EventRecord) Value { return Str(rec.Task.Comm()) }},
	UIDIdx:             {Name: UID, Type: Uint32, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Task.UID) }},
	GIDIdx:             {Name: GID, Type: Uint32, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Task.GID) }},
	EUIDIdx:            {Name: EUID, Type: Uint32, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Task.EUID) }},
	EGIDIdx:            {Name: EGID, Type: Uint32, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Task.EGID) }},
	SUIDIdx:            {Name: SUID, Type: Uint32, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Task.SUID) }},
	SGIDIdx:            {Name: SGID, Type: Uint32, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Task.SGID) }},
	CapsIdx:            {Name: Caps, Type: Uint64, FromRecord: func(rec *ebpf.EventRecord) Value { return U64(rec.Task.CapEffective) }, Format: FormatBits},
	PGIDIdx:            {Name: PGID, Type: Uint32, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Task.PGID) }},
	SIDIdx:             {Name: SID, Type: Uint32, FromRecord: func(rec *ebpf.EventRecord) Value { return U32(rec.Task.SID) }},
	StartBootTimeIdx:   {Name: StartBootTime, Type: Uint64, FromRecord: func(rec *ebpf.EventRecord) Value { return U64(rec.Task.StartBootTime) }},
	TruncatedIdx: {Name: Truncated, Type: Flags32, Flags: TruncatedFlags, FromRecord: func(rec *ebpf.EventRecord) Value {
		flags := rec.Header.Flags & (ebpf.FlagTruncated | ebpf.FlagUnreadable)
		if flags == 0 {
			return Value{}
		}
		return U32(uint32(flags))
	}},
}

// SyscallCommonDescriptor represents the parameters shared by all events that go by the
// number of a syscall. The kernel can also cause some of them on its own.
var SyscallCommonDescriptor = slices.Concat(
	CommonDescriptor,
	[]ParamInfo{
		{Name: SyscallID, Type: Uint32, FromRecord: func(rec *ebpf.EventRecord) Value {
			if rec.Header.Syscall == 0 {
				return Value{}
			}
			return U32(uint32(rec.Header.Syscall))
		}},
		{Name: Retval, Type: Int64, FromRecord: func(rec *ebpf.EventRecord) Value { return I64(rec.Header.Ret) }},
	},
)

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
		{Name: ExitStatus, Type: Status, FromRecord: func(rec *ebpf.EventRecord) Value { return I64(rec.Header.Ret) }, Format: formatWaitStatus},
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
		{Name: FileFlags, Type: Flags64, WireFormat: WireU64, Flags: OpenFlags, Format: FormatOpenFlags},
		{Name: FileMode, Type: Flags32, WireFormat: WireOptI32, Format: FormatFileMode},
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
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var RmdirDescriptor = UnlinkDescriptor

var MkdirDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: FilePath, Type: Path, WireFormat: WirePath},
		{Name: DirFD, Type: Enum, WireFormat: WireI32, Enum: DirFDs},
		{Name: FileMode, Type: Flags32, WireFormat: WireOptI32, Format: FormatFileMode},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// SymlinkDescriptor represents the parameters schema for the creation of a
// symbolic link. The path is the one of the link itself.
var SymlinkDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: FilePath, Type: Path, WireFormat: WirePath},
		{Name: LinkTarget, Type: Path, WireFormat: WireLinkTarget},
		{Name: DirFD, Type: Enum, WireFormat: WireI32, Enum: DirFDs},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var ChmodDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: FilePath, Type: Path, WireFormat: WirePath},
		{Name: FileMode, Type: Flags32, WireFormat: WireOptI32, Format: FormatFileMode},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var ChownDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: FilePath, Type: Path, WireFormat: WirePath},
		{Name: FileUID, Type: Int64, WireFormat: WireID},
		{Name: FileGID, Type: Int64, WireFormat: WireID},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var ChrootDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: FilePath, Type: Path, WireFormat: WirePath},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// MountDescriptor represents the parameters schema for mounts. The source and
// the type are absent if an existing mount is altered.
var MountDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: MountSource, Type: String, WireFormat: WireString},
		{Name: MountTarget, Type: Path, WireFormat: WirePath},
		{Name: MountType, Type: String, WireFormat: WireString},
		{Name: MountFlags, Type: Flags64, WireFormat: WireU64, Flags: MountBits},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// DupDescriptor represents the parameters schema for the duplication of a
// descriptor. The path tells what it refers to. If that is a connected socket,
// the source is the local endpoint.
var DupDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: FilePath, Type: Path, WireFormat: WirePath},
		{Name: FD, Type: Int64, WireFormat: WireOptI32},
		{Name: FileFlags, Type: Flags32, WireFormat: WireU32, Flags: OpenFlags, Optional: true},
		{Name: SockFamily, Type: Enum, WireFormat: WireFamily, Enum: SocketFamilies, Optional: true},
		{Name: NetDIP, Type: IP, WireFormat: WireIP, Optional: true},
		{Name: NetDport, Type: Port, WireFormat: WirePort, Optional: true},
		{Name: NetSIP, Type: IP, WireFormat: WireIP, Optional: true},
		{Name: NetSport, Type: Port, WireFormat: WirePort, Optional: true},
		{Name: NewFD, Type: Int64, FromRecord: newDescriptor},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// PipeDescriptor represents the parameters schema for the creation of a pipe. The path
// is the one its descriptors have in procfs. It is absent if there is no pipe.
var PipeDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: FilePath, Type: Path, WireFormat: WirePath},
		{Name: ReadFD, Type: Int64, WireFormat: WireOptI32},
		{Name: WriteFD, Type: Int64, WireFormat: WireOptI32},
		{Name: FileFlags, Type: Flags32, WireFormat: WireU32, Flags: OpenFlags, Optional: true},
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
		{Name: FD, Type: Int64, WireFormat: WireOptI32},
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
		{Name: FD, Type: Int64, WireFormat: WireOptI32},
		{Name: SockFlags, Type: Flags32, WireFormat: WireU32, Flags: SocketFlags, Optional: true},
		{Name: NewFD, Type: Int64, FromRecord: newDescriptor},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// BindDescriptor represents the parameters schema for the binding of a socket. The
// source is the local endpoint. If the kernel is asked to pick the port, it is the one
// that was picked.
var BindDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: SockFamily, Type: Enum, WireFormat: WireFamily, Enum: SocketFamilies},
		{Name: NetSIP, Type: IP, WireFormat: WireIP},
		{Name: NetSport, Type: Port, WireFormat: WirePort},
		{Name: SockPath, Type: Path, WireFormat: WireString},
		{Name: FD, Type: Int64, WireFormat: WireOptI32},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// DNSDescriptor represents the parameters schema for DNS lookups. The destination is the
// server. If it doesn't reply, there is no response code.
var DNSDescriptor = slices.Concat(
	CommonDescriptor,
	[]ParamInfo{
		{Name: DNSName, Type: String, WireFormat: WireString},
		{Name: DNSRR, Type: Enum, WireFormat: WireU16, Enum: DNSRecordTypes},
		{Name: SockFamily, Type: Enum, WireFormat: WireFamily, Enum: SocketFamilies},
		{Name: NetDIP, Type: IP, WireFormat: WireIP},
		{Name: NetDport, Type: Port, WireFormat: WirePort},
		{Name: NetSIP, Type: IP, WireFormat: WireIP},
		{Name: NetSport, Type: Port, WireFormat: WirePort},
		{Name: DNSRcode, Type: Enum, WireFormat: WireOptI32, Enum: DNSResponseCodes},
		{Name: DNSAnswers, Type: Slice, WireFormat: WireDNSAnswers},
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
		{Name: FD, Type: Int64, WireFormat: WireOptI32},
		{Name: MmapOffset, Type: Uint64, WireFormat: WireU64},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var MunmapDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: MemBaseAddress, Type: Address, WireFormat: WireU64},
		{Name: MemRegionSize, Type: Uint64, WireFormat: WireU64},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// MprotectDescriptor represents the parameters schema for changes of the memory
// protection. The path is absent if no file is mapped there, and the old protection if
// the kernel has rejected the arguments.
var MprotectDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: FilePath, Type: Path, WireFormat: WirePath},
		{Name: MemBaseAddress, Type: Address, WireFormat: WireU64},
		{Name: MemRegionSize, Type: Uint64, WireFormat: WireU64},
		{Name: MemProtect, Type: Flags32, WireFormat: WireU32, Flags: ProtectFlags},
		{Name: OldProtect, Type: Flags32, WireFormat: WireOptI32, Flags: ProtectFlags},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// MappingDescriptor represents the parameters schema for what a region of the memory holds
// from now on. The path is absent unless it is an executable file.
var MappingDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: FilePath, Type: Path, WireFormat: WirePath},
		{Name: MemBaseAddress, Type: Address, WireFormat: WireU64},
		{Name: MemRegionSize, Type: Uint64, WireFormat: WireU64},
		{Name: MemProtect, Type: Flags32, WireFormat: WireU32, Flags: ProtectFlags},
		{Name: MmapFlags, Type: Flags32, WireFormat: WireU32, Flags: MapFlags},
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
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// MemfdCreateDescriptor represents the parameters schema for the creation of an
// anonymous file that lives in memory.
var MemfdCreateDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: MemfdName, Type: String, WireFormat: WireString},
		{Name: MemfdFlags, Type: Flags32, WireFormat: WireU32, Flags: MemfdBits},
		{Name: FD, Type: Int64, FromRecord: newDescriptor},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// InitModuleDescriptor represents the parameters schema for the loading of a
// kernel module. The path is absent if the module comes from the memory of the
// process, and the name if the kernel has rejected the module.
var InitModuleDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: ModuleName, Type: String, WireFormat: WireString},
		{Name: ModuleParams, Type: String, WireFormat: WireString},
		{Name: FilePath, Type: Path, WireFormat: WirePath},
		{Name: ModuleFlags, Type: Flags32, WireFormat: WireU32, Flags: ModuleInitFlags, Optional: true},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var DeleteModuleDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: ModuleName, Type: String, WireFormat: WireString},
		{Name: ModuleFlags, Type: Flags32, WireFormat: WireU32, Flags: OpenFlags, Optional: true},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// BPFDescriptor represents the parameters schema for operations on eBPF objects. It
// depends on the command whether they are about a program, a map or something else. A
// link stands for the program it attaches.
var BPFDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: BPFCmd, Type: Enum, WireFormat: WireU32, Enum: BPFCommands},
		{Name: BPFProgType, Type: Enum, WireFormat: WireU32, Enum: BPFProgTypes, Optional: true},
		{Name: BPFProgName, Type: String, WireFormat: WireString},
		{Name: BPFMapType, Type: Enum, WireFormat: WireU32, Enum: BPFMapTypes, Optional: true},
		{Name: BPFMapName, Type: String, WireFormat: WireString},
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

var SetuidDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: NewUID, Type: Int64, WireFormat: WireID},
		{Name: NewEUID, Type: Int64, WireFormat: WireID},
		{Name: NewSUID, Type: Int64, WireFormat: WireID},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var SetgidDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: NewGID, Type: Int64, WireFormat: WireID},
		{Name: NewEGID, Type: Int64, WireFormat: WireID},
		{Name: NewSGID, Type: Int64, WireFormat: WireID},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

// SetsidDescriptor represents the parameters schema for the start of a session. The
// return value is its identifier.
var SetsidDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var CapsetDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: CapEffective, Type: Flags64, WireFormat: WireU64, Flags: Capabilities},
		{Name: CapPermitted, Type: Flags64, WireFormat: WireU64, Flags: Capabilities},
		{Name: CapInheritable, Type: Flags64, WireFormat: WireU64, Flags: Capabilities},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var SeccompDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: SeccompOperation, Type: Enum, WireFormat: WireU32, Enum: SeccompOperations},
		{Name: SeccompFlags, Type: Flags32, WireFormat: WireU32, Flags: SeccompFilterFlags, Optional: true},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var KeyctlDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: KeyctlOperation, Type: Enum, WireFormat: WireI32, Enum: KeyctlOperations},
		{Name: KeyctlArg2, Type: Uint64, WireFormat: WireU64},
		{Name: KeyctlArg3, Type: Uint64, WireFormat: WireU64},
		{Name: KeyctlArg4, Type: Uint64, WireFormat: WireU64},
		{Name: KeyctlArg5, Type: Uint64, WireFormat: WireU64},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)
