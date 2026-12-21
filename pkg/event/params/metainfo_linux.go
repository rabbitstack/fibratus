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
)

// ParamInfo describes the event parameter.
type ParamInfo struct {
	BaseParamInfo
	// Format renders the values that are neither a plain bitmask nor a plain
	// enumeration. It takes precedence over Flags and Enum.
	Format func(uint64) string
}

// Positions of the common parameters, which lead the schema of every event. The
// decoder relies on them to skip the lookup by name.
const (
	ProcessIDIndex = iota
	ThreadIDIndex
	ProcessParentIDIndex
	ProcessNameIndex
	UIDIndex
	GIDIndex
	EUIDIndex
	EGIDIndex
	SyscallIDIndex
	RetvalIndex
	StartBootTimeIndex
	TruncatedIndex
	CommonLen
)

// SyscallCommonDescriptor represents the common parameters descriptor. The order
// must match the positions above.
var SyscallCommonDescriptor = []ParamInfo{
	{Name: ProcessID, Type: PID},
	{Name: ThreadID, Type: TID},
	{Name: ProcessParentID, Type: PID},
	{Name: ProcessName, Type: String},
	{Name: UID, Type: Uint32},
	{Name: GID, Type: Uint32},
	{Name: EUID, Type: Uint32},
	{Name: EGID, Type: Uint32},
	{Name: SyscallID, Type: Uint32},
	{Name: Retval, Type: Int64},
	{Name: StartBootTime, Type: Uint64},
	{Name: Truncated, Type: Flags32, Flags: TruncatedFlags},
}

// Parameter schemas. Every event starts with the common parameters, followed
// by the parameters specific to the syscall.

var ExecveDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var ExitDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: ExitStatus, Type: Int64},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var CloneDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: CloneFlags, Type: Flags64, Flags: CloneBits, Format: formatCloneFlags},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var OpenatDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: DirFD, Type: Enum, Enum: DirFDs},
		{Name: FilePath, Type: Path},
		{Name: FileRawPath, Type: String},
		{Name: FileFlags, Type: Flags64, Flags: OpenFlags, Format: formatOpenFlags},
		{Name: FileMode, Type: Uint64, Format: formatFileMode},
		{Name: FD, Type: Int64},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var UnlinkDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: DirFD, Type: Enum, Enum: DirFDs},
		{Name: FilePath, Type: Path},
		{Name: FileRawPath, Type: String},
		{Name: FileFlags, Type: Flags64, Flags: UnlinkFlags},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var RenameDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: DirFD, Type: Enum, Enum: DirFDs},
		{Name: NewDirFD, Type: Enum, Enum: DirFDs},
		{Name: FilePath, Type: Path},
		{Name: FileRawPath, Type: String},
		{Name: FileNewPath, Type: Path},
		{Name: FileNewRawPath, Type: String},
		{Name: FileFlags, Type: Flags64, Flags: RenameFlags},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var SocketDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: FD, Type: Int64},
		{Name: NewFD, Type: Int64},
		{Name: SockFlags, Type: Flags64, Flags: SocketFlags},
		{Name: SockFamily, Type: Enum, Enum: SocketFamilies},
		{Name: SockPath, Type: Path},
		{Name: NetDIP, Type: IP},
		{Name: NetDport, Type: Port},
		{Name: NetSIP, Type: IP},
		{Name: NetSport, Type: Port},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var MmapDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: MemBaseAddress, Type: Address},
		{Name: MemRegionSize, Type: Uint64},
		{Name: MemProtect, Type: Flags32, Flags: ProtectFlags},
		{Name: MmapFlags, Type: Flags64, Flags: MapFlags},
		{Name: FD, Type: Int64},
		{Name: MmapOffset, Type: Uint64},
		{Name: FilePath, Type: Path},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var ProcessVMWriteDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: TargetProcessID, Type: Int64},
		{Name: MemBaseAddress, Type: Address},
		{Name: MemRegionSize, Type: Uint64},
		{Name: MmapFlags, Type: Uint64},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var ProcessVMReadDescriptor = ProcessVMWriteDescriptor

var KillDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: TargetProcessID, Type: Int64},
		{Name: Signal, Type: Enum, Enum: Signals},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var PtraceDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: PtraceRequest, Type: Enum, Enum: PtraceRequests},
		{Name: TargetProcessID, Type: Int64},
		{Name: PtraceAddr, Type: Address},
		{Name: PtraceData, Type: Uint64},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)

var PrctlDescriptor = slices.Concat(
	SyscallCommonDescriptor,
	[]ParamInfo{
		{Name: PrctlOption, Type: Enum, Enum: PrctlOptions},
		{Name: PrctlArg2, Type: Uint64},
		{Name: PrctlArg3, Type: Uint64},
		{Name: PrctlArg4, Type: Uint64},
		{Name: PrctlArg5, Type: Uint64},
		{Name: Exe, Type: Path},
		{Name: Cmdline, Type: String},
	},
)
