/*
 * Copyright 2019-2020 by Nedim Sabic Sabic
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

const (
	// OnlyState indicates the event produces internal state
	// and is never published to the event stream.
	OnlyState InfoFlags = 1 << 1

	// StateSnapshot indicates that the event is published once
	// at startup time and populates the internal state.
	StateSnapshot InfoFlags = 1 << 2

	// WaitStack indicates that the event awaits the stack walk
	// event that carries call stack return addresses.
	WaitStack InfoFlags = 1 << 3
)

var table = [MaxEvent]Info{
	CreateProcess:          {Name: "CreateProcess", Category: Process, Source: SystemLogger, Description: "Creates a new process and its primary thread", Flags: WaitStack, Params: params.CreateProcessDescriptor},
	TerminateProcess:       {Name: "TerminateProcess", Category: Process, Source: SystemLogger, Description: "Terminates the process and all of its threads", Params: params.TerminateProcessDescriptor},
	OpenProcess:            {Name: "OpenProcess", Category: Process, Source: SecurityTelemetryLogger, Description: "Opens the process handle", Params: params.OpenProcessDescriptor},
	ProcessRundown:         {Name: "ProcessRundown", Category: Process, Source: SecurityTelemetryLogger, Description: "Builds the snapshot state of running processes in the system.", Flags: OnlyState | StateSnapshot, Params: params.ProcessRundownDescriptor},
	CreateProcessInternal:  {Name: "CreateProcessInternal", Category: Process, Source: SystemLogger, Description: "Only purpose of this event is to enrich the process state with some extra attributes. Never published to the event stream", Flags: OnlyState, Params: params.CreateProcessInternalDescriptor},
	ProcessRundownInternal: {Name: "ProcessRundownInternal", Category: Process, Source: SecurityTelemetryLogger, Description: "Opens the process handle", Flags: OnlyState | StateSnapshot, Params: params.ProcessRundownInternalDescriptor},

	CreateThread:     {Name: "CreateThread", Category: Thread, Source: SystemLogger, Description: "Creates a thread to execute within the virtual address space of the calling process", Flags: WaitStack, Params: params.CreateThreadDescriptor},
	TerminateThread:  {Name: "TerminateThread", Category: Thread, Source: SystemLogger, Description: "Terminates a thread within the process", Flags: WaitStack, Params: params.TerminateThreadDescriptor},
	OpenThread:       {Name: "OpenThread", Category: Thread, Source: SecurityTelemetryLogger, Description: "Opens the thread handle", Params: params.OpenThreadDescriptor},
	SetThreadContext: {Name: "SetThreadContext", Category: Thread, Source: SecurityTelemetryLogger, Description: "Sets the thread context", Params: params.SetThreadContextDescriptor},
	StackWalk:        {Name: "StackWalk", Category: Thread, Source: SystemLogger, Description: "Delivers call stack return addresses. Never published to the event stream", Flags: OnlyState, Params: params.StackWalkDescriptor},
	ThreadRundown:    {Name: "ThreadRundown", Category: Thread, Source: SystemLogger, Description: "Builds the snapshot state of running threads in the system", Flags: OnlyState | StateSnapshot, Params: params.ThreadRundownDescriptor},

	UnloadModule:       {Name: "UnloadModule", Category: Module, Source: SystemLogger, Description: "Unloads the module from the address space of the calling process", Params: params.UnloadModuleDescriptor},
	LoadModule:         {Name: "LoadModule", Category: Module, Source: SystemLogger, Description: "Loads the module into the address space of the calling process", Flags: WaitStack, Params: params.LoadModuleDescriptor},
	ModuleRundown:      {Name: "ModuleRundown", Category: Module, Source: SystemLogger, Description: "Builds the snapshot of loaded modules in the system", Flags: OnlyState | StateSnapshot, Params: params.ModuleRundownDescriptor},
	LoadModuleInternal: {Name: "LoadModuleInternal", Category: Module, Source: SecurityTelemetryLogger, Description: "Only purpose is to populate the module state. Never published to the event stream", Flags: OnlyState, Params: params.LoadModuleInternalDescriptor},

	RegCreateKey:        {Name: "RegCreateKey", Category: Registry, Source: SystemLogger, Description: "Creates a registry key or opens it if the key already exists", Flags: WaitStack, Params: params.RegCreateKeyDescriptor},
	RegOpenKey:          {Name: "RegOpenKey", Category: Registry, Source: SystemLogger, Description: "Opens the registry key", Params: params.RegistryDescriptor},
	RegDeleteKey:        {Name: "RegDeleteKey", Category: Registry, Source: SystemLogger, Description: "Removes the registry key", Flags: WaitStack, Params: params.RegDeleteKeyDescriptor},
	RegQueryKey:         {Name: "RegQueryKey", Category: Registry, Source: SystemLogger, Description: "Enumerates subkeys of the parent key", Params: params.RegistryDescriptor},
	RegSetValue:         {Name: "RegSetValue", Category: Registry, Source: SystemLogger, Description: "Sets the data for the value of a registry key", Flags: WaitStack, Params: params.RegSetValueDescriptor},
	RegSetValueInternal: {Name: "RegSetValueInternal", Category: Registry, Source: SecurityTelemetryLogger, Description: "Closes the registry key", Flags: OnlyState, Params: params.RegSetValueInternalDescriptor},
	RegDeleteValue:      {Name: "RegDeleteValue", Category: Registry, Source: SystemLogger, Description: "Removes the registry value", Flags: WaitStack, Params: params.RegDeleteValueDescriptor},
	RegQueryValue:       {Name: "RegQueryValue", Category: Registry, Source: SystemLogger, Description: "Reads the data for the value of a registry key", Params: params.RegistryDescriptor},
	RegCloseKey:         {Name: "RegCloseKey", Category: Registry, Source: SystemLogger, Description: "Closes the registry key. Never published to the event stream", Flags: OnlyState, Params: params.RegistryDescriptor},
	RegCreateKCB:        {Name: "RegCreateKCB", Category: Registry, Source: SystemLogger, Description: "Create the Key Control Block. Never published to the event stream", Flags: OnlyState, Params: params.RegistryDescriptor},
	RegDeleteKCB:        {Name: "RegDeleteKCB", Category: Registry, Source: SystemLogger, Description: "Removes the Key Control Block. Never published to the event stream", Flags: OnlyState, Params: params.RegistryDescriptor},
	RegKCBRundown:       {Name: "RegKCBRundown", Category: Registry, Source: SystemLogger, Description: "Builds the snapshot of existing Key Control Block objects", Flags: OnlyState | StateSnapshot, Params: params.RegistryDescriptor},

	CreateFile:         {Name: "CreateFile", Category: File, Source: SystemLogger, Description: "Creates or opens a new file, directory, I/O device, pipe, console", Flags: WaitStack, Params: params.CreateFileDescriptor},
	CleanupFile:        {Name: "CleanupFile", Category: File, Source: SystemLogger, Description: "Closes the last handle to the file object. Never published to the event stream", Flags: OnlyState, Params: params.CleanupFileDescriptor},
	CloseFile:          {Name: "CloseFile", Category: File, Source: SystemLogger, Description: "Closes the file handle. Never published to the event stream", Flags: OnlyState, Params: params.CloseFileDescriptor},
	ReadFile:           {Name: "ReadFile", Category: File, Source: SystemLogger, Description: "Reads data from the file or I/O device", Params: params.ReadWriteFileDescriptor},
	WriteFile:          {Name: "WriteFile", Category: File, Source: SystemLogger, Description: "Writes data to the file or I/O device", Params: params.ReadWriteFileDescriptor},
	SetFileInformation: {Name: "SetFileInformation", Category: File, Source: SystemLogger, Description: "Sets the file meta information", Params: params.SetFileInformationDescriptor},
	DeleteFile:         {Name: "DeleteFile", Category: File, Source: SystemLogger, Description: "Removes the file from the file system", Flags: WaitStack, Params: params.DeleteFileDescriptor},
	RenameFile:         {Name: "RenameFile", Category: File, Source: SystemLogger, Description: "Changes the file name", Flags: WaitStack, Params: params.RenameFileDescriptor},
	EnumDirectory:      {Name: "EnumDirectory", Category: File, Source: SystemLogger, Description: "Enumerates a directory or dispatches a directory change notification to registered listeners", Params: params.EnumDirectoryDescriptor},
	FsControlFile:      {Name: "FsControlFile", Category: File, Source: SystemLogger, Description: "Sends the control code to the file system driver", Params: params.FsControlFileDescriptor},
	FileRundown:        {Name: "FileRundown", Category: File, Source: SystemLogger, Description: "Builds the snapshot of existing file objects", Flags: OnlyState | StateSnapshot, Params: params.FileRundownDescriptor},
	FileOpEnd:          {Name: "FileOpEnd", Category: File, Source: SystemLogger, Description: "Reports the I/O request packet status. Never published to the event stream", Flags: OnlyState, Params: params.FileOpEndDescriptor},

	Accept:     {Name: "Accept", Category: Network, Source: SystemLogger, Description: "Accepts the connection request from the socket queue", Params: params.NetworkDescriptor},
	Send:       {Name: "Send", Category: Network, Source: SystemLogger, Description: "Sends data over the wire", Params: params.NetworkDescriptor},
	Recv:       {Name: "Recv", Category: Network, Source: SystemLogger, Description: "Receives data from the socket", Params: params.NetworkDescriptor},
	Connect:    {Name: "Connect", Category: Network, Source: SystemLogger, Description: "Connects establishes a connection to the socket", Params: params.NetworkDescriptor},
	Disconnect: {Name: "Disconnect", Category: Network, Source: SystemLogger, Description: "Terminates data reception on the socket", Params: params.NetworkDescriptor},
	Reconnect:  {Name: "Reconnect", Category: Network, Source: SystemLogger, Description: "Reconnects to the socket", Params: params.NetworkDescriptor},
	Retransmit: {Name: "Retransmit", Category: Network, Source: SystemLogger, Description: "Retransmits unacknowledged TCP segments", Params: params.NetworkDescriptor},
	QueryDNS:   {Name: "QueryDns", Category: Network, Subcategory: DNS, Source: SecurityTelemetryLogger, Description: "Sends a DNS query to the name server", Params: params.QueryDNSDescriptor},
	ReplyDNS:   {Name: "ReplyDNS", Category: Network, Subcategory: DNS, Source: SecurityTelemetryLogger, Description: "Receives the response from the DNS server", Params: params.ReplyDNSDescriptor},

	MapViewOfSection:      {Name: "MapViewOfSection", Category: Memory, Source: SystemLogger, Description: "Maps a view of a file mapping into the address space of a calling process", Params: params.MapViewOfSectionDescriptor},
	UnmapViewOfSection:    {Name: "UnmapViewOfSection", Category: Memory, Source: SystemLogger, Description: "Unmaps a mapped view of a file from the calling process's address space", Params: params.UnmapViewOfSectionDescriptor},
	MapViewSectionRundown: {Name: "MapViewSectionRundown", Category: Memory, Source: SystemLogger, Description: "Builds the snapshot of existing memory section views", Flags: OnlyState | StateSnapshot, Params: params.MapViewSectionRundownDescriptor},
	VirtualAlloc:          {Name: "VirtualAlloc", Category: Memory, Source: SystemLogger, Description: "Reserves, commits, or changes the state of a region of memory within the process virtual address space", Flags: WaitStack, Params: params.VirtualAllocDescriptor},
	VirtualFree:           {Name: "VirtualFree", Category: Memory, Source: SystemLogger, Description: "Releases or decommits a region of memory within the process virtual address space", Params: params.VirtualFreeDescriptor},

	CreateSymbolicLinkObject: {Name: "CreateSymbolicLinkObject", Category: Object, Source: SecurityTelemetryLogger, Description: "Creates the symbolic link within the object manager directory", Params: params.CreateSymbolicLinkObjectDescriptor},

	CreateIoDevice:  {Name: "CreateIoDevice", Category: Device, Source: SecurityTelemetryLogger, Description: "Creates the I/O device object", Params: params.CreateIoDeviceDescriptor},
	DeviceIoControl: {Name: "DeviceIoControl", Category: Device, Source: SecurityTelemetryLogger, Description: "Sends the I/O control code to the device driver", Params: params.DeviceIoControlDescriptor},

	SetWinEventHook: {Name: "SetWinEventHook", Category: Hook, Source: SecurityTelemetryLogger, Description: "Installs the hook function for a range of window events", Params: params.SetWinEventHookDescriptor},
	SetWindowsHook:  {Name: "SetWindowsHook", Category: Hook, Source: SecurityTelemetryLogger, Description: "Installs the hook procedure that monitors keyboard, mouse, or window messages", Params: params.SetWindowsHookDescriptor},

	RegisterRawInputDevices: {Name: "RegisterRawInputDevices", Category: Input, Source: SecurityTelemetryLogger, Description: "Registers the device that supplies the raw input data", Params: params.RegisterRawInputDevicesDescriptor},
	GetAsyncKeyState:        {Name: "GetAsyncKeyState", Category: Input, Source: SecurityTelemetryLogger, Description: "Polls the state of the keyboard key", Params: params.GetAsyncKeyStateDescriptor},
}

// GetTypesInfo returns event types metadata excluding only-state events.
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
