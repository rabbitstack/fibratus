//go:build linux

/*
 * Copyright 2026 by Mostafa Moradian
 * https://www.fibratus.io
 * All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 *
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

package fields

import (
	"testing"

	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/stretchr/testify/require"
)

func TestFields(t *testing.T) {
	require.True(t, IsField(string(EvtName)))
	require.True(t, IsField(string(PsName)))
	require.True(t, IsField(string(PsParentExe)))
	require.True(t, IsField(string(PsUUID)))
	require.True(t, IsField(string(PsUID)))
	require.True(t, IsField(string(PsSessionID)))
	require.True(t, IsField(string(FilePath)))
	require.True(t, IsField(string(FilePathTarget)))
	require.True(t, IsField(string(NetDIP)))
	require.True(t, IsField(string(NetFamily)))
	require.True(t, IsField(string(DNSName)))
	require.True(t, IsField(string(MemBaseAddress)))
	require.True(t, IsField(string(MemMmapFlags)))
	require.True(t, IsField(string(ModuleName)))
	require.True(t, IsField(string(ThreadTID)))
	require.True(t, IsField(string(EvtRetval)))
	require.True(t, IsField(string(EvtSyscallID)))
	require.False(t, IsField("evt.truncated"))
	require.False(t, IsField("file.truncated"))
	require.Equal(t, params.String, EvtName.Type())
	require.Equal(t, params.String, PsName.Type())
	require.Equal(t, params.Uint32, EvtPID.Type())
	require.Equal(t, params.Uint32, EvtTID.Type())
	require.Equal(t, params.Uint64, PsPid.Type())
	require.Equal(t, params.Int64, EvtRetval.Type())
	require.Equal(t, params.IP, NetDIP.Type())
	require.Equal(t, params.Slice, MemProtection.Type())
	require.Equal(t, params.String, PsSignal.Type())
	require.Equal(t, params.Int64, PsLoginUID.Type())
	require.Equal(t, params.Int64, PsExeAge.Type())
	require.Equal(t, params.String, PsExeFSType.Type())
	require.Equal(t, params.Bool, PsIsExeMemfd.Type())
	require.Equal(t, params.IP, PsStdinIP.Type())
	require.Equal(t, params.String, MountTarget.Type())
	require.Equal(t, params.Int64, PsSetuidEUID.Type())
	require.Equal(t, params.Int64, FileUID.Type())
	require.Equal(t, params.Slice, PsCapsetEffective.Type())
	require.Equal(t, params.Slice, PsCapEffective.Type())
	require.Equal(t, params.Slice, MemProtectionOld.Type())
	require.Equal(t, params.String, BPFCmd.Type())
	require.Equal(t, params.Slice, ThreadCallstackModules.Type())
	require.Equal(t, params.Bool, ThreadCallstackIsUnbacked.Type())
}

func TestCallstackFields(t *testing.T) {
	for _, f := range []Field{ThreadCallstack, ThreadCallstackSummary, ThreadCallstackFinalUserSymbolName} {
		require.True(t, f.IsCallstackField(), f)
	}
	for _, f := range []Field{ThreadTID, ThreadPID, PsMmaps} {
		require.False(t, f.IsCallstackField(), f)
	}
	arg := fields[ThreadCallstackModules].Argument
	require.True(t, arg.Validate("12"))
	require.False(t, arg.Validate("libc.so.6"))
}

func TestExcludesWindowsOnlyFields(t *testing.T) {
	unavailable := []Field{
		PsSID, PsDomain, PsIsWOW64Field, PsPeNumSections,
		RegistryPath, PeEntrypoint, ImagePath, ModulePath, DllPath,
		DNSOptions, FileObject, FileOperation, FileIsDLL,
		MemPageType, MemAllocType, MemProtectionMask, ThreadTEB,
		EvtIsDirectSyscall, EvtIsIndirectSyscall,
		ThreadCallstackKernelSummary, ThreadCallstackAllocationSizes, ThreadCallstackFinalUserModuleSignatureTrusted,
	}
	for _, field := range unavailable {
		require.False(t, IsField(string(field)), "%s should be unavailable on Linux", field)
	}
}
