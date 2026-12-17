//go:build windows && integration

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

package rulemodel

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// TestThreadFieldEvaluatorsStompedModule spawns the process and overwrites the
// ntdll code, so the callstack frame lands in the private copy of the
// image page, as it does with module stomping.
func TestThreadFieldEvaluatorsStompedModule(t *testing.T) {
	var si windows.StartupInfo
	si.Flags = windows.STARTF_USESHOWWINDOW
	var pi windows.ProcessInformation

	// cmd.exe runs unelevated and stays alive long enough
	argv := windows.StringToUTF16Ptr(filepath.Join(os.Getenv("windir"), "System32", "cmd.exe") + " /c ping -n 30 127.0.0.1")
	require.NoError(t, windows.CreateProcess(nil, argv, nil, nil, false, windows.CREATE_NO_WINDOW, nil, nil, &si, &pi))
	defer func() {
		_ = windows.TerminateProcess(pi.Process, 0)
		_ = windows.CloseHandle(pi.Process)
		_ = windows.CloseHandle(pi.Thread)
	}()

	require.Eventually(t, func() bool { return sys.IsProcessRunning(pi.Process) }, 10*time.Second, 100*time.Millisecond)

	var ntdll uintptr
	require.Eventually(t, func() bool {
		ntdll = getNtdllAddress(pi.ProcessId)
		return ntdll != 0
	}, 15*time.Second, 250*time.Millisecond)

	var protect uint32
	require.NoError(t, windows.VirtualProtectEx(pi.Process, ntdll, uintptr(len(syscallStub)), windows.PAGE_EXECUTE_READWRITE, &protect))
	var n uintptr
	require.NoError(t, windows.WriteProcessMemory(pi.Process, ntdll, &syscallStub[0], uintptr(len(syscallStub)), &n))

	evt := newThreadEvent(pi.ProcessId, 0)
	evt.Callstack[0] = callstack.Frame{PID: pi.ProcessId, Addr: va.Address(ntdll), Offset: 0, Symbol: "?", Module: "C:\\Windows\\System32\\ntdll.dll"}

	runFieldTests(t, evt, []fieldTest{
		{`thread.callstack.allocation_sizes > 0`, true},
		{`foreach(thread._callstack, $frame, $frame.allocation_size > 2048 and $frame.protection = 'RWXC')`, true},
	})
}

// TestNetFieldEvaluatorsReverseDNS resolves the names of the addresses.
func TestNetFieldEvaluatorsReverseDNS(t *testing.T) {
	evt := &event.Event{
		Type: event.Send,
		Tid:  2484,
		PID:  859,
		PS:   &pstypes.PS{Name: "cmd.exe"},
		Params: event.ParamsOf(
			event.NewParam(params.NetDport, params.Uint16, params.U16(uint16(53))),
			event.NewParam(params.NetSport, params.Uint16, params.U16(uint16(43123))),
			event.NewParam(params.NetSIP, params.IPv4, params.IPAddr(net.ParseIP("127.0.0.1"))),
			event.NewParam(params.NetDIP, params.IPv4, params.IPAddr(net.ParseIP("8.8.8.8"))),
		),
	}

	runFieldTests(t, evt, []fieldTest{
		{`net.dip.names in ('dns.google.')`, true},
		{`length(net.sip.names) > 0`, true},
	})
}

// getNtdllAddress returns the base address of the second module of the
// process, which is always ntdll.
func getNtdllAddress(pid uint32) uintptr {
	var modules [1024]windows.Handle
	var needed uint32
	proc, err := windows.OpenProcess(windows.PROCESS_ALL_ACCESS, false, pid)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(proc)
	if err := windows.EnumProcessModules(proc, &modules[0], 1024, &needed); err != nil {
		return 0
	}
	var info windows.ModuleInfo
	if err := windows.GetModuleInformation(proc, modules[1], &info, uint32(unsafe.Sizeof(info))); err != nil {
		return 0
	}
	return info.BaseOfDll
}
