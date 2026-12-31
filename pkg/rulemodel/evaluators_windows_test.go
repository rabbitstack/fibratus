//go:build !integration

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
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/fs"
	"github.com/rabbitstack/fibratus/pkg/pe"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/util/signature"
	"github.com/rabbitstack/fibratus/pkg/util/testutil"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// processEventType is the process event the shared tests use.
const processEventType = event.CreateProcess

func TestProcessFieldEvaluatorsWindows(t *testing.T) {
	parent := &pstypes.PS{
		Name:     "svchost.exe",
		Cmdline:  "C:\\Windows\\system32\\svchost.exe -k RPCSS",
		Username: "SYSTEM",
		Domain:   "NT AUTHORITY",
		SID:      "S-1-5-18",
		PID:      5042,
		Parent: &pstypes.PS{
			Name:     "services.exe",
			SID:      "S-1-5-8",
			PID:      2034,
			Username: "SYSTEM",
			Domain:   "NT AUTHORITY",
			Parent: &pstypes.PS{
				Name: "csrss.exe",
			},
		},
		IsProtected:         true,
		TokenIntegrityLevel: "SYSTEM",
		TokenElevationType:  "DEFAULT",
	}

	evt := &event.Event{
		Type: event.CreateProcess,
		Params: event.ParamsOf(
			event.NewParam(params.Cmdline, params.String, params.Str("C:\\Windows\\system32\\svchost.exe -k DcomLaunch -p -s LSM")),
			event.NewParam(params.ProcessName, params.String, params.Str("svchost.exe")),
			event.NewParam(params.ProcessID, params.PID, params.U32(uint32(1234))),
			event.NewParam(params.ProcessParentID, params.PID, params.U32(uint32(345))),
		),
		PID: 1234,
		PS: &pstypes.PS{
			Name:     "svchost.exe",
			Cmdline:  "C:\\Windows\\System32\\svchost.exe -k DcomLaunch -p -s LSM",
			Parent:   parent,
			PID:      1234,
			Ppid:     345,
			Username: "SYSTEM",
			Domain:   "NT AUTHORITY",
			SID:      "S-1-5-18",
			Modules: []pstypes.Module{
				{Name: "C:\\Windows\\System32\\kernel32.dll", Size: 12354, Checksum: 23123343, BaseAddress: va.Address(4294066175), DefaultBaseAddress: va.Address(4293993725)},
				{Name: "C:\\Windows\\System32\\user32.dll", Size: 212354, Checksum: 33123343, BaseAddress: va.Address(4277288959), DefaultBaseAddress: va.Address(4293993725)},
			},
			Threads: map[uint32]pstypes.Thread{
				3453: {Tid: 3453, StartAddress: va.Address(144229524944769), IOPrio: 2, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
				3455: {Tid: 3455, StartAddress: va.Address(140729524944768), IOPrio: 3, PagePrio: 5, KstackBase: va.Address(18446687035730165760), KstackLimit: va.Address(18446698035730165760), UstackLimit: va.Address(86376448), UstackBase: va.Address(46375352)},
			},
			Mmaps: []pstypes.Mmap{
				{Size: 34545, BaseAddress: va.Address(144229524944769), Protection: 4653056, File: "C:\\Windows\\System32\\ucrtbase.dll", Type: "IMAGE"},
				{Size: 4096, BaseAddress: va.Address(145229445447666), Protection: 12845056, Type: "PAGEFILE"},
			},
			IsPackaged:          true,
			TokenIntegrityLevel: "SYSTEM",
			IsTokenElevated:     true,
			TokenElevationType:  "DEFAULT",
		},
	}

	psnap := new(ps.SnapshotterMock)
	psnap.On("FindAndPut", uint32(1234)).Return(parent)

	runFieldTests(t, evt, []fieldTest{
		{`ps.domain = 'NT AUTHORITY'`, true},
		{`ps.sid = 'S-1-5-18'`, true},
		{`ps.parent.sid = 'S-1-5-18'`, true},
		{`ps.parent.domain = 'NT AUTHORITY'`, true},

		{`ps.is_wow64`, false},
		{`ps.is_packaged`, true},
		{`ps.is_protected`, false},
		{`ps.parent.is_wow64`, false},
		{`ps.parent.is_packaged`, false},
		{`ps.parent.is_protected`, true},
		{`ps.token.integrity_level = 'SYSTEM'`, true},
		{`ps.token.is_elevated = true`, true},
		{`ps.token.elevation_type = 'DEFAULT'`, true},
		{`ps.parent.token.integrity_level = 'SYSTEM'`, true},
		{`ps.parent.token.is_elevated = false`, true},
		{`ps.parent.token.elevation_type = 'DEFAULT'`, true},

		{`evt.name = 'CreateProcess' and ps.name contains 'svchost'`, true},

		{`ps.modules in ('C:\\Windows\\System32\\kernel32.dll')`, true},
		{`count(ps.modules, '*.dll') >= 2`, true},

		{`foreach(ps._ancestors, $proc, $proc.name in ('csrss.exe', 'services.exe', 'System') and ps.is_packaged, ps.is_packaged)`, true},
		{`foreach(ps._ancestors, $proc, $proc.sid = 'S-1-5-8')`, true},
		{`foreach(ps._ancestors, $proc, $proc.domain = 'NT AUTHORITY')`, true},
		{`foreach(ps._ancestors, $proc, $proc.token.integrity_level = 'SYSTEM' and $proc.token.is_elevated = false and $proc.token.elevation_type = 'DEFAULT')`, true},

		{`foreach(ps.modules, $mod, $mod imatches '?:\\*\\us?r32.dll')`, true},
		{`foreach(ps._modules, $mod, $mod.path imatches '?:\\Windows\\System32\\us?r32.dll')`, true},
		{`foreach(ps._modules, $mod, $mod.name imatches 'USER32.*')`, true},
		{`foreach(ps._modules, $mod, $mod.name imatches 'USER32.*' and $mod.size >= 212354)`, true},
		{`foreach(ps._modules, $mod, ($mod.name imatches 'USER32.*' and $mod.size >= 212354) or $mod.name imatches '*winhttp.dll')`, true},
		{`foreach(ps._modules, $mod, ($mod.name imatches 'winhttp.dll' and $mod.size >= 11212354) or $mod.name matches 'user32.dll')`, true},
		{`foreach(ps._modules, $mod, $mod.checksum = 23123343)`, true},
		{`foreach(ps._modules, $mod, $mod.address = 'fff23fff')`, true},

		{`foreach(ps._threads, $t, $t.start_address = '7ffe2557ff80')`, true},
		{`foreach(ps._threads, $t, $t.start_address = '7ffe2557ff80' or $t.user_stack_base = '2251760466')`, true},
		{`foreach(ps._threads, $t, $t.tid = 3453)`, true},
		{`foreach(ps._threads, $t, $t.kernel_stack_base = 'ffffcc1fcf800000' and $t.kernel_stack_limit = 'ffffd620f297b000')`, true},

		{`foreach(ps._mmaps, $mmap, $mmap.protection = 'RW')`, true},
		{`foreach(ps._mmaps, $mmap, $mmap.path = 'C:\\Windows\\System32\\ucrtbase.dll' and $mmap.type = 'IMAGE')`, true},
		{`foreach(ps._mmaps, $mmap, $mmap.address = '8415dd81bff2')`, true},
		{`foreach(ps._mmaps, $mmap, $mmap.size = 4096)`, true},
	}, WithProcessSnapshotter(psnap))

	openProcess := &event.Event{
		Type: event.OpenProcess,
		Params: event.ParamsOf(
			event.NewParam(params.DesiredAccess, params.Flags32, params.U32(uint32(0x1400)), params.WithFlags(params.PsAccessRightFlags)),
		),
		PID: 1023,
	}
	runFieldTests(t, openProcess, []fieldTest{
		{`ps.access.mask = '0x1400'`, true},
		{`ps.access.mask.names in ('QUERY_INFORMATION', 'QUERY_LIMITED_INFORMATION')`, true},
		{`ps.access.mask.names in ('ALL_ACCESS')`, false},
		{`thread.access.mask = ''`, true},
	})

	openThread := &event.Event{
		Type: event.OpenThread,
		Params: event.ParamsOf(
			event.NewParam(params.DesiredAccess, params.Flags32, params.U32(uint32(0x1fffff)), params.WithFlags(params.ThreadAccessRightFlags)),
		),
		PID: 1023,
	}
	runFieldTests(t, openThread, []fieldTest{
		{`thread.access.mask = '0x1fffff'`, true},
		{`thread.access.mask.names in ('ALL_ACCESS')`, true},
		{`ps.access.mask = ''`, true},
	})
}

func TestTargetProcessFieldEvaluators(t *testing.T) {
	target := &pstypes.PS{
		PID:                 716,
		Name:                "lsass.exe",
		Exe:                 `C:\Windows\System32\lsass.exe`,
		Cmdline:             `C:\Windows\System32\lsass.exe -k`,
		Args:                []string{"-k"},
		Username:            "SYSTEM",
		Domain:              "NT AUTHORITY",
		SID:                 "S-1-5-18",
		SessionID:           3,
		IsProtected:         true,
		TokenIntegrityLevel: "SYSTEM",
		IsTokenElevated:     true,
		StartTime:           time.Now(),
	}
	evt := testutil.MakeEvent(event.OpenProcess, testutil.WithPS(testutil.MakePS(1234, "evil.exe")),
		testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(716))))

	psnap := new(ps.SnapshotterMock)
	psnap.On("FindAndPut", uint32(716)).Return(target)
	psnap.On("FindAndPut", uint32(717)).Return((*pstypes.PS)(nil))

	runFieldTests(t, evt, []fieldTest{
		{`ps.target.pid = 716`, true},
		{`evt.pid != ps.target.pid`, true},
		{`ps.target.name = 'lsass.exe'`, true},
		{`ps.target.uuid = ` + strconv.FormatUint(target.UUID(), 10), true},
		{`ps.target.uuid != ps.uuid`, true},
		{`ps.target.exe imatches '?:\\Windows\\System32\\lsass.exe'`, true},
		{`ps.target.cmdline endswith '-k'`, true},
		{`ps.target.args in ('-k')`, true},
		{`ps.target.username = 'SYSTEM'`, true},
		{`ps.target.domain = 'NT AUTHORITY'`, true},
		{`ps.target.sid = 'S-1-5-18'`, true},
		{`ps.target.sessionid = 3`, true},
		{`ps.target.is_protected`, true},
		{`ps.target.token.integrity_level = 'SYSTEM'`, true},
		{`ps.target.token.is_elevated`, true},
	}, WithProcessSnapshotter(psnap))

	// the pid is known even if the state of the process isn't
	evt = testutil.MakeEvent(event.OpenProcess, testutil.WithPS(testutil.MakePS(1234, "evil.exe")),
		testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(717))))
	runFieldTests(t, evt, []fieldTest{
		{`ps.target.pid = 717`, true},
		{`ps.target.name = ''`, true},
		{`ps.target.uuid = 0`, true},
		{`ps.target.is_protected`, false},
	}, WithProcessSnapshotter(psnap))

	// the process that acts on itself needs no lookup, and neither does the
	// process creation, whose process id isn't a target
	self := new(ps.SnapshotterMock)
	runFieldTests(t, testutil.MakeEvent(event.VirtualAlloc, testutil.WithPS(target), testutil.WithParams(
		event.NewParam(params.ProcessID, params.PID, params.U32(716)))), []fieldTest{
		{`ps.target.name = 'lsass.exe'`, true},
	}, WithProcessSnapshotter(self))

	// the process id of the new process isn't a target
	runFieldTests(t, testutil.MakeEvent(event.CreateProcess, testutil.WithPS(target), testutil.WithParams(
		event.NewParam(params.ProcessID, params.PID, params.U32(716)))), []fieldTest{
		{`ps.target.pid = 0`, true},
		{`ps.target.name = ''`, true},
	}, WithProcessSnapshotter(self))
	self.AssertNotCalled(t, "FindAndPut", mock.Anything)
}

func TestTargetProcessIsResolvedOncePerEvent(t *testing.T) {
	psnap := new(ps.SnapshotterMock)
	psnap.On("FindAndPut", uint32(716)).Return(&pstypes.PS{Name: "lsass.exe", SID: "S-1-5-18"}).Once()

	runFieldTests(t, testutil.MakeEvent(event.OpenProcess, testutil.WithParams(
		event.NewParam(params.ProcessID, params.PID, params.U32(716)))), []fieldTest{
		{`ps.target.name = 'lsass.exe' and ps.target.sid = 'S-1-5-18'`, true},
	}, WithProcessSnapshotter(psnap))
	psnap.AssertExpectations(t)
}

// TestAncestorFields checks the fields of the ancestors, which only
// Windows serves.
func TestAncestorFieldEvaluators(t *testing.T) {
	evt := &event.Event{Type: processEventType, PID: 1234, PS: testProcess()}

	runFieldTests(t, evt, []fieldTest{
		{`ps.ancestor[0] = 'svchost'`, true},
		{`ps.ancestor[0] = 'csrss'`, false},
		{`ps.ancestor[1] = 'services'`, true},
		{`ps.ancestor[2] = 'csrss'`, true},
		{`ps.ancestor[3] = ''`, true},
		{`ps.ancestor intersects ('csrss', 'services', 'svchost')`, true},
		{`count(ps.ancestor, '*s*') = 3`, true},

		{`foreach(ps._ancestors, $proc, $proc.name in ('csrss', 'services', 'System'))`, true},
		{`foreach(ps._ancestors, $proc, $proc.name not in ('svchost', 'WmiPrvSE'))`, true},
		{`foreach(ps._ancestors, $proc, $proc.name endswith 'ices')`, true},
		{`foreach(ps._ancestors, $proc, $proc.pid in (2034, 343) and $proc.name = 'services')`, true},
		{`foreach(ps._ancestors, $proc, $proc.username = upper('system'))`, true},
		{`foreach(ps._ancestors, $proc, $proc.pid = 1)`, false},
	})
}

func TestProcessSliceFieldsResolvedOncePerEvent(t *testing.T) {
	var ancestors, modules int
	ancestorsResolve, modulesResolve := ancestorsResolver.Resolve, moduleNamesResolver.Resolve
	ancestorsResolver.Resolve = func(e *event.Event) []string { ancestors++; return ancestorsResolve(e) }
	moduleNamesResolver.Resolve = func(e *event.Event) []string { modules++; return modulesResolve(e) }
	defer func() {
		ancestorsResolver.Resolve, moduleNamesResolver.Resolve = ancestorsResolve, modulesResolve
	}()

	var preds []*eval.Predicate
	for _, expr := range []string{
		`ps.ancestor iin ('explorer.exe')`,
		`ps.ancestor[1] = 'explorer.exe'`,
		`ps.ancestor intersects ('cmd.exe', 'smss.exe')`,
		`ps.modules imatches ('?:\\Windows\\System32\\mod7.dll')`,
		`count(ps.modules, '*.dll') = 120`,
	} {
		p, err := eval.NewProgram("t", expr, eval.WithModel(New()))
		require.NoError(t, err, expr)
		preds = append(preds, p.GetPredicate())
	}

	evt := newProcessTreeEvent()
	for range 2 {
		ctx := eval.AcquireCtx()
		for _, p := range preds {
			assert.True(t, p.Eval(evt, ctx))
		}
		ctx.Release()
	}
	assert.Equal(t, 2, ancestors, "built once for each event")
	assert.Equal(t, 2, modules, "built once for each event")
}

func TestProcessSliceFieldsWithoutProcess(t *testing.T) {
	evt := &event.Event{Type: event.CreateProcess, PID: 1024}
	runFieldTests(t, evt, []fieldTest{
		{`ps.ancestor iin ('explorer.exe')`, false},
		{`ps.ancestor[0] = ''`, false},
		{`ps.ancestor[0] != 'explorer.exe'`, false},
		{`ps.modules iin ('ntdll.dll')`, false},
		{`count(ps.modules, '*.dll') = 0`, true},
	})
}

// newProcessTreeEvent builds the process creation event of the process with
// five ancestors and 120 modules, which is typical of a desktop application.
func newProcessTreeEvent() *event.Event {
	ps := &pstypes.PS{PID: 1024, Name: "zed.exe"}
	for i := range 120 {
		ps.Modules = append(ps.Modules, pstypes.Module{Name: fmt.Sprintf(`C:\Windows\System32\mod%d.dll`, i)})
	}
	cur := ps
	for _, name := range []string{"cmd.exe", "explorer.exe", "userinit.exe", "winlogon.exe", "smss.exe"} {
		cur.Parent = &pstypes.PS{Name: name}
		cur = cur.Parent
	}
	return &event.Event{Type: event.CreateProcess, PID: 1024, PS: ps}
}

func BenchmarkProcessSliceFields(b *testing.B) {
	exprs := []string{
		`ps.ancestor iin ('explorer.exe')`,
		`ps.ancestor imatches ('*\\winword.exe', '*\\excel.exe')`,
		`ps.ancestor intersects ('services.exe', 'svchost.exe')`,
		`ps.ancestor[1] = 'explorer.exe'`,
		`count(ps.modules, '?:\\*ntdll.dll') >= 2`,
		`ps.modules imatches ('?:\\Windows\\Microsoft.NET\\*')`,
		`ps.modules iin ('clr.dll', 'coreclr.dll', 'mscoree.dll', 'mscoreei.dll')`,
	}
	preds := make([]*eval.Predicate, len(exprs))
	for i, expr := range exprs {
		p, err := eval.NewProgram("bench", expr, eval.WithModel(New()))
		require.NoError(b, err, expr)
		preds[i] = p.GetPredicate()
	}
	evt := newProcessTreeEvent()

	b.ReportAllocs()
	for b.Loop() {
		ctx := eval.AcquireCtx()
		for _, p := range preds {
			p.Eval(evt, ctx)
		}
		ctx.Release()
	}
}

// syscallStub is the syscall stub the unbacked frames point to.
var syscallStub = []byte{
	0x4C, 0x8B, 0xD1, // mov r10, rcx
	0xB8, 0x55, 0x0, 0x0, 0x0, // mov eax, 55h
	0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01, // test byte ptr[7FFE0308h]
	0x0F, 0x05, // syscall
	0xC3, // ret
}

// newThreadEvent builds the thread creation event with the callstack.
// The second frame is unbacked and points to the given address.
func newThreadEvent(pid uint32, unbacked va.Address) *event.Event {
	evt := &event.Event{
		Type: event.CreateThread,
		Params: event.ParamsOf(
			event.NewParam(params.ProcessID, params.PID, params.U32(pid)),
			event.NewParam(params.ThreadID, params.TID, params.U32(uint32(3453))),
			event.NewParam(params.BasePrio, params.Uint8, params.U8(uint8(13))),
			event.NewParam(params.StartAddress, params.Address, params.U64(uint64(140729524944768))),
			event.NewParam(params.TEB, params.Address, params.U64(uint64(614994620416))),
			event.NewParam(params.IOPrio, params.Uint8, params.U8(uint8(2))),
			event.NewParam(params.KstackBase, params.Address, params.U64(uint64(18446677035730165760))),
			event.NewParam(params.KstackLimit, params.Address, params.U64(uint64(18446677035730137088))),
			event.NewParam(params.PagePrio, params.Uint8, params.U8(uint8(5))),
			event.NewParam(params.UstackBase, params.Address, params.U64(uint64(86376448))),
			event.NewParam(params.UstackLimit, params.Address, params.U64(uint64(86372352))),
			event.NewParam(params.StartAddressSymbol, params.String, params.Str("LoadModule")),
			event.NewParam(params.StartAddressModule, params.String, params.Str("C:\\Windows\\System32\\kernel32.dll")),
		),
		PID: pid,
		PS: &pstypes.PS{
			Name: "svchost.exe",
			Modules: []pstypes.Module{
				{Name: "C:\\Windows\\System32\\kernel32.dll", Size: 2312354, Checksum: 23123343, BaseAddress: va.Address(0x7ffb5c1d0396), DefaultBaseAddress: va.Address(0x7ffb5c1d0396)},
				{Name: "C:\\Windows\\System32\\user32.dll", Size: 32212354, Checksum: 33123343, BaseAddress: va.Address(0x7ffb313953b2), DefaultBaseAddress: va.Address(0x7ffb313953b2)},
				{Name: "C:\\Windows\\System32\\rpcrt4.dll", Size: 32212354, Checksum: 33123343, BaseAddress: va.Address(0x7ffb3138592e), DefaultBaseAddress: va.Address(0x7ffb3138592e)},
			},
		},
	}

	evt.Callstack.Init(9)
	evt.Callstack.PushFrame(callstack.Frame{PID: pid, Addr: 0x2638e59e0a5, Offset: 0, Symbol: "?", Module: "unbacked"})
	evt.Callstack.PushFrame(callstack.Frame{PID: pid, Addr: unbacked, Offset: 0, Symbol: "?", Module: "unbacked"})
	evt.Callstack.PushFrame(callstack.Frame{PID: pid, Addr: 0x7ffb313853b2, Offset: 0x10a, Symbol: "Java_java_lang_ProcessImpl_create", Module: "C:\\Program Files\\JetBrains\\GoLand 2021.2.3\\jbr\\bin\\java.dll"})
	evt.Callstack.PushFrame(callstack.Frame{PID: pid, Addr: 0x7ffb3138592e, ModuleAddress: 0x7ffb3138592e, Offset: 0x3a2, Symbol: "Java_java_lang_ProcessImpl_waitForTimeoutInterruptibly", Module: "C:\\Program Files\\JetBrains\\GoLand 2021.2.3\\jbr\\bin\\java.dll"})
	evt.Callstack.PushFrame(callstack.Frame{PID: pid, Addr: 0x7ffb5d8e61f4, Offset: 0x54, Symbol: "CreateProcessW", Module: "C:\\WINDOWS\\System32\\KERNEL32.DLL"})
	evt.Callstack.PushFrame(callstack.Frame{PID: pid, Addr: 0x7ffb5c1d0396, Offset: 0x66, Symbol: "CreateProcessW", Module: "C:\\WINDOWS\\System32\\KERNELBASE.dll"})
	evt.Callstack.PushFrame(callstack.Frame{PID: pid, Addr: 0xfffff8072ebc1f6f, Offset: 0x4ef, Symbol: "FltRequestFileInfoOnCreateCompletion", Module: "C:\\WINDOWS\\System32\\drivers\\FLTMGR.SYS"})
	evt.Callstack.PushFrame(callstack.Frame{PID: pid, Addr: 0xfffff8072eb8961b, Offset: 0x20cb, Symbol: "FltGetStreamContext", Module: "C:\\WINDOWS\\System32\\drivers\\FLTMGR.SYS"})
	evt.Callstack.PushFrame(callstack.Frame{PID: pid, Addr: 0xfffff8172eb8961b, Offset: 0x20cb, Symbol: "IofCallDriver", Module: "C:\\WINDOWS\\system32\\ntoskrnl.exe"})
	return evt
}

func TestThreadFieldEvaluators(t *testing.T) {
	key := signature.MakeKey("C:\\Windows\\System32\\kernel32.dll", 32212354, 33123343, 0)
	signature.GetSignatures().PutSignature(key, signature.TypeFileVerified, signature.LevelWindows)

	// the unbacked RWX region of the current process
	base, err := windows.VirtualAlloc(0, 1024, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_EXECUTE_READWRITE)
	require.NoError(t, err)
	defer func() {
		_ = windows.VirtualFree(base, 0, windows.MEM_RELEASE)
	}()
	require.NoError(t, windows.WriteProcessMemory(windows.CurrentProcess(), base, &syscallStub[0], uintptr(len(syscallStub)), nil))

	evt := newThreadEvent(windows.GetCurrentProcessId(), va.Address(base))

	runFieldTests(t, evt, []fieldTest{
		{`thread.ustack.base = '5260000'`, true},
		{`thread.ustack.limit = '525f000'`, true},
		{`thread.kstack.base = 'ffffc307810d6000'`, true},
		{`thread.kstack.limit = 'ffffc307810cf000'`, true},
		{`thread.start_address = '7ffe2557ff80'`, true},
		{`thread.teb_address = '8f30893000'`, true},
		{`thread.start_address.symbol = 'LoadModule'`, true},
		{`thread.start_address.module = 'C:\\Windows\\System32\\kernel32.dll'`, true},
		{`thread.callstack.summary = 'KERNELBASE.dll|KERNEL32.DLL|java.dll|unbacked'`, true},
		{`thread.callstack.kernel_summary = 'ntoskrnl.exe|FLTMGR.SYS'`, true},
		{`thread.callstack.detail icontains 'C:\\WINDOWS\\System32\\KERNELBASE.dll!CreateProcessW+0x66'`, true},
		{`thread.callstack.modules in ('C:\\WINDOWS\\System32\\KERNELBASE.dll', 'C:\\Program Files\\JetBrains\\GoLand 2021.2.3\\jbr\\bin\\java.dll')`, true},
		{`thread.callstack.modules[5] = 'C:\\WINDOWS\\System32\\KERNELBASE.dll'`, true},
		{`thread.callstack.modules[7] = 'C:\\WINDOWS\\System32\\drivers\\FLTMGR.SYS'`, true},
		{`thread.callstack.modules[10] = ''`, true},
		{`thread.callstack.symbols imatches ('KERNELBASE.dll!CreateProcess*', 'Java_java_lang_ProcessImpl_create')`, true},
		{`thread.callstack.symbols[2] = 'Java_java_lang_ProcessImpl_create'`, true},
		{`thread.callstack.symbols[10] = ''`, true},
		{`thread.callstack.protections in ('RWX')`, true},
		{`thread.callstack.allocation_sizes > 0`, false},
		{`length(thread.callstack.callsite_leading_assembly) > 0`, true},
		{`thread.callstack.callsite_trailing_assembly matches ('*mov r10, rcx|mov eax, 0x*|syscall*')`, true},
		{`thread.callstack.is_unbacked`, true},
		{`thread.callstack.addresses intersects ('7ffb5d8e61f4', 'fffff8072eb8961b')`, true},
		{`thread.callstack.final_user_module.name = 'java.dll'`, true},
		{`thread.callstack.final_user_module.path = 'C:\\Program Files\\JetBrains\\GoLand 2021.2.3\\jbr\\bin\\java.dll'`, true},
		{`thread.callstack.final_user_symbol.name = 'Java_java_lang_ProcessImpl_waitForTimeoutInterruptibly'`, true},
		{`thread.callstack.final_kernel_module.name = 'ntoskrnl.exe'`, true},
		{`thread.callstack.final_kernel_module.path = 'C:\\WINDOWS\\system32\\ntoskrnl.exe'`, true},
		{`thread.callstack.final_kernel_symbol.name = 'IofCallDriver'`, true},
		{`thread.callstack.final_user_module.signature.exists = true`, true},
		{`thread.callstack.final_user_module.signature.trusted = true`, true},
		{`thread.callstack.final_user_module.signature.issuer imatches '*Microsoft Corporation*'`, true},
		{`thread.callstack.final_user_module.signature.subject imatches '*Microsoft Windows*'`, true},

		{`foreach(thread._callstack, $frame, $frame.address = '2638e59e0a5' or $frame.address = '7ffb5c1d0396')`, true},
		{`foreach(thread._callstack, $frame, $frame.address = 'fffff8072ebc1f6f' or $frame.address = 'fffff8072eb8961b')`, true},
		{`foreach(thread._callstack, $frame, $frame.address = 'ffffffffff')`, false},
		{`foreach(thread._callstack, $frame, $frame.symbol imatches '?:\\Program Files\\*java.dll!Java_java_lang_ProcessImpl_create')`, true},
		{`foreach(thread._callstack, $frame, $frame.symbol imatches '*CreateProcessW')`, true},
		{`foreach(thread._callstack, $frame, $frame.module = 'C:\\Program Files\\JetBrains\\GoLand 2021.2.3\\jbr\\bin\\java.dll')`, true},
		{`foreach(thread._callstack, $frame, base($frame.module) = 'java.dll' and $frame.symbol imatches '*Java_java_lang_ProcessImpl_create')`, true},
		{`foreach(thread._callstack, $frame, $frame.offset = 266)`, true},
		{`foreach(thread._callstack, $frame, $frame.is_unbacked = true)`, true},
		{`ps.name = 'svchost.exe' and not foreach(thread._callstack, $frame, $frame.symbol imatches '*LoadLibrary')`, true},
		{`foreach(thread._callstack, $frame, $frame.allocation_size = 0)`, true},
		{`foreach(thread._callstack, $frame, $frame.protection = 'RWX')`, true},
		{`foreach(thread._callstack, $frame, $frame.callsite_trailing_assembly matches '*mov r10, rcx|mov eax, 0x*|syscall*' and $frame.module = 'unbacked')`, true},
		{`foreach(thread._callstack, $frame, $frame.module.signature.exists and $frame.module.signature.trusted)`, true},
		{`foreach(thread._callstack, $frame, $frame.module.signature.issuer imatches '*Microsoft Corporation*')`, true},
		{`foreach(thread._callstack, $frame, $frame.module.signature.subject imatches '*Microsoft Windows*')`, true},
	})
}

func TestFileFieldEvaluators(t *testing.T) {
	evt := &event.Event{
		Type:   event.CreateFile,
		Tid:    2484,
		PID:    859,
		Params: event.NewParams(event.CreateFile),
	}
	evt.SetParam(params.FileObject, params.U64(uint64(12456738026482168384)))
	evt.SetParam(params.FilePath, params.Str("C:\\Windows\\system32\\user32.dll"))
	evt.SetParam(params.FileType, params.U32(uint32(fs.Regular)))
	evt.SetParam(params.FileOperation, params.U32(1))
	evt.SetParam(params.FileShareMask, params.U32(uint32(1)))

	runFieldTests(t, evt, []fieldTest{
		{`file.name = 'user32.dll'`, true},
		{`file.path = 'C:\\Windows\\system32\\user32.dll'`, true},
		{`file.extension = '.dll'`, true},
		{`file.extension not contains '.exe'`, true},
		{`file.extension contains '.exe' or (file.extension contains '.dll' and file.name endswith 'user32.dll')`, true},
		{`file.extension = '.dll' or (file.extension contains '.exe' and file.name endswith 'kernel32.dll')`, true},
		{`file.extension not contains '.exe' and file.extension contains '.dll'`, true},
		{`file.extension not contains '.exe' and file.extension not contains '.com'`, true},
		{`file.extension not contains '.exe' and file.extension not contains '.com' and file.extension not in ('.vba', '.exe')`, true},
		{`file.extension not in ('.exe', '.com')`, true},
		{`file.extension not in ('.exe', '.dll')`, false},
		{`file.extension = '.dll' and not (file.extension contains '.com') and file.operation = 'OPEN'`, true},
		{`file.extension = '.dll' and not (file.extension contains '.dll' and file.type = 'File')`, false},
		{`file.extension = '.dll' and not (file.extension contains '.exe' and file.type = 'file') and not (file.type = 'directory')`, true},
		{`file.path not imatches 'C:\\Windows\\system32\\*.exe' and file.path not imatches '?:\\Windows\\System32\\svchost.exe'`, true},
		{`file.path matches 'C:\\*\\user32.dll'`, true},
		{`file.path not matches 'C:\\*.exe'`, true},
		{`file.path imatches 'C:\\*\\USER32.dll'`, true},
		{`file.path matches ('C:\\*\\user3?.dll', 'C:\\*\\user32.*')`, true},
		{`file.path contains ('C:\\Windows\\system32\\kernel32.dll', 'C:\\Windows\\system32\\user32.dll')`, true},
		{`file.path not matches ('C:\\*.exe', 'C:\\Windows\\*.com')`, true},
		{`file.path endswith ('.exe', 'kernel32.dll', 'user32.dll')`, true},
		{`file.path iendswith ('.EXE', 'KERNEL32.dll', 'user32.dll')`, true},
		{`file.path istartswith ('C:\\WINDOWS', 'KERNEL32.dll', 'user32.dll')`, true},
		{`file.path iin ('C:\\WINDOWS\\system32\\user32.dll')`, true},
		{`file.path fuzzy 'C:\\Windows\\system32\\ser3ll'`, true},
		{`file.path ifuzzy 'C:\\WINDOWS\\sYS\\ser3ll'`, true},
		{`file.path ifuzzy 'C:\\WINDOWS\\sYS\\32dll'`, true},
		{`file.path fuzzy ('C:\\Windows\\system32\\kernel', 'C:\\Windows\\system32\\ser3ll')`, true},
		{`file.path ifuzzynorm 'C:\\WINDOWS\\sÝS\\32dll'`, true},
		{`file.path.stem = 'C:\\Windows\\system32\\user32'`, true},
		{`file.share_mode = 'READ'`, true},
		{`base(file.path) = 'user32.dll'`, true},
		{`ext(base(file.path)) = '.dll'`, true},
		{`base(file.path, false) = 'user32'`, true},
		{`dir(file.path) = 'C:\\Windows\\system32'`, true},
		{`ext(file.path) = '.dll'`, true},
		{`ext(file.path, false) = 'dll'`, true},
		{`is_abs(file.path)`, true},
		{`is_abs(base(file.path))`, false},
		{`file.path iin glob('C:\\Windows\\System32\\*.dll')`, true},
		{`volume(file.path) = 'C:'`, true},
	})
}

func TestFileInfoFieldEvaluators(t *testing.T) {
	tests := []struct {
		expr    string
		evt     *event.Event
		matches bool
	}{
		{
			`file.info_class = 'Allocation'`,
			&event.Event{
				Type: event.SetFileInformation,
				Params: event.ParamsOf(
					event.NewParam(params.FileInfoClass, params.Enum, params.U32(fs.AllocationClass), params.WithEnum(fs.FileInfoClasses)),
				),
			},
			true,
		},
		{
			`file.info.allocation_size = 64500`,
			&event.Event{
				Type: event.SetFileInformation,
				Params: event.ParamsOf(
					event.NewParam(params.FileInfoClass, params.Enum, params.U32(fs.AllocationClass), params.WithEnum(fs.FileInfoClasses)),
					event.NewParam(params.FileExtraInfo, params.Uint64, params.U64(uint64(64500))),
				),
			},
			true,
		},
		{
			`file.info.eof_size = 64500`,
			&event.Event{
				Type: event.SetFileInformation,
				Params: event.ParamsOf(
					event.NewParam(params.FileInfoClass, params.Enum, params.U32(fs.EOFClass), params.WithEnum(fs.FileInfoClasses)),
					event.NewParam(params.FileExtraInfo, params.Uint64, params.U64(uint64(64500))),
				),
			},
			true,
		},
		{
			`file.info.eof_size = 64500`,
			&event.Event{
				Type: event.SetFileInformation,
				Params: event.ParamsOf(
					event.NewParam(params.FileInfoClass, params.Enum, params.U32(fs.DispositionClass), params.WithEnum(fs.FileInfoClasses)),
					event.NewParam(params.FileExtraInfo, params.Uint64, params.U64(uint64(1))),
				),
			},
			false,
		},
		{
			`file.info.is_disposition_delete_file = true`,
			&event.Event{
				Type: event.DeleteFile,
				Params: event.ParamsOf(
					event.NewParam(params.FileInfoClass, params.Enum, params.U32(fs.DispositionClass), params.WithEnum(fs.FileInfoClasses)),
					event.NewParam(params.FileExtraInfo, params.Uint64, params.U64(uint64(1))),
				),
			},
			true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			assert.Equal(t, tt.matches, evalExpr(t, tt.expr, tt.evt))
		})
	}
}

func TestFsctlFieldEvaluators(t *testing.T) {
	evt := &event.Event{Type: event.FsControlFile, Params: event.NewParams(event.FsControlFile)}
	evt.SetParam(params.IoControlCode, params.U32(0x900a4))
	evt.SetParam(params.IoControlName, params.U32(0x900a4))
	evt.SetParam(params.DeviceType, params.U32(0x9))
	evt.SetParam(params.IoControlAccess, params.U32(0))
	evt.SetParam(params.IoControlFunction, params.U32(41))
	evt.SetParam(params.IoControlMethod, params.U32(0))

	runFieldTests(t, evt, []fieldTest{
		{`file.fsctl.code = 589988`, true},
		{`file.fsctl.name = 'SET_REPARSE_POINT'`, true},
		{`file.fsctl.name in ('LOCK_VOLUME', 'DISMOUNT_VOLUME')`, false},
		{`file.fsctl.device_type = 'FILE_SYSTEM'`, true},
		{`file.fsctl.access = 'ANY'`, true},
		{`file.fsctl.function = 41`, true},
		{`file.fsctl.method = 'BUFFERED'`, true},
	})
}

func TestDeviceFieldEvaluators(t *testing.T) {
	t.Run("CreateIoDevice", func(t *testing.T) {
		evt := &event.Event{Type: event.CreateIoDevice, Params: event.NewParams(event.CreateIoDevice)}
		evt.SetParam(params.DeviceObject, params.U64(0xffff9d8c2a1b4060))
		evt.SetParam(params.DeviceType, params.U32(0x22))
		evt.SetParam(params.DeviceName, params.Str("\\Device\\Foo"))
		evt.SetParam(params.DeviceCharacteristics, params.U32(0x100))

		runFieldTests(t, evt, []fieldTest{
			{`device.object = 'ffff9d8c2a1b4060'`, true},
			{`device.type = 'UNKNOWN'`, true},
			{`device.name = '\\Device\\Foo'`, true},
			{`device.characteristics in ('DEVICE_SECURE_OPEN')`, true},
			{`device.characteristics in ('REMOTE_DEVICE')`, false},
			{`device.ioctl.code = 0`, true},
		})
	})

	t.Run("DeviceIoControl", func(t *testing.T) {
		evt := &event.Event{Type: event.DeviceIoControl, Params: event.NewParams(event.DeviceIoControl)}
		evt.SetParam(params.DeviceObject, params.U64(0xffff9d8c2a1b4060))
		evt.SetParam(params.DeviceName, params.Str("\\Device\\HarddiskVolume3"))
		evt.SetParam(params.IoControlCode, params.U32(0x53c038))
		evt.SetParam(params.IoControlName, params.U32(0x53c038))
		evt.SetParam(params.DeviceType, params.U32(0x53))
		evt.SetParam(params.IoControlAccess, params.U32(3))
		evt.SetParam(params.IoControlFunction, params.U32(14))
		evt.SetParam(params.IoControlMethod, params.U32(0))

		runFieldTests(t, evt, []fieldTest{
			{`device.object = 'ffff9d8c2a1b4060'`, true},
			{`device.name imatches '\\Device\\HarddiskVolume*'`, true},
			{`device.ioctl.code = 5488696`, true},
			{`device.ioctl.name = 'VOLSNAP_DELETE_SNAPSHOT'`, true},
			{`device.ioctl.access = 'READ|WRITE'`, true},
			{`device.ioctl.function = 14`, true},
			{`device.ioctl.method = 'BUFFERED'`, true},
		})
	})

	// the file system control events share the parameter names
	t.Run("FsControlFile", func(t *testing.T) {
		evt := &event.Event{Type: event.FsControlFile, Params: event.NewParams(event.FsControlFile)}
		evt.SetParam(params.IoControlCode, params.U32(0x900a4))
		evt.SetParam(params.DeviceType, params.U32(0x9))

		runFieldTests(t, evt, []fieldTest{
			{`device.ioctl.code = 0`, true},
			{`device.type = 'FILE_SYSTEM'`, false},
		})
	})
}

func TestEventFieldEvaluatorsWindows(t *testing.T) {
	evt := &event.Event{
		Type:   event.CreateFile,
		Tid:    2484,
		PID:    859,
		Flags:  event.IndirectSyscall,
		Params: event.NewParams(event.CreateFile),
	}
	evt.Params.Append(params.ProcessID, params.PID, params.U32(uint32(3434)))
	evt.SetParam(params.FileObject, params.U64(uint64(12456738026482168384)))
	evt.SetParam(params.FilePath, params.Str("\\Device\\HarddiskVolume2\\Windows\\system32\\user32.dll"))
	evt.SetParam(params.FileType, params.U32(uint32(fs.Regular)))
	evt.SetParam(params.FileOperation, params.U32(1))

	runFieldTests(t, evt, []fieldTest{
		{`evt.category = 'file'`, true},
		{`evt.nparams = 5`, true},
		{`evt.arg[file_path] = '\\Device\\HarddiskVolume2\\Windows\\system32\\user32.dll'`, true},
		{`evt.is_direct_syscall = false`, true},
		{`evt.is_indirect_syscall`, true},
		{`evt.desc contains 'Creates or opens a new file'`, true},

		{`concat(evt.name, evt.category, evt.nparams) = 'CreateFilefile5'`, true},
		{`concat(ltrim(evt.name, 'Create'), evt.category) = 'Filefile'`, true},
		{`lower(rtrim(evt.name, 'File')) = 'create'`, true},
		{`upper(rtrim(evt.name, 'File')) = 'CREATE'`, true},
		{`split(file.path, '\\') in ('windows', 'system32')`, true},
		{`length(file.path) = 51`, true},
		{`indexof(file.path, '\\') = 0`, true},
		{`indexof(file.path, '\\', 'last') = 40`, true},
		{`indexof(file.path, 'h2', 'any') = 22`, true},
		{`substr(file.path, indexof(file.path, '\\'), indexof(file.path, '\\Hard')) = '\\Device'`, true},
		{`substr(evt.desc, indexof(evt.desc, '\\'), indexof(evt.desc, 'NOT')) = 'Creates or opens a new file, directory, I/O device, pipe, console'`, true},
		{`entropy(file.path) > 120`, true},
		{`regex(file.path, '\\\\Device\\\\HarddiskVolume[2-9]+\\\\.*')`, true},
	})
}

func TestRawInputArgEvaluators(t *testing.T) {
	evt := &event.Event{
		Type:   event.RegisterRawInputDevices,
		Params: event.NewParams(event.RegisterRawInputDevices),
	}
	evt.SetParam(params.RawInputUsagePage, params.Str("GENERIC"))
	evt.SetParam(params.RawInputUsage, params.Str("KEYBOARD"))
	evt.SetParam(params.RawInputFlags, params.U32(0x100))

	runFieldTests(t, evt, []fieldTest{
		{`evt.arg[usage_page] = 'GENERIC' and evt.arg[usage] = 'KEYBOARD'`, true},
		{`evt.arg[usage] = 'MOUSE'`, false},
		{`evt.arg[flags] = 'INPUTSINK'`, true},
	})
}

func TestNetFieldEvaluators(t *testing.T) {
	evt := &event.Event{
		Type: event.Accept,
		Tid:  2484,
		PID:  859,
		PS:   &pstypes.PS{Name: "cmd.exe"},
		Params: event.ParamsOf(
			event.NewParam(params.NetDport, params.Uint16, params.U16(uint16(443))),
			event.NewParam(params.NetSport, params.Uint16, params.U16(uint16(43123))),
			event.NewParam(params.NetSIP, params.IPv4, params.IPAddr(net.ParseIP("127.0.0.1"))),
			event.NewParam(params.NetDIP, params.IPv4, params.IPAddr(net.ParseIP("216.58.201.174"))),
		),
	}

	runFieldTests(t, evt, []fieldTest{
		{`net.dip = 216.58.201.174`, true},
		{`net.dip != 216.58.201.174`, false},
		{`net.dip != 116.58.201.174`, true},
		{`net.dip startswith '216.58'`, true},
		{`net.dip endswith '.174'`, true},
		{`net.dport = 443`, true},
		{`net.sport = 43123`, true},
		{`net.dport in (123, 443)`, true},
		{`net.dip not in ('116.58.201.172', '16.58.201.176')`, true},
		{`net.dip not in (116.58.201.172, 16.58.201.176)`, true},
		{`ps.name = 'cmd.exe' and not cidr_contains(net.sip, '227.0.0.1/12', '8.2.3.0/4')`, true},
		{`ps.name = 'cmd.exe' and not ((net.sip in (222.1.1.1)) or (net.sip in (12.3.4.5)))`, true},
		{`cidr_contains(net.dip, '216.58.201.1/24') = true`, true},
		{`cidr_contains(net.dip, '226.58.201.1/24') = false`, true},
		{`cidr_contains(net.dip, '216.58.201.1/24', '216.58.201.10/24') = true and evt.pid = 859`, true},
		{`evt.name not in ('CreateProcess', 'Connect') and cidr_contains(net.dip, '216.58.201.1/24') = true`, true},
	})
}

func TestRegistryFieldEvaluators(t *testing.T) {
	evt := &event.Event{
		Type:   event.RegSetValue,
		Tid:    2484,
		PID:    859,
		Params: event.NewParams(event.RegSetValue),
	}
	evt.SetParam(params.RegPath, params.Str(`HKEY_LOCAL_MACHINE\SYSTEM\Setup\Pid`))
	evt.SetParam(params.RegData, params.U32(uint32(10234)))
	evt.SetParam(params.RegValue, params.Str("Pid"))
	evt.SetParam(params.RegValueType, params.U32(registry.DWORD))
	evt.SetParam(params.NTStatus, params.U32(0))
	evt.SetParam(params.RegKCB, params.U64(uint64(18446666033449935464)))

	runFieldTests(t, evt, []fieldTest{
		{`registry.status startswith ('key not', 'Succ')`, true},
		{`registry.path = 'HKEY_LOCAL_MACHINE\\SYSTEM\\Setup\\Pid'`, true},
		{`registry.key.name icontains ('Setup', 'setup')`, true},
		{`registry.value = 'Pid'`, true},
		{`registry.value.type in ('REG_DWORD', 'REG_QWORD')`, true},
		{`registry.data = '10234'`, true},
		{`md5(registry.path) = 'eab870b2a516206575d2ffa2b98d8af5'`, true},
	})
}

func moduleEvent(path string, base uint64, sigType, sigLevel uint32, dotnet bool) *event.Event {
	e := &event.Event{Type: event.LoadModule, Params: event.NewParams(event.LoadModule)}
	e.SetParam(params.ModulePath, params.Str(path))
	e.SetParam(params.ProcessID, params.U32(uint32(1023)))
	e.SetParam(params.ModuleCheckSum, params.U32(uint32(2323432)))
	e.SetParam(params.ModuleBase, params.U64(base))
	e.SetParam(params.ModuleSignatureType, params.U32(sigType))
	e.SetParam(params.ModuleSignatureLevel, params.U32(sigLevel))
	e.Params.Append(params.FileIsDotnet, params.Bool, params.Boolean(dotnet))
	return e
}

func TestModuleFieldEvaluators(t *testing.T) {
	kernel32 := filepath.Join(os.Getenv("windir"), "System32", "kernel32.dll")
	fs.GetMetadataStore().AddFile(kernel32, &fs.FileInfo{IsDLL: true})

	signed := moduleEvent(kernel32, 0x7ffb313833a3, 1, 4, false)
	signed.SetParam(params.ModuleSize, params.U64(uint64(0x72342)))
	signed.SetParam(params.ModuleTimeDateStamp, params.U32(uint32(12322567)))

	runFieldTests(t, signed, []fieldTest{
		{`module.signature.type = 'EMBEDDED'`, true},
		{`module.signature.level = 'AUTHENTICODE'`, true},
		{`module.signature.exists`, true},
		{`module.signature.trusted`, true},
		{`module.pid = 1023`, true},
		{`module.path endswith 'System32\\kernel32.dll'`, true},
		{`module.name = 'kernel32.dll'`, true},
		{`module.checksum = 2323432`, true},
		{`module.base = '7ffb313833a3'`, true},
		{`module.signature.issuer icontains 'Microsoft Windows'`, true},
		{`module.signature.subject icontains 'Microsoft Corporation'`, true},
		{`module.pe.is_dotnet`, false},
		{`module.path.stem endswith 'System32\\kernel32'`, true},
		{`module.is_dll`, true},
		{`dll.path.stem endswith 'System32\\kernel32'`, true},
		{`dll.signature.type = 'EMBEDDED'`, true},
		{`dll.signature.level = 'AUTHENTICODE'`, true},
		{`dll.signature.exists`, true},
		{`dll.signature.trusted`, true},
		{`dll.pid = 1023`, true},
		{`dll.path endswith 'System32\\kernel32.dll'`, true},
		{`dll.name = 'kernel32.dll'`, true},
		{`dll.base = '7ffb313833a3'`, true},
		{`dll.signature.issuer icontains 'Microsoft Windows'`, true},
		{`dll.signature.subject icontains 'Microsoft Corporation'`, true},
		{`dll.pe.is_dotnet`, false},
	})

	// the signature is verified once and cached
	sig := signature.GetSignatures().GetSignature(signature.MakeKey(kernel32, 0x72342, 2323432, 12322567))
	require.NotNil(t, sig)
	assert.Equal(t, strings.ToLower(kernel32), sig.Path)
	assert.True(t, sig.Exists())
	assert.True(t, sig.IsTrusted())
	assert.Equal(t, signature.TypeEmbedded, sig.Type())

	// the unchecked signature is verified on demand
	runFieldTests(t, moduleEvent(kernel32, 0x7ccb313833a3, 0, 0, false), []fieldTest{
		{`module.signature.type = 'NONE'`, true},
		{`module.signature.level = 'UNCHECKED'`, true},
		{`module.signature.exists`, true},
		{`module.signature.trusted`, true},
		{`module.name endswith 'kernel32.dll'`, true},
		{`module.base = '7ccb313833a3'`, true},
		{`module.signature.issuer icontains 'Microsoft Windows'`, true},
		{`module.signature.subject icontains 'Microsoft Corporation'`, true},
		{`dll.signature.type = 'NONE'`, true},
		{`dll.signature.exists`, true},
		{`dll.signature.trusted`, true},
		{`dll.base = '7ccb313833a3'`, true},
	})
	assert.NotNil(t, signature.GetSignatures().GetSignature(signature.MakeKey(kernel32, 0, 2323432, 0)))

	runFieldTests(t, moduleEvent("..\\pe\\_fixtures\\mscorlib.dll", 0xfff313833a3, 0, 0, true), []fieldTest{
		{`module.name endswith 'mscorlib.dll'`, true},
		{`module.pe.is_dotnet`, true},
		{`dll.name endswith 'mscorlib.dll'`, true},
		{`dll.pe.is_dotnet`, true},
	})
}

// The program that opens its own file exclusively can't hide what it was renamed from.
func TestPEFieldsOfLockedExecutable(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(os.Getenv("windir"), "System32", "PING.EXE"))
	require.NoError(t, err)
	exe := filepath.Join(t.TempDir(), "renamed.exe")
	require.NoError(t, os.WriteFile(exe, data, 0o600))
	cmd := exec.Command(exe)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED | windows.CREATE_NO_WINDOW}
	require.NoError(t, cmd.Start())
	defer cmd.Wait() //nolint:errcheck
	defer cmd.Process.Kill()
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(exe), windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	require.NoError(t, err)
	defer windows.CloseHandle(h)

	pid := uint32(cmd.Process.Pid)
	runFieldTests(t, &event.Event{Type: event.CreateProcess, PID: pid, PS: &pstypes.PS{PID: pid, Exe: exe}}, []fieldTest{
		{`ps.pe.file.name ~= 'ping.exe'`, true},
	})

	// the file can't have been read, so the name comes from the memory
	_, err = pe.ParseFile(exe)
	require.ErrorIs(t, err, windows.ERROR_SHARING_VIOLATION)
}

func TestPEFieldEvaluators(t *testing.T) {
	evt := &event.Event{
		Type: event.CreateProcess,
		PS: &pstypes.PS{
			Exe: filepath.Join(os.Getenv("windir"), "System32", "notepad.exe"),
			PE: &pe.PE{
				NumberOfSections: 2,
				NumberOfSymbols:  10,
				EntryPoint:       "20110",
				ImageBase:        "140000000",
				LinkTime:         time.Now(),
				Sections: []pe.Sec{
					{Name: ".text", Size: 132608, Entropy: 6.368381, Md5: "db23dce3911a42e987041d98abd4f7cd"},
					{Name: ".rdata", Size: 35840, Entropy: 5.996976, Md5: "ffa5c960b421ca9887e54966588e97e8"},
				},
				Symbols:          []string{"SelectObject", "GetTextFaceW", "EnumFontsW", "TextOutW", "GetProcessHeap"},
				Imports:          []string{"GDI32.dll", "USER32.dll", "msvcrt.dll", "api-ms-win-core-libraryloader-l1-2-0.dl"},
				VersionResources: map[string]string{"CompanyName": "Microsoft Corporation", "FileDescription": "Notepad", "FileVersion": "10.0.18362.693"},
			},
		},
	}

	runFieldTests(t, evt, []fieldTest{
		{`foreach(ps.pe._sections, $section, $section.entropy = 6.368381)`, true},
		{`foreach(ps.pe._sections, $section, $section.entropy > 4.45)`, true},
		{`foreach(ps.pe._sections, $section, $section.name = '.rdata' and $section.entropy < 9.45)`, true},
		{`foreach(ps.pe._sections, $section, $section.size = 132608)`, true},
		{`foreach(ps.pe._sections, $section, $section.md5 = 'ffa5c960b421ca9887e54966588e97e8')`, true},
		{`ps.pe.symbols in ('GetTextFaceW', 'GetProcessHeap')`, true},
		{`ps.pe.resources[FileDesc] = 'Notepad'`, true},
		{`ps.pe.resources[CompanyName] = 'Microsoft Corporation'`, true},
		{`ps.pe.resources in ('FileDescription:Notepad')`, true},
		{`ps.pe.nsymbols = 10 and ps.pe.nsections = 2`, true},
		{`ps.pe.nsections > 1`, true},
		{`ps.pe.address.base = '140000000' and ps.pe.address.entrypoint = '20110'`, true},
		{`ps.signature.exists`, true},
		{`ps.signature.trusted`, true},
		{`ps.signature.subject icontains 'microsoft'`, true},
		{`ps.signature.issuer icontains 'microsoft'`, true},
		{`length(ps.signature.serial) > 0`, true},
	})
}

// TestLazyPEFields checks the PE metadata is parsed from the process
// executable only when a field needs it.
func TestLazyPEFieldEvaluators(t *testing.T) {
	evt := &event.Event{
		Type: event.LoadModule,
		PS: &pstypes.PS{
			PID: 2312,
			Exe: filepath.Join(os.Getenv("windir"), "notepad.exe"),
		},
		Params: event.ParamsOf(
			event.NewParam(params.FileIsDLL, params.Bool, params.Boolean(true)),
			event.NewParam(params.FilePath, params.String, params.Str("C:\\Windows\\system32\\user32.dll")),
		),
	}

	tests := []fieldTest{
		{`foreach(ps.pe._sections, $s, $s.entropy > 1.23)`, true},
		{`ps.pe.symbols in ('GetTextFaceW', 'GetProcessHeap')`, true},
		{`pe.is_dll`, true},
		{`length(ps.pe.imphash) > 0`, true},
		{`ps.pe.is_dotnet`, false},
		{`ps.pe.resources[FileDesc] icontains 'Notepad'`, true},
		{`ps.pe.file.name ~= 'NOTEPAD.EXE'`, true},
		{`ps.pe.nsymbols > 10 and pe.nsections > 2`, true},
		{`ps.pe.nsections > 1`, true},
		{`length(ps.pe.anomalies) = 0`, true},
	}

	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			evt.PS.PE = nil
			assert.Equal(t, tt.matches, evalExpr(t, tt.expr, evt))
			assert.NotNil(t, evt.PS.PE)
		})
	}
}

// The PE is attached to the process, so what the rule sees must not depend on
// who has parsed it before.
func TestProcessPESatisfiesAllExpressions(t *testing.T) {
	enrich := func(config pe.Config) func(t *testing.T, exe string) *pe.PE {
		return func(t *testing.T, exe string) *pe.PE {
			config.Enabled = true
			p, err := pe.ParseProcessWithConfig(0, exe, config)
			require.NoError(t, err)
			return p
		}
	}
	attach := func(p *pe.PE) func(t *testing.T, exe string) *pe.PE {
		return func(*testing.T, string) *pe.PE { return p }
	}

	var tests = []struct {
		name    string
		pe      func(t *testing.T, exe string) *pe.PE
		exprs   []fieldTest
		parsed  int
		symbols bool
	}{
		{"no PE", attach(nil), []fieldTest{
			{`ps.pe.file.name ~= 'mscorlib.dll'`, true},
			{`ps.pe.is_dotnet`, true},
			{`foreach(ps.pe._sections, $s, $s.entropy > 1)`, true},
		}, 1, false},
		{"PE enrichment", enrich(pe.Config{ReadSymbols: true}), []fieldTest{
			{`ps.pe.is_dotnet`, true},
			{`ps.pe.file.name ~= 'mscorlib.dll'`, true},
			{`length(ps.pe.imphash) > 0`, true},
		}, 1, true},
		{"PE enrichment that reads what the rules need", enrich(pe.Config{ReadSymbols: true, ReadResources: true}), []fieldTest{
			{`ps.pe.symbols in ('_CorDllMain')`, true},
			{`ps.pe.file.name ~= 'mscorlib.dll'`, true},
		}, 0, true},
		{"PE of the capture", attach(&pe.PE{VersionResources: map[string]string{pe.OriginalFilename: "captured.exe"}}), []fieldTest{
			{`ps.pe.file.name = 'captured.exe'`, true},
			{`ps.pe.is_dotnet`, false},
		}, 0, false},
	}

	fixture, err := os.ReadFile(`..\pe\_fixtures\mscorlib.dll`)
	require.NoError(t, err)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var parsed int
			resolvers := DefaultResolvers()
			parse := resolvers.PE.Resolve
			resolvers.PE = eval.NewResolver("pe", func(k eval.PEKey) eval.PEResult {
				parsed++
				return parse(k)
			})
			model := New(WithResolvers(resolvers))

			progs := make([]*eval.Program, len(tt.exprs))
			for i, e := range tt.exprs {
				prog, err := eval.NewProgram(e.expr, e.expr, eval.WithModel(model))
				require.NoError(t, err)
				progs[i] = prog
			}

			// the parts requested for one case must not end up in the PE of another
			exe := filepath.Join(t.TempDir(), "mscorlib.dll")
			require.NoError(t, os.WriteFile(exe, fixture, 0o600))

			evt := &event.Event{Type: event.CreateProcess, PS: &pstypes.PS{PID: 2312, Exe: exe, PE: tt.pe(t, exe)}}
			for i, prog := range progs {
				ctx := eval.AcquireCtx()
				assert.Equal(t, tt.exprs[i].matches, prog.GetPredicate().Eval(evt, ctx), prog.ID)
				ctx.Release()
			}
			assert.Equal(t, tt.parsed, parsed)
			assert.Equal(t, tt.symbols, len(evt.PS.PE.Symbols) > 0)
		})
	}
}

// The processes started from the same file share the parsed PE, but the signature
// is verified for each of them.
func TestProcessesShareParsedPE(t *testing.T) {
	exe := filepath.Join(os.Getenv("windir"), "notepad.exe")
	newEvent := func(pid uint32) *event.Event {
		return &event.Event{Type: event.CreateProcess, PID: pid, PS: &pstypes.PS{PID: pid, Exe: exe}}
	}
	first, second := newEvent(2312), newEvent(2316)

	assert.True(t, evalExpr(t, `ps.pe.file.name ~= 'notepad.exe'`, first))
	assert.True(t, evalExpr(t, `ps.pe.file.name ~= 'notepad.exe'`, second))
	require.NotNil(t, first.PS.PE)
	assert.Same(t, first.PS.PE, second.PS.PE)

	assert.True(t, evalExpr(t, `ps.signature.exists`, first))
	assert.True(t, first.PS.PE.IsSignatureVerified())
	assert.False(t, second.PS.PE.IsSignatureVerified())
}

// The certificate of the signature the kernel has checked is parsed in the background,
// so it may not be there yet when the rule asks for it.
func TestCertificateFieldsOfPendingCertificate(t *testing.T) {
	const path = `C:\Windows\System32\shell32.dll`

	var tests = []struct {
		name  string
		exprs []string
	}{
		{"process", []string{`ps.signature.subject icontains 'microsoft'`}},
		{"process verified by another field", []string{`ps.signature.trusted`, `ps.signature.issuer icontains 'microsoft'`}},
		{"loaded module", []string{`dll.signature.subject icontains 'microsoft'`}},
		{"loaded module verified by another field", []string{`dll.signature.trusted`, `dll.signature.issuer icontains 'microsoft'`}},
		{"callstack module", []string{`thread.callstack.final_user_module.signature.subject icontains 'microsoft'`}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signature.GetSignatures().RemoveSignature(path)
			defer signature.GetSignatures().RemoveSignature(path)

			frame := testutil.UserFrame(path, "ShellExecuteW")
			evt := testutil.MakeEvent(event.LoadModule,
				testutil.WithPS(testutil.MakePS(2312, "shell32.dll", testutil.PSExe(path), testutil.PSFrameModule(frame, true))),
				testutil.WithParams(testutil.ModuleParams(path, true)...),
				testutil.WithCallstack(testutil.UserFrame(`C:\Windows\System32\ntdll.dll`, "NtMapViewOfSection"), frame),
			)
			mod := evt.PS.Modules[0]
			evt.PS.PE = &pe.PE{ImageSize: uint32(mod.Size), ImageChecksum: mod.Checksum, TimedateStamp: mod.TimedateStamp}

			for _, expr := range tt.exprs {
				assert.True(t, evalExpr(t, expr, evt), expr)
			}
		})
	}
}

func TestProcessSignatureOnModuleEvent(t *testing.T) {
	const exe, dll = `C:\Program Files\Vendor\vendor.exe`, `C:\ProgramData\Vendor\evil.dll`

	signatures := signature.GetSignatures()
	signatures.PutSignature(signature.MakeKey(exe, 0x1000, 1, 1), signature.TypeEmbedded, signature.LevelWindows)
	signatures.PutSignature(signature.MakeKey(dll, 0x2000, 2, 2), signature.TypeNone, signature.LevelUnsigned)
	defer signatures.RemoveSignature(exe)
	defer signatures.RemoveSignature(dll)

	evt := &event.Event{
		Type: event.LoadModule,
		PID:  2312,
		PS:   &pstypes.PS{PID: 2312, Exe: exe, PE: &pe.PE{ImageSize: 0x1000, ImageChecksum: 1, TimedateStamp: 1}},
		Params: event.ParamsOf(
			event.NewParam(params.ModulePath, params.Path, params.Str(dll)),
			event.NewParam(params.ModuleSize, params.Uint64, params.U64(0x2000)),
			event.NewParam(params.ModuleCheckSum, params.Uint32, params.U32(2)),
			event.NewParam(params.ModuleTimeDateStamp, params.Uint32, params.U32(2)),
		),
	}

	runFieldTests(t, evt, []fieldTest{
		{`ps.signature.trusted and dll.signature.trusted = false`, true},
		{`ps.signature.exists and dll.signature.exists = false`, true},
	})
}

func TestMemFieldEvaluators(t *testing.T) {
	evt := &event.Event{
		Type: event.VirtualAlloc,
		Params: event.ParamsOf(
			event.NewParam(params.MemRegionSize, params.Uint64, params.U64(uint64(8192))),
			event.NewParam(params.MemBaseAddress, params.Address, params.U64(uint64(1311246336000))),
			event.NewParam(params.MemAllocType, params.Flags32, params.U32(uint32(0x00001000|0x00002000)), params.WithFlags(params.MemAllocationFlags)),
			event.NewParam(params.ProcessID, params.Uint32, params.U32(uint32(345))),
			event.NewParam(params.MemProtect, params.Flags32, params.U32(uint32(0x40)), params.WithFlags(params.MemProtectionFlags)),
			event.NewParam(params.MemProtectMask, params.String, params.Str("RWX")),
			event.NewParam(params.MemPageType, params.Enum, params.U32(uint32(0x1000000)), params.WithEnum(params.MemPageTypes)),
		),
		PS: &pstypes.PS{Name: "svchost.exe"},
	}

	runFieldTests(t, evt, []fieldTest{
		{`mem.size = 8192`, true},
		{`mem.address = 1311246336000`, true},
		{`mem.type = 'IMAGE'`, true},
		{`mem.alloc = 'COMMIT|RESERVE'`, true},
		{`mem.protection = 'EXECUTE_READWRITE'`, true},
		{`mem.protection.mask = 'RWX'`, true},
	})
}

func TestDNSFieldEvaluators(t *testing.T) {
	evt := &event.Event{
		Type: event.ReplyDNS,
		Tid:  2484,
		PID:  859,
		PS:   &pstypes.PS{Name: "cmd.exe"},
		Params: event.ParamsOf(
			event.NewParam(params.DNSName, params.String, params.Str("r3.o.lencr.org")),
			event.NewParam(params.DNSRR, params.Enum, params.U32(uint32(0x0001)), params.WithEnum(params.DNSRecordTypes)),
			event.NewParam(params.DNSOpts, params.Flags64, params.U64(uint64(0x00006000)), params.WithFlags(params.DNSOptsFlags)),
			event.NewParam(params.DNSRcode, params.Enum, params.U32(uint32(0)), params.WithEnum(params.DNSResponseCodes)),
			event.NewParam(params.DNSAnswers, params.Slice, params.StrSlice([]string{"incoming.telemetry.mozilla.org", "a1887.dscq.akamai.net"})),
		),
	}

	runFieldTests(t, evt, []fieldTest{
		{`dns.name = 'r3.o.lencr.org'`, true},
		{`dns.rr = 'A'`, true},
		{`dns.options in ('ADDRCONFIG', 'DUAL_ADDR')`, true},
		{`dns.rcode = 'NOERROR'`, true},
		{`dns.answers in ('incoming.telemetry.mozilla.org')`, true},
	})
}

func TestCallstackSliceFieldEvaluators(t *testing.T) {
	for _, f := range []fields.Field{fields.ThreadCallstackModules, fields.ThreadCallstackSymbols} {
		ev, err := GetEvaluatorWithArg(f, "")
		require.NoError(t, err)
		assert.IsType(t, &eval.StringSliceEvaluator{}, ev, f)

		ev, err = GetEvaluatorWithArg(f, "3")
		require.NoError(t, err)
		assert.IsType(t, &eval.StringEvaluator{}, ev, f)
	}
}

func TestCallstackSliceFieldsResolvedOncePerEvent(t *testing.T) {
	var modules, symbols int
	modulesResolve, symbolsResolve := callstackModulesResolver.Resolve, callstackSymbolsResolver.Resolve
	callstackModulesResolver.Resolve = func(e *event.Event) []string { modules++; return modulesResolve(e) }
	callstackSymbolsResolver.Resolve = func(e *event.Event) []string { symbols++; return symbolsResolve(e) }
	defer func() {
		callstackModulesResolver.Resolve, callstackSymbolsResolver.Resolve = modulesResolve, symbolsResolve
	}()

	var preds []*eval.Predicate
	for _, expr := range []string{
		`thread.callstack.symbols imatches ('ntdll.dll!Function0')`,
		`thread.callstack.symbols iin ('xul.dll!Function2')`,
		`thread.callstack.modules imatches ('?:\\Program Files\\*')`,
		`thread.callstack.modules in ('C:\\Windows\\System32\\ntdll.dll')`,
	} {
		p, err := eval.NewProgram("t", expr, eval.WithModel(New()))
		require.NoError(t, err, expr)
		preds = append(preds, p.GetPredicate())
	}

	evt := newDeepStackEvent()
	for range 2 {
		ctx := eval.AcquireCtx()
		for _, p := range preds {
			assert.True(t, p.Eval(evt, ctx))
		}
		ctx.Release()
	}
	assert.Equal(t, 2, modules, "built once for each event")
	assert.Equal(t, 2, symbols, "built once for each event")
}

// newDeepStackEvent builds the process creation event with the 45 frames deep
// callstack, which is the typical depth of the stacks the rules inspect.
func newDeepStackEvent() *event.Event {
	mods := []string{`C:\Windows\System32\ntdll.dll`, `C:\Windows\System32\KernelBase.dll`, `C:\Program Files\Mozilla Firefox\xul.dll`}
	evt := &event.Event{Type: event.CreateProcess, PID: 1024, PS: &pstypes.PS{PID: 1024, Name: "firefox.exe"}}
	for i := range 45 {
		mod, sym := mods[i%len(mods)], fmt.Sprintf("Function%d", i)
		evt.Callstack.PushFrame(callstack.Frame{Addr: va.Address(0x7ffb5c1d0000 + i*0x10), Module: mod, Symbol: sym, QualifiedSymbol: callstack.QualifySymbol(mod, sym)})
	}
	return evt
}

// BenchmarkCallstackSliceFields evaluates the rules that read the callstack
// modules and symbols against the same event, the way the rule set does.
func BenchmarkCallstackSliceFields(b *testing.B) {
	exprs := []string{
		`thread.callstack.symbols imatches ('ntdll.dll!NtCreateUserProcess', 'KernelBase.dll!CreateProcessInternalW')`,
		`thread.callstack.symbols imatches ('*!MiniDumpWriteDump')`,
		`thread.callstack.symbols imatches ('*!NtWriteVirtualMemory')`,
		`thread.callstack.symbols imatches ('kernel32.dll!LoadLibrary*')`,
		`thread.callstack.symbols imatches ('*!RtlCreateUserThread', '*!NtQueueApcThread*')`,
		`thread.callstack.symbols imatches ('ws2_32.dll!*')`,
		`thread.callstack.symbols iin ('ntdll.dll!ZwSetContextThread')`,
		`thread.callstack.symbols imatches ('*!SetWindowsHookEx*')`,
		`thread.callstack.modules imatches ('?:\\Windows\\Microsoft.NET\\*')`,
		`thread.callstack.modules imatches ('?:\\Users\\*\\AppData\\*')`,
	}
	preds := make([]*eval.Predicate, len(exprs))
	for i, expr := range exprs {
		p, err := eval.NewProgram("bench", expr, eval.WithModel(New()))
		require.NoError(b, err, expr)
		preds[i] = p.GetPredicate()
	}
	evt := newDeepStackEvent()

	b.ReportAllocs()
	for b.Loop() {
		ctx := eval.AcquireCtx()
		for _, p := range preds {
			p.Eval(evt, ctx)
		}
		ctx.Release()
	}
}
