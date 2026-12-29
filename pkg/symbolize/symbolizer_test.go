/*
 * Copyright 2021-2022 by Nedim Sabic Sabic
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

package symbolize

import (
	"errors"
	"math/rand"
	"os"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/fs"
	"github.com/rabbitstack/fibratus/pkg/pe"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// MockResolver for unit testing
type MockResolver struct {
	mock.Mock
}

// Initialize method...
func (r *MockResolver) Initialize(proc windows.Handle, opts uint32) error {
	called := r.Called(proc, opts)
	return called.Error(0)
}

// GetModuleName method...
func (r *MockResolver) GetModuleName(proc windows.Handle, addr va.Address) string {
	called := r.Called(proc, addr)
	return called.String(0)
}

// GetSymbolNameAndOffset method...
func (r *MockResolver) GetSymbolNameAndOffset(proc windows.Handle, addr va.Address) (string, uint64) {
	called := r.Called(proc, addr)
	return called.String(0), uint64(called.Int(1))
}

// LoadModule method...
func (r *MockResolver) LoadModule(proc windows.Handle, module string, addr va.Address) error {
	called := r.Called(proc, module, addr)
	return called.Error(0)
}

// UnloadModule method...
func (r *MockResolver) UnloadModule(proc windows.Handle, addr va.Address) {
	r.Called(proc, addr)
}

// Cleanup method...
func (r *MockResolver) Cleanup(proc windows.Handle) {
	r.Called(proc)
}

func TestLoadKernelModuleSymbolTables(t *testing.T) {
	r := new(MockResolver)
	c := &config.Config{}
	c.SymbolizeKernelAddresses = true

	psnap := new(ps.SnapshotterMock)

	opts := uint32(sys.SymUndname | sys.SymCaseInsensitive | sys.SymAutoPublics)
	r.On("Initialize", windows.CurrentProcess(), opts).Return(nil)
	r.On("LoadModule", windows.CurrentProcess(), mock.Anything, mock.Anything).Return(nil)
	r.On("UnloadModule", mock.Anything, mock.Anything)

	s := NewSymbolizer(r, psnap, c)
	require.NotNil(t, s)
	defer s.Close()

	r.AssertNumberOfCalls(t, "Initialize", 1)
	r.AssertNumberOfCalls(t, "LoadModule", len(sys.EnumDevices()))
}

// assertQualified checks that the symbolizer has built the symbols of the frames.
// Otherwise, they are built every time the rules ask for them.
func assertQualified(t *testing.T, s callstack.Callstack) {
	t.Helper()
	for _, f := range s {
		assert.Equal(t, callstack.QualifySymbol(f.Module, f.Symbol), f.QualifiedSymbol)
	}
}

func TestProcessIsClosedIfSymbolsAreUnavailable(t *testing.T) {
	pid := uint32(os.Getpid())
	stack := event.NewParam(params.Callstack, params.Slice, params.Addresses([]va.Address{0x7ffb5c1d0396}))
	var tests = []struct {
		name string
		e    *event.Event
	}{
		{"event without process state", &event.Event{Type: event.CreateFile, PID: pid, Params: event.ParamsOf(stack)}},
		{"frame", &event.Event{Type: event.CreateFile, PID: pid, PS: &pstypes.PS{}, Params: event.ParamsOf(stack)}},
		{"thread start address", &event.Event{Type: event.CreateThread, PID: pid, PS: &pstypes.PS{}, Params: event.ParamsOf(
			event.NewParam(params.ProcessID, params.PID, params.U32(pid)),
			event.NewParam(params.StartAddress, params.Address, params.U64(0x7ffb5c1d0396)),
			event.NewParam(params.Callstack, params.Slice, params.Addresses(nil)),
		)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var procs []windows.Handle
			r := new(MockResolver)
			r.On("Initialize", mock.Anything, mock.Anything).Return(errors.New("unavailable")).Run(func(args mock.Arguments) {
				procs = append(procs, args.Get(0).(windows.Handle))
			})
			s := NewSymbolizer(r, new(ps.SnapshotterMock), &config.Config{})
			defer s.Close()

			require.NoError(t, s.HandleEvent(tt.e))
			require.NotEmpty(t, procs)
			for _, proc := range procs {
				_, err := windows.GetProcessId(proc)
				require.ErrorIs(t, err, windows.ERROR_INVALID_HANDLE)
			}
		})
	}
}

func TestProcessCallstackPeExports(t *testing.T) {
	r := new(MockResolver)
	c := &config.Config{}
	log.SetLevel(log.DebugLevel)

	psnap := new(ps.SnapshotterMock)

	r.On("UnloadModule", mock.Anything, mock.Anything)
	opts := uint32(sys.SymUndname | sys.SymCaseInsensitive | sys.SymAutoPublics | sys.SymOmapFindNearest | sys.SymDeferredLoads)
	r.On("Initialize", mock.Anything, opts).Return(nil)
	r.On("Cleanup", mock.Anything)

	r.On("GetModuleName", mock.Anything, mock.Anything).Return("?").Once()
	r.On("GetSymbolNameAndOffset", mock.Anything, mock.Anything).Return("?", 0).Once()
	r.On("GetSymbolNameAndOffset", mock.Anything, mock.Anything).Return("CreateProcessW", 0x54).Once()

	psnap.On("FindModule", mock.Anything).Return(false, nil).Once()

	s := NewSymbolizer(r, psnap, c)
	require.NotNil(t, s)
	defer s.Close()

	proc := &pstypes.PS{
		Name:      "notepad.exe",
		PID:       23234,
		Ppid:      2434,
		Exe:       `C:\Windows\notepad.exe`,
		Cmdline:   `C:\Windows\notepad.exe`,
		SID:       "S-1-1-18",
		Cwd:       `C:\Windows\`,
		SessionID: 1,
		Threads: map[uint32]pstypes.Thread{
			3453: {Tid: 3453, StartAddress: va.Address(140729524944768), IOPrio: 2, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
			3455: {Tid: 3455, StartAddress: va.Address(140729524944768), IOPrio: 3, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
		},
		Envs: map[string]string{"ProgramData": "C:\\ProgramData", "COMPUTRENAME": "archrabbit"},
		Modules: []pstypes.Module{
			{Name: "C:\\Windows\\System32\\ntdll.dll", Size: 32358, Checksum: 23123343, BaseAddress: va.Address(0x7ffb313833a3), DefaultBaseAddress: va.Address(0x7ffb313833a3)},
			{Name: "C:\\Windows\\System32\\kernel32.dll", Size: 12354, Checksum: 23123343, BaseAddress: va.Address(0x7ffb5c1d0126), DefaultBaseAddress: va.Address(0x7ffb5c1d0126)},
			{Name: "C:\\Windows\\System32\\user32.dll", Size: 212354, Checksum: 33123343, BaseAddress: va.Address(0x7ffb5d8e11c4), DefaultBaseAddress: va.Address(0x7ffb5d8e11c4)},
		},
	}

	e := &event.Event{
		Type:      event.CreateFile,
		Tid:       2484,
		PID:       uint32(os.Getpid()),
		CPU:       1,
		Num:       2,
		Timestamp: time.Now().UnixNano(),
		Params: event.ParamsOf(
			event.NewParam(params.FileObject, params.Uint64, params.U64(uint64(12456738026482168384))),
			event.NewParam(params.FilePath, params.String, params.Str("C:\\Windows\\system32\\mimi.dll")),
			event.NewParam(params.FileType, params.String, params.Str("file")),
			event.NewParam(params.FileOperation, params.Enum, params.U32(uint32(2)), params.WithEnum(fs.FileCreateDispositions)),
			event.NewParam(params.Callstack, params.Slice, params.Addresses([]va.Address{0x7ffb5c1d0396, 0x7ffb5d8e61f4, 0x7ffb3138592e, 0x7ffb313853b2, 0x2638e59e0a5})),
		),
		PS: proc,
	}

	parsePeFile = func(name string, option ...pe.Option) (*pe.PE, error) {
		exports := map[uint32]string{
			8192:  "RtlSetSearchPathMode",
			9344:  "RtlCreateQueryDebugBuffer",
			20352: "LoadKeyboardLayoutW",
		}
		px := &pe.PE{
			Exports: exports,
		}
		return px, nil
	}

	err := s.HandleEvent(e)
	require.NoError(t, err)

	assert.Len(t, e.Callstack, 5)
	assert.Len(t, e.Callstack.Symbols(), 5)
	assert.Len(t, e.Callstack.Modules(), 5)
	assertQualified(t, e.Callstack)

	assert.Equal(t, "unbacked!?", e.Callstack.Symbols()[0])
	assert.Equal(t, "ntdll.dll!RtlSetSearchPathMode", e.Callstack.Symbols()[1])
	assert.Equal(t, "ntdll.dll!RtlCreateQueryDebugBuffer", e.Callstack.Symbols()[2])
	assert.Equal(t, "user32.dll!LoadKeyboardLayoutW", e.Callstack.Symbols()[3])
	assert.Equal(t, "kernel32.dll!?", e.Callstack.Symbols()[4]) // unexported symbol

	assert.Equal(t, "kernel32.dll|user32.dll|ntdll.dll|unbacked", e.Callstack.Summary(callstack.UserSummary))
	assert.True(t, e.Callstack.ContainsUnbacked())

	// check internal state
	assert.Len(t, s.mods, 1)
	assert.Len(t, s.mods[e.PID], 3)

	// should have populated the symbols cache
	assert.Len(t, s.symbols, 1)
	assert.Equal(t, syminfo{module: "unbacked", symbol: "?", qualified: "unbacked!?"}, s.symbols[e.PID][0x2638e59e0a5])

	// the frames of the next event come from the cache
	hits := symCacheHits.Value()
	next := e.Clone()
	next.Params = event.ParamsOf(
		event.NewParam(params.Callstack, params.Slice, params.Addresses([]va.Address{0x7ffb5c1d0396, 0x7ffb5d8e61f4, 0x2638e59e0a5})),
	)
	require.NoError(t, s.HandleEvent(next))
	assert.Equal(t, int64(3), symCacheHits.Value()-hits)
	assert.Equal(t, []string{"unbacked!?", "user32.dll!LoadKeyboardLayoutW", "kernel32.dll!?"}, next.Callstack.Symbols())
	assertQualified(t, next.Callstack)

	e3 := &event.Event{
		Type:      event.UnloadModule,
		Tid:       2484,
		PID:       uint32(os.Getpid()),
		CPU:       1,
		Num:       2,
		Timestamp: time.Now().UnixNano(),
		Params: event.ParamsOf(
			event.NewParam(params.ModuleBase, params.Address, params.U64(uint64(0x7ffb5d8e11c4))),
			event.NewParam(params.FilePath, params.String, params.Str(`C:\Windows\System32\user32.dll`)),
		),
		PS: proc,
	}

	// dll is unloaded, the number of modules should decrement
	err = s.HandleEvent(e3)
	require.NoError(t, err)
	assert.Len(t, s.mods[e.PID], 2)
}

func TestUnloadModulePrunesSymbols(t *testing.T) {
	const pid, child = uint32(3412), uint32(9012)
	const base, size = va.Address(0x7ffb5c1d0000), uint64(0x10000)

	parse := parsePeFile
	defer func() { parsePeFile = parse }()
	parsePeFile = func(string, ...pe.Option) (*pe.PE, error) {
		return &pe.PE{Exports: map[uint32]string{0x1000: "AmsiScanBuffer"}}, nil
	}
	r := new(MockResolver)
	r.On("GetModuleName", mock.Anything, mock.Anything).Return("?")
	r.On("GetSymbolNameAndOffset", mock.Anything, mock.Anything).Return("?", 0)
	r.On("Cleanup", mock.Anything)

	addrs := []va.Address{base.Inc(size + 0x1010), base.Inc(size), base.Inc(size - 1), base.Inc(0x1010)}
	stack := event.NewParam(params.Callstack, params.Slice, params.Addresses(addrs))

	var tests = []struct {
		name string
		evt  event.Event
	}{
		{"own callstack", event.Event{Type: event.CreateFile, PID: pid, Params: event.ParamsOf(stack)}},
		{"callstack of the child creation", event.Event{Type: event.CreateProcess, PID: child, Params: event.ParamsOf(stack,
			event.NewParam(params.ProcessID, params.PID, params.U32(child)),
			event.NewParam(params.ProcessParentID, params.PID, params.U32(pid)),
			event.NewParam(params.ProcessRealParentID, params.PID, params.U32(pid)),
		)}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := NewSymbolizer(r, new(ps.SnapshotterMock), &config.Config{})
			defer s.Close()
			s.procs[pid] = &process{pid: pid, accessed: time.Now().Add(time.Hour)}

			proc := &pstypes.PS{PID: pid, Name: "powershell.exe", Modules: []pstypes.Module{
				{Name: `C:\Windows\System32\amsi.dll`, Size: size, BaseAddress: base},
				{Name: `C:\Windows\System32\version.dll`, Size: size, BaseAddress: base.Inc(size)},
			}}
			symbols := func() []string {
				e := tt.evt.Clone()
				e.PS = proc
				require.NoError(t, s.HandleEvent(e))
				return e.Callstack.Symbols()
			}
			require.Equal(t, []string{"amsi.dll!AmsiScanBuffer", "amsi.dll!AmsiScanBuffer", "version.dll!?", "version.dll!AmsiScanBuffer"}, symbols())

			proc.Modules = proc.Modules[1:]
			require.NoError(t, s.HandleEvent(&event.Event{Type: event.UnloadModule, PID: pid, PS: proc, Params: event.ParamsOf(
				event.NewParam(params.ModuleBase, params.Address, params.U64(base.Uint64())),
				event.NewParam(params.ModuleSize, params.Uint64, params.U64(size)),
			)}))

			// the code placed in the freed region doesn't belong to the module
			assert.Equal(t, []string{"unbacked!?", "unbacked!?", "version.dll!?", "version.dll!AmsiScanBuffer"}, symbols())
		})
	}
}

func TestProcessCallstack(t *testing.T) {
	r := new(MockResolver)
	c := &config.Config{}

	psnap := new(ps.SnapshotterMock)

	opts := uint32(sys.SymUndname | sys.SymCaseInsensitive | sys.SymAutoPublics | sys.SymOmapFindNearest | sys.SymDeferredLoads)
	r.On("Initialize", mock.Anything, opts).Return(nil)
	r.On("LoadModule", windows.CurrentProcess(), mock.Anything).Return(nil)

	r.On("GetModuleName", mock.Anything, mock.Anything).Return("C:\\WINDOWS\\System32\\KERNEL32.DLL").Once()
	r.On("GetModuleName", mock.Anything, mock.Anything).Return("C:\\WINDOWS\\System32\\KERNELBASE.dll").Once()
	r.On("GetModuleName", mock.Anything, mock.Anything).Return("C:\\WINDOWS\\System32\\ntdll.dll").Times(3)

	r.On("GetSymbolNameAndOffset", mock.Anything, mock.Anything).Return("CreateProcessW", 0x54).Once()
	r.On("GetSymbolNameAndOffset", mock.Anything, mock.Anything).Return("CreateProcessW", 0x66).Once()
	r.On("GetSymbolNameAndOffset", mock.Anything, mock.Anything).Return("NtCreateProcess", 0x3a2).Once()
	r.On("GetSymbolNameAndOffset", mock.Anything, mock.Anything).Return("NtCreateProcessEx", 0x3a2).Times(2)

	r.On("Cleanup", mock.Anything)

	s := NewSymbolizer(r, psnap, c)
	require.NotNil(t, s)

	proc := &pstypes.PS{
		Name:      "notepad.exe",
		PID:       23234,
		Ppid:      2434,
		Exe:       `C:\Windows\notepad.exe`,
		Cmdline:   `C:\Windows\notepad.exe`,
		SID:       "S-1-1-18",
		Cwd:       `C:\Windows\`,
		SessionID: 1,
		Threads: map[uint32]pstypes.Thread{
			3453: {Tid: 3453, StartAddress: va.Address(140729524944768), IOPrio: 2, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
			3455: {Tid: 3455, StartAddress: va.Address(140729524944768), IOPrio: 3, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
		},
		Envs: map[string]string{"ProgramData": "C:\\ProgramData", "COMPUTRENAME": "archrabbit"},
	}
	e := &event.Event{
		Type:      event.CreateProcess,
		Tid:       2484,
		PID:       2232,
		CPU:       1,
		Num:       2,
		Timestamp: time.Now().UnixNano(),
		Params: event.ParamsOf(
			event.NewParam(params.ProcessParentID, params.PID, params.U32((uint32(os.Getpid())))),
			event.NewParam(params.ProcessRealParentID, params.PID, params.U32((uint32(os.Getpid())))),
			event.NewParam(params.Callstack, params.Slice, params.Addresses([]va.Address{0x7ffb5c1d0396, 0x7ffb5d8e61f4, 0x7ffb3138592e, 0x7ffb313853b2, 0x2638e59e0a5})),
		),
		PS: proc,
	}

	err := s.HandleEvent(e)
	require.NoError(t, err)
	assert.Equal(t, 1, s.procsSize())
	assert.Equal(t, "0x7ffb5c1d0396 C:\\WINDOWS\\System32\\ntdll.dll!NtCreateProcessEx+0x3a2|0x7ffb5d8e61f4 C:\\WINDOWS\\System32\\ntdll.dll!NtCreateProcessEx+0x3a2|0x7ffb3138592e C:\\WINDOWS\\System32\\ntdll.dll!NtCreateProcess+0x3a2|0x7ffb313853b2 C:\\WINDOWS\\System32\\KERNELBASE.dll!CreateProcessW+0x66|0x2638e59e0a5 C:\\WINDOWS\\System32\\KERNEL32.DLL!CreateProcessW+0x54", e.Callstack.String())

	e1 := &event.Event{
		Type:      event.TerminateProcess,
		Tid:       2484,
		PID:       12345,
		CPU:       1,
		Num:       3,
		Timestamp: time.Now().UnixNano(),
		Params: event.ParamsOf(
			event.NewParam(params.ProcessID, params.PID, params.U32(uint32(os.Getpid()))),
		),
		PS: proc,
	}
	err = s.HandleEvent(e1)
	require.NoError(t, err)

	r.AssertNumberOfCalls(t, "Cleanup", 1)
	assert.Equal(t, 0, s.procsSize())
}

func TestKernelCallstackSymbolizationFromDriverStore(t *testing.T) {
	r := new(MockResolver)
	c := &config.Config{}
	c.SymbolizeKernelAddresses = false
	psnap := new(ps.SnapshotterMock)

	s := NewSymbolizer(r, psnap, c)
	require.NotNil(t, s)

	// Inject real-ish kernel driver ranges directly into the symbolizer's driver store.
	// These mimic what EnumDevices/NtQuerySystemInformation would return at runtime.
	//
	//   ntoskrnl.exe  0xFFFFF80000000000 – 0xFFFFF80000800000  (8 MB)
	//   hal.dll       0xFFFFF80000800000 – 0xFFFFF80000900000  (1 MB)
	//   fltMgr.sys    0xFFFFF80001000000 – 0xFFFFF80001080000  (512 KB)
	//   ksecdd.sys    0xFFFFF80001200000 – 0xFFFFF80001240000  (256 KB)
	s.drivers.addDriver(0xFFFFF80000000000, 0x800000, `\SystemRoot\system32\ntoskrnl.exe`)
	s.drivers.addDriver(0xFFFFF80000800000, 0x100000, `\SystemRoot\system32\hal.dll`)
	s.drivers.addDriver(0xFFFFF80001000000, 0x080000, `\SystemRoot\system32\drivers\fltMgr.sys`)
	s.drivers.addDriver(0xFFFFF80001200000, 0x040000, `\SystemRoot\system32\drivers\ksecdd.sys`)

	proc := &pstypes.PS{
		Name:      "notepad.exe",
		PID:       23234,
		Ppid:      2434,
		Exe:       `C:\Windows\notepad.exe`,
		Cmdline:   `C:\Windows\notepad.exe`,
		SID:       "S-1-1-18",
		Cwd:       `C:\Windows\`,
		SessionID: 1,
		Threads: map[uint32]pstypes.Thread{
			3453: {
				Tid:          3453,
				StartAddress: va.Address(140729524944768),
				IOPrio:       2,
				PagePrio:     5,
				KstackBase:   va.Address(18446677035730165760),
				KstackLimit:  va.Address(18446677035730137088),
				UstackLimit:  va.Address(86376448),
				UstackBase:   va.Address(86372352),
			},
		},
		Envs: map[string]string{"ProgramData": "C:\\ProgramData", "COMPUTRENAME": "archrabbit"},
	}

	// callstack mixes kernel addresses (0xFFFFF800...) with a user-space tail.
	// Each kernel address falls inside one of the driver ranges injected above
	e := &event.Event{
		Type:      event.CreateProcess,
		Tid:       2484,
		PID:       2232,
		CPU:       1,
		Num:       2,
		Timestamp: time.Now().UnixNano(),
		Params: event.ParamsOf(
			event.NewParam(params.ProcessParentID, params.PID, params.U32(uint32(os.Getpid()))),
			event.NewParam(params.ProcessRealParentID, params.PID, params.U32(uint32(os.Getpid()))),
			event.NewParam(params.Callstack, params.Slice, params.Addresses([]va.Address{
				0xFFFFF80000100000, // ntoskrnl.exe
				0xFFFFF80000810000, // hal.dll
				0xFFFFF80001010000, // fltMgr.sys
				0xFFFFF80001210000, // ksecdd.sys
			})),
		),
		PS: proc,
	}

	err := s.HandleEvent(e)
	require.NoError(t, err)

	// each frame must carry the driver path derived from the driver store,
	// not a user-space module name, paired with the symbol the mock returned.
	assert.Equal(t,
		`0xfffff80000100000 \SystemRoot\system32\ntoskrnl.exe!?`+
			`|0xfffff80000810000 \SystemRoot\system32\hal.dll!?`+
			`|0xfffff80001010000 \SystemRoot\system32\drivers\fltMgr.sys!?`+
			`|0xfffff80001210000 \SystemRoot\system32\drivers\ksecdd.sys!?`,
		e.Callstack.String(),
	)

	// verify each frame individually for clearer failure messages
	frames := e.Callstack
	require.Len(t, frames, 4)
	assertQualified(t, frames)

	assert.Equal(t, `\SystemRoot\system32\ntoskrnl.exe`, frames[3].Module)
	assert.Equal(t, `\SystemRoot\system32\hal.dll`, frames[2].Module)
	assert.Equal(t, `\SystemRoot\system32\drivers\fltMgr.sys`, frames[1].Module)
	assert.Equal(t, `\SystemRoot\system32\drivers\ksecdd.sys`, frames[0].Module)
}

func TestSymbolizeEventParamAddress(t *testing.T) {
	r := new(MockResolver)
	c := &config.Config{}

	psnap := new(ps.SnapshotterMock)

	opts := uint32(sys.SymUndname | sys.SymCaseInsensitive | sys.SymAutoPublics | sys.SymOmapFindNearest | sys.SymDeferredLoads)
	r.On("Initialize", mock.Anything, opts).Return(nil)
	r.On("LoadModule", windows.CurrentProcess(), mock.Anything).Return(nil)

	r.On("GetModuleName", mock.Anything, mock.Anything).Return("C:\\WINDOWS\\System32\\KERNEL32.DLL").Once()
	r.On("GetModuleName", mock.Anything, mock.Anything).Return("C:\\WINDOWS\\System32\\KERNELBASE.dll").Once()
	r.On("GetModuleName", mock.Anything, mock.Anything).Return("C:\\WINDOWS\\System32\\ntdll.dll").Times(3)

	r.On("GetSymbolNameAndOffset", mock.Anything, mock.Anything).Return("CreateProcessW", 0x54).Times(2)
	r.On("GetSymbolNameAndOffset", mock.Anything, mock.Anything).Return("CreateProcessW", 0x66).Once()
	r.On("GetSymbolNameAndOffset", mock.Anything, mock.Anything).Return("NtCreateProcess", 0x3a2).Once()
	r.On("GetSymbolNameAndOffset", mock.Anything, mock.Anything).Return("NtCreateProcessEx", 0x3a2).Times(2)

	r.On("Cleanup", mock.Anything)

	s := NewSymbolizer(r, psnap, c)
	require.NotNil(t, s)

	parsePeFile = func(name string, option ...pe.Option) (*pe.PE, error) {
		exports := map[uint32]string{
			8192:  "RtlSetSearchPathMode",
			9344:  "CreateProcessW",
			20352: "LoadKeyboardLayoutW",
		}
		px := &pe.PE{
			Exports: exports,
		}
		return px, nil
	}

	proc := &pstypes.PS{
		Name:      "notepad.exe",
		PID:       23234,
		Ppid:      2434,
		Exe:       `C:\Windows\notepad.exe`,
		Cmdline:   `C:\Windows\notepad.exe`,
		SID:       "S-1-1-18",
		Cwd:       `C:\Windows\`,
		SessionID: 1,
		Threads: map[uint32]pstypes.Thread{
			3453: {Tid: 3453, StartAddress: va.Address(140729524944768), IOPrio: 2, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
			3455: {Tid: 3455, StartAddress: va.Address(140729524944768), IOPrio: 3, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
		},
		Envs: map[string]string{"ProgramData": "C:\\ProgramData", "COMPUTRENAME": "archrabbit"},
		Modules: []pstypes.Module{
			{Name: "C:\\Windows\\System32\\ntdll.dll", Size: 32358, Checksum: 23123343, BaseAddress: va.Address(0x7ffb313833a3), DefaultBaseAddress: va.Address(0x7ffb313833a3)},
			{Name: "C:\\Windows\\System32\\kernel32.dll", Size: 12354, Checksum: 23123343, BaseAddress: va.Address(0x7ffb5c1d0126), DefaultBaseAddress: va.Address(0x7ffb5c1d0126)},
			{Name: "C:\\Windows\\System32\\user32.dll", Size: 212354, Checksum: 33123343, BaseAddress: va.Address(0x7ffb5d8e11c4), DefaultBaseAddress: va.Address(0x7ffb5d8e11c4)},
		},
	}
	e := &event.Event{
		Type:      event.CreateThread,
		Tid:       2484,
		PID:       uint32(os.Getpid()),
		CPU:       1,
		Num:       2,
		Timestamp: time.Now().UnixNano(),
		Params: event.ParamsOf(
			event.NewParam(params.Callstack, params.Slice, params.Addresses([]va.Address{0x7ffb5c1d0396, 0x7ffb5d8e61f4, 0x7ffb3138592e, 0x7ffb313853b2, 0x2638e59e0a5})),
			event.NewParam(params.StartAddress, params.Address, params.U64(uint64(0x7ffb3138592e))),
			event.NewParam(params.ProcessID, params.PID, params.U32(uint32(os.Getpid()))),
			event.NewParam(params.StartAddressSymbol, params.String, params.Value{}),
			event.NewParam(params.StartAddressModule, params.String, params.Value{}),
		),
		PS: proc,
	}

	err := s.HandleEvent(e)
	require.NoError(t, err)

	assert.Equal(t, "CreateProcessW", e.GetParamAsString(params.StartAddressSymbol))
	assert.Equal(t, "C:\\Windows\\System32\\ntdll.dll", e.GetParamAsString(params.StartAddressModule))
}

func init() {
	procTTL = time.Second
}

func TestProcessCallstackProcsTTL(t *testing.T) {
	log.SetLevel(log.DebugLevel)
	r := new(MockResolver)
	c := &config.Config{}

	psnap := new(ps.SnapshotterMock)

	opts := uint32(sys.SymUndname | sys.SymCaseInsensitive | sys.SymAutoPublics | sys.SymOmapFindNearest | sys.SymDeferredLoads)
	r.On("Initialize", mock.Anything, opts).Return(nil)
	r.On("LoadModule", windows.CurrentProcess(), mock.Anything).Return(nil)
	r.On("GetModuleName", mock.Anything, mock.Anything).Return("C:\\WINDOWS\\System32\\KERNEL32.DLL")
	r.On("GetSymbolNameAndOffset", mock.Anything, mock.Anything).Return("CreateProcessW", 0x54)
	r.On("Cleanup", mock.Anything)

	s := NewSymbolizer(r, psnap, c)
	require.NotNil(t, s)
	defer s.Close()

	n := 10
	for n > 0 {
		e := &event.Event{
			Type:      event.CreateProcess,
			Tid:       2484,
			PID:       1232,
			CPU:       1,
			Num:       2,
			Timestamp: time.Now().Add(time.Millisecond * time.Duration(n)).UnixNano(),
			Params: event.ParamsOf(
				event.NewParam(params.ProcessParentID, params.PID, params.U32((uint32(os.Getpid())))),
				event.NewParam(params.ProcessRealParentID, params.PID, params.U32((uint32(os.Getpid())))),
				event.NewParam(params.Callstack, params.Slice, params.Addresses([]va.Address{0x7ffb5c1d0396, 0x7ffb5d8e61f4, 0x7ffb3138592e, 0x7ffb313853b2, 0x2638e59e0a5})),
			),
		}
		_ = s.HandleEvent(e)
		n--
		time.Sleep(time.Millisecond * time.Duration(rand.Intn(15)*n))
	}
	// process should be present
	assert.Equal(t, 1, s.procsSize())

	time.Sleep(time.Millisecond * 2250)

	// evicted
	r.AssertNumberOfCalls(t, "Cleanup", 1)
	assert.Equal(t, 0, s.procsSize())
}
