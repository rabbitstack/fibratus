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

// The integration tests drive real ETW sessions. They require an elevated
// process, and since the NT Kernel Logger is a system-wide singleton, they
// can't run alongside another consumer of that session.

package probe

import (
	"bytes"
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/rabbitstack/fibratus/internal/evasion"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/handle"
	htypes "github.com/rabbitstack/fibratus/pkg/handle/types"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/probehandlers"
	"github.com/rabbitstack/fibratus/pkg/ps"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/rabbitstack/fibratus/pkg/symbolize"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/sys/etw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	// fixturesDir contains the binaries used to simulate evasion techniques
	fixturesDir = `_fixtures`

	// eventTimeout bounds the wait for the events produced by a test.
	eventTimeout = 90 * time.Second

	// nullDevice is the device object of the inbox Null driver.
	nullDevice = `\Device\Null`
)

var (
	modadvapi32 = windows.NewLazySystemDLL("advapi32.dll")
	modkernel32 = windows.NewLazySystemDLL("kernel32.dll")
	modktmw32   = windows.NewLazySystemDLL("ktmw32.dll")
	moduser32   = windows.NewLazySystemDLL("user32.dll")

	procRegCreateKeyExW       = modadvapi32.NewProc("RegCreateKeyExW")
	procCopyFileW             = modkernel32.NewProc("CopyFileW")
	procCreateFileTransactedW = modkernel32.NewProc("CreateFileTransactedW")
	procCreateThread          = modkernel32.NewProc("CreateThread")
	procSleep                 = modkernel32.NewProc("Sleep")
	procCreateTransaction     = modktmw32.NewProc("CreateTransaction")
	procRegisterRawInput      = moduser32.NewProc("RegisterRawInputDevices")
	procSetWinEventHook       = moduser32.NewProc("SetWinEventHook")
	procUnhookWinEvent        = moduser32.NewProc("UnhookWinEvent")
	procSetWindowsHookExW     = moduser32.NewProc("SetWindowsHookExW")
	procUnhookWindowsHookEx   = moduser32.NewProc("UnhookWindowsHookEx")
	procCallNextHookEx        = moduser32.NewProc("CallNextHookEx")
	procGetAsyncKeyState      = moduser32.NewProc("GetAsyncKeyState")
	procKeybdEvent            = moduser32.NewProc("keybd_event")
)

// eventCollector is a probe handler that queues a copy of every event. Events
// are matched later on the test goroutine, so the probe is never blocked and no
// event is dropped while the test is still generating activity.
type eventCollector struct {
	mu     sync.Mutex
	events []*event.Event
	signal chan struct{}
}

// applyRules applies the rule set built from the rule conditions to the probe.
func applyRules(t testing.TB, p *Probe, conditions ...string) {
	t.Helper()
	rs := rules.NewRuleSet(nil)
	for i, cond := range conditions {
		id := fmt.Sprintf("r%d", i)
		require.NoError(t, rs.AddRule(&policy.RuleDef{ID: policy.RuleID(id), Name: id, Condition: cond}, nil))
	}
	require.NoError(t, p.ApplyRuleSet(rs))
}

func newEventCollector() *eventCollector {
	return &eventCollector{signal: make(chan struct{}, 1)}
}

// HandleEvent queues the event copy.
func (c *eventCollector) HandleEvent(e *event.Event) error {
	clone := e.Clone()

	c.mu.Lock()
	c.events = append(c.events, clone)
	c.mu.Unlock()

	select {
	case c.signal <- struct{}{}:
	default:
	}

	return nil
}

func (*eventCollector) ID() probehandlers.ID { return probehandlers.RuleEngine }

func (c *eventCollector) drain() []*event.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	events := c.events
	c.events = nil
	return events
}

// consume feeds the collected events to the function until it reports
// completion or the timeout expires.
func (c *eventCollector) consume(timeout time.Duration, fn func(*event.Event) (done bool)) bool {
	deadline := time.After(timeout)
	for {
		for _, e := range c.drain() {
			if fn(e) {
				return true
			}
		}
		select {
		case <-c.signal:
		case <-deadline:
			return false
		}
	}
}

// scenario describes an activity and the event it is expected to produce.
// The generator is optional for the events caused by a preceding scenario.
// Generators and matchers both run on the test goroutine, so matchers can
// safely read the state captured by generators.
type scenario struct {
	name  string
	gen   func(t *testing.T)
	match func(e *event.Event) bool
}

// runScenarios runs all generators and then awaits the expected events,
// reporting the outcome of every scenario as a subtest.
func runScenarios(t *testing.T, c *eventCollector, scenarios []scenario) {
	t.Helper()

	// generators register cleanups on the parent test, as the resources they
	// allocate must stay alive until the events are consumed
	for _, s := range scenarios {
		if s.gen != nil {
			t.Logf("generating: %s", s.name)
			s.gen(t)
		}
	}

	matched := make([]bool, len(scenarios))
	pending := len(scenarios)

	c.consume(eventTimeout, func(e *event.Event) bool {
		for i, s := range scenarios {
			if !matched[i] && s.match(e) {
				matched[i] = true
				pending--
			}
		}
		return pending == 0
	})

	for i, s := range scenarios {
		t.Run(s.name, func(t *testing.T) {
			assert.True(t, matched[i], "no matching event within %s", eventTimeout)
		})
	}
}

func requireElevated(t *testing.T) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("ETW tracing sessions require an elevated process")
	}
}

// keepCurrentProcessEvents lets through the events generated by the test.
func keepCurrentProcessEvents(t *testing.T) {
	t.Helper()
	drop := event.DropCurrentProc
	event.DropCurrentProc = false
	t.Cleanup(func() { event.DropCurrentProc = drop })
}

func integrationConfig(fn func(c *config.Config)) *config.Config {
	cfg := &config.Config{}
	cfg.EventSource.BufferSize = 1024
	cfg.EventSource.MinBuffers = uint32(runtime.NumCPU() * 2)
	cfg.EventSource.MaxBuffers = cfg.EventSource.MinBuffers + 20
	cfg.EventSource.FlushTimer = time.Second
	fn(cfg)
	cfg.EventSource.Init()
	return cfg
}

func newHandleSnapshotter() *handle.SnapshotterMock {
	hsnap := new(handle.SnapshotterMock)
	hsnap.On("FindByObject", mock.Anything).Return(htypes.Handle{}, false)
	hsnap.On("FindHandles", mock.Anything).Return([]htypes.Handle{}, nil)
	return hsnap
}

// startProbe builds a probe with a real process snapshotter, registers the
// handlers followed by the event collector, and starts the tracing sessions.
// The setup callback receives the snapshotter to construct the handlers.
func startProbe(
	t *testing.T,
	cfg *config.Config,
	rules []string,
	setup func(psnap ps.Snapshotter) []EventHandler,
) (*Probe, *eventCollector) {
	t.Helper()

	psnap := ps.NewSnapshotter(newHandleSnapshotter(), cfg)
	t.Cleanup(func() { _ = psnap.Close() })

	// handler cleanups are registered before the probe's, hence they run
	// after the probe is closed
	var handlers []EventHandler
	if setup != nil {
		handlers = setup(psnap)
	}

	p, err := New(context.Background(), psnap, cfg, nil)
	require.NoError(t, err)

	collector := newEventCollector()
	for _, h := range append(handlers, collector) {
		p.AddEventHandler(h)
	}
	if rules != nil {
		applyRules(t, p, rules...)
	}
	require.NoError(t, p.Init())

	if err := p.Start(); err != nil {
		// don't leave orphaned sessions behind
		_ = p.userTrace.Trace.Stop()
		_ = p.kernelTrace.Trace.Stop()
		require.NoError(t, err)
	}
	t.Cleanup(func() { assert.NoError(t, p.Close()) })

	return p, collector
}

func newSymbolizer(t *testing.T, cfg *config.Config, psnap ps.Snapshotter) *symbolize.Symbolizer {
	s := symbolize.NewSymbolizer(symbolize.NewDebugHelpResolver(cfg), psnap, cfg)
	t.Cleanup(s.Close)
	return s
}

// hasFrame determines if the symbolized callstack contains any of the given
// frames. Frames are given as lowercase module!symbol fragments.
func hasFrame(e *event.Event, frames ...string) bool {
	callstack := strings.ToLower(e.Callstack.String())
	return slices.ContainsFunc(frames, func(f string) bool { return strings.Contains(callstack, f) })
}

// fromTestBinary determines if the test executable is part of the callstack.
func fromTestBinary(e *event.Event) bool {
	return hasFrame(e, strings.ToLower(filepath.Base(os.Args[0])))
}

func baseNameIs(e *event.Event, param, name string) bool {
	return strings.EqualFold(filepath.Base(e.GetParamAsString(param)), name)
}

func targetsCurrentProcess(e *event.Event) bool {
	return e.Params.GetPid() == uint32(os.Getpid())
}

func hasFlag(e *event.Event, flag event.Flags) bool {
	return e.Flags&flag != 0
}

// uniqueName yields a file name that can't collide with the activity of other processes.
func uniqueName(prefix, ext string) string {
	return prefix + "-" + strconv.Itoa(os.Getpid()) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36) + ext
}

// spawnProcess starts the executable and terminates it when the test completes.
func spawnProcess(t *testing.T, path string) windows.ProcessInformation {
	t.Helper()
	var si windows.StartupInfo
	var pi windows.ProcessInformation
	si.Cb = uint32(unsafe.Sizeof(si))
	argv, err := windows.UTF16PtrFromString(path)
	require.NoError(t, err)
	require.NoError(t, windows.CreateProcess(nil, argv, nil, nil, false, 0, nil, nil, &si, &pi))
	t.Cleanup(func() {
		_ = windows.TerminateProcess(pi.Process, 0)
		_ = windows.CloseHandle(pi.Thread)
		_ = windows.CloseHandle(pi.Process)
	})
	return pi
}

// preemptGoroutines forces the Go runtime to preempt a busy goroutine, which on
// Windows is accomplished by rewriting the context of the thread running it.
func preemptGoroutines(t *testing.T) {
	t.Helper()
	if runtime.GOMAXPROCS(0) < 2 {
		t.Log("preemption requires at least two processors")
	}

	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !stop.Load() {
		}
	}()

	for range 10 {
		time.Sleep(time.Millisecond * 20)
		runtime.GC()
	}

	stop.Store(true)
	<-done
}

// createThread spawns a native thread that sleeps briefly and exits.
func createThread(t *testing.T) uint32 {
	t.Helper()
	var tid uint32
	r, _, err := procCreateThread.Call(0, 0, procSleep.Addr(), 100, 0, uintptr(unsafe.Pointer(&tid)))
	require.NotZero(t, r, "CreateThread: %v", err)
	h := windows.Handle(r)
	defer func() { _ = windows.CloseHandle(h) }()
	_, err = windows.WaitForSingleObject(h, windows.INFINITE)
	require.NoError(t, err)
	return tid
}

func regCreateKeyEx(root registry.Key, subkey string, options, access uint32) (registry.Key, error) {
	name, err := windows.UTF16PtrFromString(subkey)
	if err != nil {
		return 0, err
	}
	var h windows.Handle
	var disposition uint32
	r, _, _ := procRegCreateKeyExW.Call(
		uintptr(root),
		uintptr(unsafe.Pointer(name)),
		0, // reserved
		0, // class
		uintptr(options),
		uintptr(access),
		0, // security attributes
		uintptr(unsafe.Pointer(&h)),
		uintptr(unsafe.Pointer(&disposition)),
	)
	if r != 0 {
		return 0, syscall.Errno(r)
	}
	return registry.Key(h), nil
}

// copyFile invokes the CopyFileW API. As opposed to the registry functions,
// which return the error code, CopyFileW returns a BOOL where zero denotes
// failure and the cause is given by the last error.
func copyFile(from, to string) error {
	src, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	const failIfExists = 1
	r, _, lastErr := procCopyFileW.Call(uintptr(unsafe.Pointer(src)), uintptr(unsafe.Pointer(dst)), failIfExists)
	if r == 0 {
		return fmt.Errorf("CopyFileW: %w", lastErr)
	}
	return nil
}

func createFileTransacted(path string) error {
	r, _, lastErr := procCreateTransaction.Call(0, 0, 0, 0, 0, 0, 0)
	tx := windows.Handle(r)
	if tx == windows.InvalidHandle {
		return fmt.Errorf("CreateTransaction: %w", lastErr)
	}
	defer func() { _ = windows.CloseHandle(tx) }()

	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	r, _, lastErr = procCreateFileTransactedW.Call(
		uintptr(unsafe.Pointer(name)),
		uintptr(windows.GENERIC_READ|windows.GENERIC_WRITE),
		uintptr(windows.FILE_SHARE_WRITE),
		0, // security attributes
		uintptr(windows.CREATE_NEW),
		0, // flags and attributes
		0, // template file
		uintptr(tx),
		0, // mini version
		0, // extended parameter
	)
	h := windows.Handle(r)
	if h == windows.InvalidHandle {
		return fmt.Errorf("CreateFileTransactedW: %w", lastErr)
	}
	// the transaction is never committed, so no file is left behind
	return windows.CloseHandle(h)
}

// sendIoctl sends a random I/O control code to the Null device and returns it. The
// kernel reports a code only once per device object, so a fixed one would only be
// reported by the first test run after boot.
func sendIoctl(t *testing.T) uint32 {
	t.Helper()
	name, err := windows.NewNTUnicodeString(nullDevice)
	require.NoError(t, err)
	attrs := &windows.OBJECT_ATTRIBUTES{
		Length:     uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		ObjectName: name,
		Attributes: windows.OBJ_CASE_INSENSITIVE,
	}
	var h windows.Handle
	var iosb windows.IO_STATUS_BLOCK
	require.NoError(t, windows.NtCreateFile(&h, windows.GENERIC_READ|windows.SYNCHRONIZE, attrs, &iosb, nil,
		0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN, windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0))
	defer func() { _ = windows.CloseHandle(h) }()

	// an unknown device type with a function from the vendor range
	code := uint32(0x220000 | (0x800+rand.N(0x800))<<2)
	var n uint32
	// the driver rejects the request, which is reported nonetheless
	_ = windows.DeviceIoControl(h, code, nil, 0, nil, 0, &n, nil)
	return code
}

func TestProbeStartTraces(t *testing.T) {
	requireElevated(t)

	tests := []struct {
		name      string
		cfg       func(c *config.Config)
		wantFlags etw.EventTraceFlags
	}{
		{
			"kernel logger",
			func(c *config.Config) {
				c.EventSource.EnableThreadEvents = true
				c.EventSource.EnableNetEvents = true
				c.EventSource.EnableFileIOEvents = true
				c.EventSource.EnableVAMapEvents = true
			},
			0x6018203,
		},
		{
			"kernel logger and security telemetry session",
			func(c *config.Config) {
				c.EventSource.EnableThreadEvents = true
				c.EventSource.EnableNetEvents = true
				c.EventSource.EnableFileIOEvents = true
				c.EventSource.EnableVAMapEvents = true
				c.EventSource.EnableRegistryEvents = true
				c.EventSource.EnableAuditAPIEvents = true
			},
			0x6038203,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, _ := startProbe(t, integrationConfig(tt.cfg), nil, nil)

			for _, trace := range []interface {
				Handle() etw.TraceHandle
				IsRunning() bool
			}{p.kernelTrace.Trace, p.userTrace.Trace} {
				require.True(t, trace.Handle().IsValid())
				require.True(t, trace.IsRunning())
			}

			flags, err := etw.GetTraceSystemFlags(p.kernelTrace.Trace.Handle())
			require.NoError(t, err)
			assert.Equal(t, tt.wantFlags, flags[0])
		})
	}
}

func TestProbeEnablesFlagsFromRules(t *testing.T) {
	requireElevated(t)

	cfg := integrationConfig(func(c *config.Config) {
		c.EventSource.EnableThreadEvents = true
		c.EventSource.EnableRegistryEvents = true
		c.EventSource.EnableModuleEvents = true
		c.EventSource.EnableFileIOEvents = true
		c.EventSource.EnableAuditAPIEvents = true
	})
	rules := []string{
		"evt.name in ('CreateProcess', 'LoadModule', 'RegCreateKey', 'RegSetValue', 'CreateFile', 'RenameFile')",
		"evt.name in ('MapViewOfSection', 'OpenProcess', 'Connect')",
	}

	p, _ := startProbe(t, cfg, rules, nil)

	flags, err := etw.GetTraceSystemFlags(p.kernelTrace.Trace.Handle())
	require.NoError(t, err)

	assert.NotZero(t, flags[0]&etw.Process)
	assert.NotZero(t, flags[0]&etw.FileIO)
	assert.NotZero(t, flags[0]&etw.Registry)
	assert.NotZero(t, flags[0]&etw.Module)
	assert.Zero(t, flags[0]&etw.VirtualAlloc, "the ruleset has no memory events")
}

func TestProbeRundownEvents(t *testing.T) {
	requireElevated(t)

	cfg := integrationConfig(func(c *config.Config) {
		c.EventSource.EnableThreadEvents = true
		c.EventSource.EnableModuleEvents = true
		c.EventSource.EnableFileIOEvents = true
		c.EventSource.EnableNetEvents = true
		c.EventSource.EnableRegistryEvents = true
		// state events are only published while capturing
		c.CapFile = "fake.cap"
	})

	p, collector := startProbe(t, cfg, nil, nil)

	pending := map[event.Type]bool{
		event.ProcessRundown: true,
		event.ThreadRundown:  true,
		event.ModuleRundown:  true,
	}
	ok := collector.consume(eventTimeout, func(e *event.Event) bool {
		delete(pending, e.Type)
		return len(pending) == 0
	})
	assert.True(t, ok, "missing rundown events: %v", pending)

	// file and registry rundowns only seed the probe state
	assert.Eventually(t, func() bool { return p.stats.FileRundowns.Load() > 0 }, eventTimeout, time.Millisecond*100)
	assert.Eventually(t, func() bool { return p.stats.KCBRundowns.Load() > 0 }, eventTimeout, time.Millisecond*100)
}

func TestProbeAllEvents(t *testing.T) {
	requireElevated(t)
	keepCurrentProcessEvents(t)

	cfg := integrationConfig(func(c *config.Config) {
		c.EventSource.EnableThreadEvents = true
		c.EventSource.EnableModuleEvents = true
		c.EventSource.EnableFileIOEvents = true
		c.EventSource.EnableVAMapEvents = true
		c.EventSource.EnableNetEvents = true
		c.EventSource.EnableRegistryEvents = true
		c.EventSource.EnableMemEvents = true
		c.EventSource.EnableDNSEvents = true
		c.EventSource.EnableAuditAPIEvents = true
	})

	_, collector := startProbe(t, cfg, nil, nil)

	// let the rundown seed the state and populate module signature/file meta
	time.Sleep(time.Second * 20)

	var (
		child       uint32
		newFile     = uniqueName("fibratus-test", ".tmp")
		sparseFile  = uniqueName("fibratus-sparse", ".tmp")
		serverPort  uint16
		imageView   uintptr
		remotePid   uint32
		remoteView  uintptr
		dataView    uintptr
		allocAddr   uintptr
		allocMask   string
		freeAddress uintptr
	)

	currentProcess := func(e *event.Event, typ event.Type) bool { return e.Type == typ && e.CurrentPid() }

	isDNS := func(e *event.Event, typ event.Type) bool {
		return currentProcess(e, typ) && e.IsDNS() && e.Subcategory() == event.DNS &&
			e.GetParamAsString(params.DNSName) == "dns.google"
	}

	runScenarios(t, collector, []scenario{
		{
			name: "spawn process",
			gen: func(t *testing.T) {
				pi := spawnProcess(t, filepath.Join(os.Getenv("windir"), "regedit.exe"))
				child = pi.ProcessId
				// give the loader a chance to run before terminating the process
				time.Sleep(time.Second)
				require.NoError(t, windows.TerminateProcess(pi.Process, 0))
			},
			match: func(e *event.Event) bool {
				return e.IsCreateProcess() && e.Params.GetPid() == child &&
					e.Params.GetUint32ByName(params.ProcessParentID) == uint32(os.Getpid()) &&
					strings.EqualFold(e.GetParamAsString(params.ProcessName), "regedit.exe")
			},
		},
		{
			name: "terminate process",
			match: func(e *event.Event) bool {
				return e.IsTerminateProcess() && e.Params.GetPid() == child
			},
		},
		{
			name: "load module",
			match: func(e *event.Event) bool {
				return e.IsLoadModule() && e.PID == child && baseNameIs(e, params.ModulePath, "regedit.exe")
			},
		},
		{
			name: "create file",
			gen: func(t *testing.T) {
				require.NoError(t, os.WriteFile(filepath.Join(t.TempDir(), newFile), nil, 0o600))
			},
			match: func(e *event.Event) bool {
				return currentProcess(e, event.CreateFile) && baseNameIs(e, params.FilePath, newFile) &&
					!e.IsOpenDisposition()
			},
		},
		{
			name: "control file system",
			gen: func(t *testing.T) {
				f, err := os.Create(filepath.Join(t.TempDir(), sparseFile))
				require.NoError(t, err)
				defer func() { _ = f.Close() }()
				var n uint32
				require.NoError(t, windows.DeviceIoControl(windows.Handle(f.Fd()), windows.FSCTL_SET_SPARSE, nil, 0, nil, 0, &n, nil))
			},
			match: func(e *event.Event) bool {
				return currentProcess(e, event.FsControlFile) && baseNameIs(e, params.FilePath, sparseFile) &&
					e.GetParamAsString(params.IoControlName) == "SET_SPARSE"
			},
		},
		{
			name: "connect socket",
			gen: func(t *testing.T) {
				l, err := net.Listen("tcp4", "127.0.0.1:0")
				require.NoError(t, err)
				t.Cleanup(func() { _ = l.Close() })
				serverPort = uint16(l.Addr().(*net.TCPAddr).Port)
				conn, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second*5)
				require.NoError(t, err)
				require.NoError(t, conn.Close())
			},
			match: func(e *event.Event) bool {
				return currentProcess(e, event.Connect) && e.Params.GetUint16ByName(params.NetDport) == serverPort
			},
		},
		{
			name: "map view of section",
			gen: func(t *testing.T) {
				const secImage = 0x01000000
				const sectionMapRead = 0x4

				f, err := os.Open(filepath.Join(fixturesDir, "yara-test.dll"))
				require.NoError(t, err)
				t.Cleanup(func() { _ = f.Close() })
				stat, err := f.Stat()
				require.NoError(t, err)

				var sec windows.Handle
				var offset uintptr
				size := stat.Size()
				require.NoError(t, sys.NtCreateSection(&sec, sectionMapRead, 0, uintptr(unsafe.Pointer(&size)),
					windows.PAGE_READONLY, secImage, windows.Handle(f.Fd())))
				t.Cleanup(func() { _ = windows.CloseHandle(sec) })

				require.NoError(t, sys.NtMapViewOfSection(sec, windows.CurrentProcess(),
					uintptr(unsafe.Pointer(&imageView)), 0, 0, uintptr(unsafe.Pointer(&offset)),
					uintptr(unsafe.Pointer(&size)), windows.SUB_CONTAINERS_ONLY_INHERIT, 0, windows.PAGE_READONLY))
				t.Cleanup(func() { _ = sys.NtUnmapViewOfSection(windows.CurrentProcess(), imageView) })
			},
			match: func(e *event.Event) bool {
				return currentProcess(e, event.MapViewOfSection) &&
					e.Params.GetUint64ByName(params.FileViewBase) == uint64(imageView) &&
					e.GetParamAsString(params.MemProtect) == "EXECUTE_READWRITE|READONLY" &&
					e.GetParamAsString(params.FileViewSectionType) == "IMAGE"
			},
		},
		{
			name: "unmap view of section",
			gen: func(t *testing.T) {
				const secCommit = 0x8000000
				const sectionRWX = 0x2 | 0x4 | 0x8

				var sec windows.Handle
				var offset uintptr
				var size uint64 = 1024
				require.NoError(t, sys.NtCreateSection(&sec, sectionRWX, 0, uintptr(unsafe.Pointer(&size)),
					windows.PAGE_READONLY, secCommit, 0))
				defer func() { _ = windows.CloseHandle(sec) }()

				require.NoError(t, sys.NtMapViewOfSection(sec, windows.CurrentProcess(),
					uintptr(unsafe.Pointer(&dataView)), 0, 0, uintptr(unsafe.Pointer(&offset)),
					uintptr(unsafe.Pointer(&size)), windows.SUB_CONTAINERS_ONLY_INHERIT, 0, windows.PAGE_READONLY))
				require.NoError(t, sys.NtUnmapViewOfSection(windows.CurrentProcess(), dataView))
			},
			match: func(e *event.Event) bool {
				return currentProcess(e, event.UnmapViewOfSection) &&
					e.Params.GetUint64ByName(params.FileViewBase) == uint64(dataView) &&
					e.GetParamAsString(params.MemProtect) == "READONLY"
			},
		},
		{
			name: "map view of section into another process",
			gen: func(t *testing.T) {
				target := exec.Command("cmd.exe")
				// the open pipe keeps the process waiting for the input
				_, err := target.StdinPipe()
				require.NoError(t, err)
				require.NoError(t, target.Start())
				t.Cleanup(func() {
					_ = target.Process.Kill()
					_ = target.Wait()
				})
				remotePid = uint32(target.Process.Pid)
				proc, err := windows.OpenProcess(windows.PROCESS_VM_OPERATION, false, remotePid)
				require.NoError(t, err)
				defer func() { _ = windows.CloseHandle(proc) }()

				sec, err := windows.CreateFileMapping(windows.InvalidHandle, nil, windows.PAGE_EXECUTE_READWRITE, 0, 4096, nil)
				require.NoError(t, err)
				defer func() { _ = windows.CloseHandle(sec) }()
				var offset, size uintptr
				require.NoError(t, sys.NtMapViewOfSection(sec, proc,
					uintptr(unsafe.Pointer(&remoteView)), 0, 0, uintptr(unsafe.Pointer(&offset)),
					uintptr(unsafe.Pointer(&size)), windows.SUB_CONTAINERS_ONLY_INHERIT, 0, windows.PAGE_EXECUTE_READ))
				require.NoError(t, sys.NtUnmapViewOfSection(proc, remoteView))
			},
			match: func(e *event.Event) bool {
				return currentProcess(e, event.MapViewOfSection) && e.Params.GetPid() == remotePid &&
					e.Params.GetUint64ByName(params.FileViewBase) == uint64(remoteView)
			},
		},
		{
			name: "unmap view of section from another process",
			match: func(e *event.Event) bool {
				return currentProcess(e, event.UnmapViewOfSection) && e.Params.GetPid() == remotePid &&
					e.Params.GetUint64ByName(params.FileViewBase) == uint64(remoteView)
			},
		},
		{
			name: "virtual alloc",
			gen: func(t *testing.T) {
				var err error
				allocAddr, err = windows.VirtualAlloc(0, 1024, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_EXECUTE_READWRITE)
				require.NoError(t, err)
				t.Cleanup(func() { _ = windows.VirtualFree(allocAddr, 0, windows.MEM_RELEASE) })
			},
			match: func(e *event.Event) bool {
				if !currentProcess(e, event.VirtualAlloc) ||
					e.Params.GetUint64ByName(params.MemBaseAddress) != uint64(allocAddr) ||
					e.GetParamAsString(params.MemAllocType) != "COMMIT|RESERVE" {
					return false
				}
				// the mask is absent when the rate limited region prober skips the query
				allocMask = e.GetParamAsString(params.MemProtectMask)
				return true
			},
		},
		{
			name: "virtual free",
			gen: func(t *testing.T) {
				var err error
				freeAddress, err = windows.VirtualAlloc(0, 1024, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
				require.NoError(t, err)
				// the region stays reserved, so it can't be handed out again while matching
				t.Cleanup(func() { _ = windows.VirtualFree(freeAddress, 0, windows.MEM_RELEASE) })
				require.NoError(t, windows.VirtualFree(freeAddress, 1024, windows.MEM_DECOMMIT))
			},
			match: func(e *event.Event) bool {
				return currentProcess(e, event.VirtualFree) &&
					e.Params.GetUint64ByName(params.MemBaseAddress) == uint64(freeAddress) &&
					e.GetParamAsString(params.MemAllocType) == "DECOMMIT"
			},
		},
		{
			name: "query dns",
			gen: func(t *testing.T) {
				_, err := net.LookupHost("dns.google")
				require.NoError(t, err)
			},
			match: func(e *event.Event) bool {
				return isDNS(e, event.QueryDNS) && e.GetParamAsString(params.DNSRR) == "A"
			},
		},
		{
			name: "reply dns",
			match: func(e *event.Event) bool {
				return isDNS(e, event.ReplyDNS) && e.GetParamAsString(params.DNSRR) == "AAAA" &&
					e.GetParamAsString(params.DNSRcode) == "NOERROR" &&
					e.GetParamAsString(params.DNSAnswers) != ""
			},
		},
		{
			name: "set thread context",
			gen:  preemptGoroutines,
			match: func(e *event.Event) bool {
				return currentProcess(e, event.SetThreadContext) && e.GetParamAsString(params.NTStatus) == "Success"
			},
		},
	})

	if allocMask == "" {
		t.Log("region prober was throttled, skipping the protection mask assertion")
		return
	}
	assert.Equal(t, "RWX", allocMask)
}

func TestProbeCallstackEnrichment(t *testing.T) {
	requireElevated(t)
	keepCurrentProcessEvents(t)

	cfg := integrationConfig(func(c *config.Config) {
		c.EventSource.EnableThreadEvents = true
		c.EventSource.EnableModuleEvents = true
		c.EventSource.EnableFileIOEvents = true
		c.EventSource.EnableRegistryEvents = true
		c.EventSource.EnableMemEvents = true
		c.EventSource.EnableAuditAPIEvents = true
		c.EventSource.StackEnrichment = true
		c.EventSource.ExcludedProcesses = []string{"System"}
		c.EventSource.ExcludedEvents = []string{"WriteFile", "ReadFile", "RegOpenKey", "RegCloseKey"}
		c.SymbolizeKernelAddresses = true
	})

	// the real process snapshotter provides the modules used in symbolization,
	// so the Debug Help API is only consulted for symbols missing in export tables
	_, collector := startProbe(t, cfg, nil, func(psnap ps.Snapshotter) []EventHandler {
		return []EventHandler{newSymbolizer(t, cfg, psnap)}
	})

	// let the rundown seed the state and populate module signature/file meta
	time.Sleep(time.Second * 20)

	const (
		regKey   = `Volatile Environment\CallstackTest`
		regValue = "FibratusCallstack"
		dllName  = "fibratus-callstack.dll"
	)
	var (
		child          uint32
		tid            uint32
		createdFile    = uniqueName("fibratus-callstack", ".tmp")
		transactedFile = uniqueName("fibratus-transacted", ".tmp")
		copiedFile     = uniqueName("fibratus-copied", ".tmp")
		deletedFile    = uniqueName("fibratus-delete", ".tmp")
		renamedFile    = uniqueName("fibratus-rename", ".tmp")
		allocAddr      uintptr
	)

	// ownEvent matches the events of the given type that originate in the test binary
	ownEvent := func(e *event.Event, typ event.Type) bool {
		return e.Type == typ && e.CurrentPid() && fromTestBinary(e)
	}
	// newFile matches the creation of the file with the given base name
	newFile := func(e *event.Event, name string) bool {
		return e.Type == event.CreateFile && e.CurrentPid() && baseNameIs(e, params.FilePath, name) &&
			!e.IsOpenDisposition() && fromTestBinary(e)
	}
	regPath := func(e *event.Event, suffix string) bool {
		return strings.HasSuffix(strings.ToLower(e.GetParamAsString(params.RegPath)), strings.ToLower(suffix))
	}
	writeTempFile := func(t *testing.T, name string) string {
		path := filepath.Join(t.TempDir(), name)
		require.NoError(t, os.WriteFile(path, []byte("fibratus"), 0o600))
		return path
	}

	runScenarios(t, collector, []scenario{
		{
			name: "create process",
			gen: func(t *testing.T) {
				child = spawnProcess(t, filepath.Join(os.Getenv("windir"), "System32", "notepad.exe")).ProcessId
			},
			match: func(e *event.Event) bool {
				return e.IsCreateProcess() && e.Params.GetPid() == child && fromTestBinary(e) &&
					hasFrame(e, "kernelbase.dll!createprocessw")
			},
		},
		{
			name: "load module",
			gen: func(t *testing.T) {
				dll, err := os.ReadFile(filepath.Join(os.Getenv("windir"), "System32", "version.dll"))
				require.NoError(t, err)
				path := filepath.Join(t.TempDir(), dllName)
				require.NoError(t, os.WriteFile(path, dll, 0o600))
				h, err := windows.LoadLibraryEx(path, 0, 0)
				require.NoError(t, err)
				t.Cleanup(func() { _ = windows.FreeLibrary(h) })
			},
			match: func(e *event.Event) bool {
				return e.IsLoadModule() && e.CurrentPid() && baseNameIs(e, params.ModulePath, dllName) &&
					hasFrame(e, "kernelbase.dll!loadlibraryexw") &&
					hasFrame(e, "ntoskrnl.exe!ntmapviewofsection")
			},
		},
		{
			name: "create thread",
			gen:  func(t *testing.T) { tid = createThread(t) },
			match: func(e *event.Event) bool {
				return ownEvent(e, event.CreateThread) && e.Params.GetTid() == tid &&
					hasFrame(e, "ntdll.dll!zwcreatethreadex", "ntdll.dll!ntcreatethreadex", "kernel32.dll!createthread")
			},
		},
		{
			name: "terminate thread",
			match: func(e *event.Event) bool {
				return e.IsTerminateThread() && e.CurrentPid() && e.Params.GetTid() == tid &&
					hasFrame(e, "ntdll.dll!zwterminatethread", "ntdll.dll!ntterminatethread")
			},
		},
		{
			name: "create registry key",
			gen: func(t *testing.T) {
				const volatile = 1 // REG_OPTION_VOLATILE
				// remove the leftovers of an aborted run, otherwise the key is only opened
				_ = registry.DeleteKey(registry.CURRENT_USER, regKey)
				k, err := regCreateKeyEx(registry.CURRENT_USER, regKey, volatile, registry.ALL_ACCESS)
				require.NoError(t, err)
				require.NoError(t, k.Close())
				require.NoError(t, registry.DeleteKey(registry.CURRENT_USER, regKey))
			},
			match: func(e *event.Event) bool {
				return ownEvent(e, event.RegCreateKey) && regPath(e, regKey) &&
					hasFrame(e, "ntdll.dll!ntcreatekey", "ntdll.dll!zwcreatekey") &&
					hasFrame(e, "kernelbase.dll!regcreatekeyexw")
			},
		},
		{
			name: "delete registry key",
			match: func(e *event.Event) bool {
				return ownEvent(e, event.RegDeleteKey) && (regPath(e, regKey) || regPath(e, regKey+`\`)) &&
					hasFrame(e, "advapi32.dll!regdeletekeyw")
			},
		},
		{
			name: "set registry value",
			gen: func(t *testing.T) {
				k, err := registry.OpenKey(registry.CURRENT_USER, "Volatile Environment", registry.SET_VALUE)
				require.NoError(t, err)
				defer func() { _ = k.Close() }()
				require.NoError(t, k.SetStringValue(regValue, "callstack"))
				require.NoError(t, k.DeleteValue(regValue))
			},
			match: func(e *event.Event) bool {
				return ownEvent(e, event.RegSetValue) && regPath(e, regValue) &&
					hasFrame(e, "kernelbase.dll!regsetvalueexw") &&
					hasFrame(e, "ntdll.dll!zwsetvaluekey", "ntdll.dll!ntsetvaluekey")
			},
		},
		{
			name: "delete registry value",
			match: func(e *event.Event) bool {
				return ownEvent(e, event.RegDeleteValue) && hasFrame(e, "kernelbase.dll!regdeletevaluew")
			},
		},
		{
			name: "set thread context",
			gen:  preemptGoroutines,
			match: func(e *event.Event) bool {
				return e.Type == event.SetThreadContext && fromTestBinary(e) &&
					hasFrame(e, "kernelbase.dll!setthreadcontext")
			},
		},
		{
			name: "create file",
			gen:  func(t *testing.T) { writeTempFile(t, createdFile) },
			match: func(e *event.Event) bool {
				return newFile(e, createdFile) && hasFrame(e, "kernelbase.dll!createfilew")
			},
		},
		{
			name: "create transacted file",
			gen: func(t *testing.T) {
				require.NoError(t, createFileTransacted(filepath.Join(t.TempDir(), transactedFile)))
			},
			match: func(e *event.Event) bool {
				return newFile(e, transactedFile) && hasFrame(e, "kernel32.dll!createfiletransactedw")
			},
		},
		{
			name: "copy file",
			gen: func(t *testing.T) {
				src := writeTempFile(t, uniqueName("fibratus-copy-source", ".tmp"))
				require.NoError(t, copyFile(src, filepath.Join(t.TempDir(), copiedFile)))
			},
			match: func(e *event.Event) bool {
				// the CopyFile implementation differs between Windows builds
				return newFile(e, copiedFile) && hasFrame(e,
					"kernelbase.dll!copyfile", "kernel32.dll!copyfile", "kernelbase.dll!basepcopyfile")
			},
		},
		{
			name: "virtual alloc",
			gen: func(t *testing.T) {
				var err error
				allocAddr, err = windows.VirtualAlloc(0, 1024, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_EXECUTE_READ)
				require.NoError(t, err)
				t.Cleanup(func() { _ = windows.VirtualFree(allocAddr, 0, windows.MEM_RELEASE) })
			},
			match: func(e *event.Event) bool {
				return ownEvent(e, event.VirtualAlloc) &&
					e.Params.GetUint64ByName(params.MemBaseAddress) == uint64(allocAddr) &&
					hasFrame(e, "kernelbase.dll!virtualalloc")
			},
		},
		{
			name: "delete file",
			gen: func(t *testing.T) {
				require.NoError(t, os.Remove(writeTempFile(t, deletedFile)))
			},
			match: func(e *event.Event) bool {
				return ownEvent(e, event.DeleteFile) && baseNameIs(e, params.FilePath, deletedFile) &&
					hasFrame(e, "kernelbase.dll!deletefilew")
			},
		},
		{
			name: "rename file",
			gen: func(t *testing.T) {
				path := writeTempFile(t, renamedFile)
				require.NoError(t, os.Rename(path, path+".renamed"))
			},
			match: func(e *event.Event) bool {
				return ownEvent(e, event.RenameFile) && baseNameIs(e, params.FilePath, renamedFile) &&
					hasFrame(e, "kernelbase.dll!movefileexw")
			},
		},
		{
			name: "open process",
			gen: func(t *testing.T) {
				h, err := windows.OpenProcess(windows.PROCESS_VM_READ, false, uint32(os.Getpid()))
				require.NoError(t, err)
				require.NoError(t, windows.CloseHandle(h))
			},
			match: func(e *event.Event) bool {
				return ownEvent(e, event.OpenProcess) && targetsCurrentProcess(e) &&
					hasFrame(e, "kernelbase.dll!openprocess")
			},
		},
		{
			name: "open thread",
			gen: func(t *testing.T) {
				h, err := windows.OpenThread(windows.THREAD_IMPERSONATE, false, windows.GetCurrentThreadId())
				require.NoError(t, err)
				require.NoError(t, windows.CloseHandle(h))
			},
			match: func(e *event.Event) bool {
				return ownEvent(e, event.OpenThread) && targetsCurrentProcess(e) &&
					hasFrame(e, "kernelbase.dll!openthread")
			},
		},
	})
}

// kernelHasDeviceEvents determines if the kernel is able to report device
// events. Server editions carry the events, but never enable them at boot.
func kernelHasDeviceEvents(t *testing.T) bool {
	t.Helper()
	const workstation = 1 // VER_NT_WORKSTATION
	if windows.RtlGetVersion().ProductType != workstation {
		return false
	}
	krnl, err := os.ReadFile(filepath.Join(os.Getenv("windir"), "System32", "ntoskrnl.exe"))
	require.NoError(t, err)
	return bytes.Contains(krnl, []byte("Ast.DeviceCreated")) && bytes.Contains(krnl, []byte("Ast.IoctlCalled"))
}

func TestProbeDeviceEvents(t *testing.T) {
	requireElevated(t)
	if !kernelHasDeviceEvents(t) {
		t.Skip("the kernel doesn't report device events")
	}
	keepCurrentProcessEvents(t)

	cfg := integrationConfig(func(c *config.Config) {
		c.EventSource.EnableThreadEvents = true
		c.EventSource.EnableModuleEvents = true
		c.EventSource.EnableDeviceIOEvents = true
		c.EventSource.StackEnrichment = true
		c.SymbolizeKernelAddresses = true
	})

	_, collector := startProbe(t, cfg, nil, func(psnap ps.Snapshotter) []EventHandler {
		return []EventHandler{newSymbolizer(t, cfg, psnap)}
	})

	// let the rundown seed the modules used in symbolization
	time.Sleep(time.Second * 20)

	var code uint32

	runScenarios(t, collector, []scenario{
		{
			name: "device io control",
			gen:  func(t *testing.T) { code = sendIoctl(t) },
			match: func(e *event.Event) bool {
				return e.Type == event.DeviceIoControl && e.CurrentPid() &&
					e.GetParamAsString(params.DeviceName) == nullDevice &&
					e.Params.GetUint32ByName(params.IoControlCode) == code &&
					hasFrame(e, "kernelbase.dll!deviceiocontrol")
			},
		},
	})
}

func TestProbeWin32kEvents(t *testing.T) {
	requireElevated(t)
	keepCurrentProcessEvents(t)

	cfg := integrationConfig(func(c *config.Config) {
		c.EventSource.EnableThreadEvents = true
		c.EventSource.EnableModuleEvents = true
		c.EventSource.EnableWin32kEvents = true
		c.EventSource.StackEnrichment = true
	})

	_, collector := startProbe(t, cfg, nil, func(psnap ps.Snapshotter) []EventHandler {
		return []EventHandler{newSymbolizer(t, cfg, psnap)}
	})

	// let the rundown seed the modules used in symbolization
	time.Sleep(time.Second * 20)

	const (
		eventObjectFocus = 0x8005
		skipOwnProcess   = 2
		keyboardLL       = 13
		unassignedKey    = 0xe8
		keyUp            = 2
	)

	var eventHook uintptr

	runScenarios(t, collector, []scenario{
		{
			name: "set win event hook",
			gen: func(t *testing.T) {
				proc := windows.NewCallback(func(_, _, _, _, _, _, _ uintptr) uintptr { return 0 })
				var err error
				eventHook, _, err = procSetWinEventHook.Call(eventObjectFocus, eventObjectFocus, 0, proc, 0, 0, skipOwnProcess)
				require.NotZero(t, eventHook, err)
				_, _, _ = procUnhookWinEvent.Call(eventHook)
			},
			match: func(e *event.Event) bool {
				return e.Type == event.SetWinEventHook && e.CurrentPid() &&
					e.Params.GetUint32ByName(params.WinEventMin) == eventObjectFocus &&
					e.GetParamAsString(params.WinEventFlags) == "SKIPOWNPROCESS" &&
					e.Params.GetUint64ByName(params.HookInstance) == uint64(eventHook) &&
					hasFrame(e, "user32.dll!setwineventhook")
			},
		},
		{
			name: "register raw input devices",
			gen: func(t *testing.T) {
				device := struct {
					usagePage, usage uint16
					flags            uint32
					target           uintptr
				}{usagePage: 1, usage: 6}
				r, _, err := procRegisterRawInput.Call(uintptr(unsafe.Pointer(&device)), 1, unsafe.Sizeof(device))
				require.NotZero(t, r, err)
			},
			match: func(e *event.Event) bool {
				return e.Type == event.RegisterRawInputDevices && e.CurrentPid() &&
					e.GetParamAsString(params.NTStatus) == "true" &&
					e.GetParamAsString(params.RawInputUsagePage) == "GENERIC" &&
					e.GetParamAsString(params.RawInputUsage) == "KEYBOARD" &&
					hasFrame(e, "user32.dll!registerrawinputdevices", "win32u.dll!ntuserregisterrawinputdevices")
			},
		},
		{
			name: "set windows hook",
			gen: func(t *testing.T) {
				proc := windows.NewCallback(func(code, wparam, lparam uintptr) uintptr {
					r, _, _ := procCallNextHookEx.Call(0, code, wparam, lparam)
					return r
				})
				hook, _, err := procSetWindowsHookExW.Call(keyboardLL, proc, 0, 0)
				require.NotZero(t, hook, err)
				_, _, _ = procUnhookWindowsHookEx.Call(hook)
			},
			match: func(e *event.Event) bool {
				return e.Type == event.SetWindowsHook && e.CurrentPid() &&
					e.GetParamAsString(params.HookType) == "KEYBOARD_LL" &&
					e.GetParamAsString(params.NTStatus) == "true" &&
					hasFrame(e, "user32.dll!setwindowshookex")
			},
		},
		{
			name: "get async key state",
			gen: func(t *testing.T) {
				// the event is published if the key state is polled
				// many times between the key press and the key release
				_, _, _ = procKeybdEvent.Call(unassignedKey, 0, 0, 0)
				for range 1000 {
					_, _, _ = procGetAsyncKeyState.Call(unassignedKey)
				}
				_, _, _ = procKeybdEvent.Call(unassignedKey, 0, keyUp, 0)
				_, _, _ = procGetAsyncKeyState.Call(unassignedKey)
			},
			match: func(e *event.Event) bool {
				return e.Type == event.GetAsyncKeyState && e.CurrentPid() && e.Tid == 0 &&
					e.Params.GetUint32ByName(params.KeyStateBackgroundCalls) > 1
			},
		},
	})
}

func TestProbeEvasionScanner(t *testing.T) {
	requireElevated(t)

	fixture := func(t *testing.T, name string) string {
		path, err := filepath.Abs(filepath.Join(fixturesDir, name, name+".exe"))
		require.NoError(t, err)
		require.FileExists(t, path, "build the fixtures with: task --taskfile probe/_fixtures/Taskfile.yml all")
		return path
	}
	direct := fixture(t, "direct-syscall")
	indirect := fixture(t, "indirect-syscall")

	cfg := integrationConfig(func(c *config.Config) {
		c.EventSource.EnableThreadEvents = true
		c.EventSource.EnableModuleEvents = true
		c.EventSource.EnableMemEvents = true
		c.EventSource.EnableNetEvents = true
		c.EventSource.EnableAuditAPIEvents = true
		c.EventSource.StackEnrichment = true
	})

	// the scanner inspects symbolized callstacks, so it must follow the symbolizer
	_, collector := startProbe(t, cfg, nil, func(psnap ps.Snapshotter) []EventHandler {
		scanner := evasion.NewScanner(evasion.Config{
			Enabled:               true,
			EnableDirectSyscall:   true,
			EnableIndirectSyscall: true,
		})
		return []EventHandler{newSymbolizer(t, cfg, psnap), scanner}
	})

	// let the rundown seed the state and populate module signature/file meta
	time.Sleep(time.Second * 20)

	run := func(path string) func(t *testing.T) {
		return func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second*30)
			defer cancel()
			require.NoError(t, exec.CommandContext(ctx, path).Run())
		}
	}

	detects := func(path string, flag event.Flags) func(e *event.Event) bool {
		image := strings.ToLower(filepath.Base(path))
		return func(e *event.Event) bool {
			if flag == event.DirectSyscall {
				return e.Type == event.VirtualAlloc && hasFrame(e, `\`+image) && hasFlag(e, flag)
			}
			return e.Type == event.SetThreadContext && hasFrame(e, `\`+image) && hasFlag(e, flag)
		}
	}

	runScenarios(t, collector, []scenario{
		{name: "direct syscall", gen: run(direct), match: detects(direct, event.DirectSyscall)},
		{name: "indirect syscall", gen: run(indirect), match: detects(indirect, event.IndirectSyscall)},
	})
}
