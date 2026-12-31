//go:build windows && !integration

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

package probe

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"expvar"
	"fmt"
	"os"
	"runtime"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	libetw "github.com/rabbitstack/fibratus/internal/etw"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/fs"
	"github.com/rabbitstack/fibratus/pkg/network"
	"github.com/rabbitstack/fibratus/pkg/pipeline"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/probehandlers"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/sys/etw"
	"github.com/rabbitstack/fibratus/pkg/util/device"
	"github.com/rabbitstack/fibratus/pkg/util/ports"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	yara "github.com/rabbitstack/fibratus/pkg/yara/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// recordingHandler keeps a copy of every dispatched event.
type recordingHandler struct {
	events []*event.Event
	err    error
}

func (h *recordingHandler) HandleEvent(e *event.Event) error {
	h.events = append(h.events, e.Clone())
	return h.err
}

func (*recordingHandler) ID() probehandlers.ID { return probehandlers.RuleEngine }

// fakePublisher mirrors Trace.Publish without a pipeline, so the outcome of
// ProcessEvent can be inspected synchronously.
type fakePublisher struct {
	t *testing.T
	// skipParse is set by tests only interested in whether the record was published
	skipParse bool
	events    []*event.Event
	err       error
}

func (f *fakePublisher) Publish(rec *etw.EventRecord, options ...PubOption) error {
	var opts PubOpts
	for _, opt := range options {
		opt(&opts)
	}
	evt := &event.Event{}
	switch {
	case opts.InitFunc != nil:
		opts.InitFunc(evt)
	case f.skipParse:
		evt.Type = event.TypeFromEventRecord(rec)
	default:
		require.NoError(f.t, evt.Parse(rec, &event.ParamDecoder{}))
	}
	if opts.MutateFunc != nil {
		opts.MutateFunc(evt)
	}
	// the record and its buffers are recycled once Publish returns
	f.events = append(f.events, evt.Clone())
	return f.err
}

func testConfig() *config.Config {
	cfg := &config.Config{}
	cfg.EventSource.Init()
	return cfg
}

// newTestProbe builds a probe whose trace sessions are never started.
func newTestProbe(t testing.TB, cfg *config.Config, psnap ps.Snapshotter) *Probe {
	t.Helper()
	p, err := New(context.Background(), psnap, cfg, nil)
	require.NoError(t, err)
	t.Cleanup(func() {
		p.pipeline.Close()
		p.cancelFunc()
	})
	return p
}

// newHandlerProbe builds a probe with a recording handler and a snapshotter
// that knows about every process.
func newHandlerProbe(t *testing.T, cfg *config.Config) (*Probe, *recordingHandler, *ps.SnapshotterMock) {
	t.Helper()
	psnap := new(ps.SnapshotterMock)
	psnap.On("Find", mock.Anything).Return(&pstypes.PS{Name: "svchost.exe"}, true)
	p := newTestProbe(t, cfg, psnap)
	h := &recordingHandler{}
	p.AddEventHandler(h)
	return p, h, psnap
}

// le lays out the values as a little-endian event buffer. Strings are encoded
// as null-terminated UTF-16.
func le(values ...any) []byte {
	var b bytes.Buffer
	for _, v := range values {
		if s, ok := v.(string); ok {
			v = append(utf16.Encode([]rune(s)), 0)
		}
		if err := binary.Write(&b, binary.LittleEndian, v); err != nil {
			panic(fmt.Sprintf("unsupported buffer value %T: %v", v, err))
		}
	}
	return b.Bytes()
}

func newRecord(t testing.TB, provider windows.GUID, opcode uint8, id uint16, buf []byte) *etw.EventRecord {
	t.Helper()
	b := bytes.Clone(buf)
	r := &etw.EventRecord{}
	r.Header.ProviderID = provider
	r.Header.EventDescriptor.Opcode = opcode
	r.Header.EventDescriptor.ID = id
	r.BufferLen = uint16(len(b))
	if len(b) > 0 {
		r.Buffer = uintptr(unsafe.Pointer(&b[0]))
	}
	// the record only references the buffer by address
	t.Cleanup(func() { runtime.KeepAlive(b) })
	return r
}

func fileRecord(t *testing.T, opcode uint8, buf []byte) *etw.EventRecord {
	t.Helper()
	return newRecord(t, event.FileEventGUID, opcode, 0, buf)
}

// createFileTimestamp and createFileTID match the ones carried by stackwalkBuf.
const (
	createFileTimestamp = uint64(250273540393)
	createFileTID       = uint32(7584)
)

func createFileRecord(t *testing.T, buf []byte) *etw.EventRecord {
	t.Helper()
	r := fileRecord(t, event.CreateFileID, buf)
	r.Header.Timestamp = createFileTimestamp
	r.Header.ThreadID = createFileTID
	return r
}

func irpOf(buf []byte) uint64 { return binary.LittleEndian.Uint64(buf) }

func fileOpEndRecord(t *testing.T, irp, extraInfo uint64, status uint32) *etw.EventRecord {
	t.Helper()
	r := fileRecord(t, event.FileOpEndID, le(irp, extraInfo, status))
	r.Header.Timestamp = createFileTimestamp + 10
	return r
}

func stackwalkRecord(t *testing.T, buf []byte) *etw.EventRecord {
	t.Helper()
	return newRecord(t, event.StackWalkEventGUID, event.StackWalkID, 0, buf)
}

// createFileBuf lays out the CreateFile payload.
func createFileBuf(irp, object uint64, options uint32, path string) []byte {
	return le(irp, object, uint32(4321), options, uint32(0), uint32(0), path)
}

// createFileObject is the file object of createBuf.
func createFileObject() uint64 { return binary.LittleEndian.Uint64(createBuf[8:]) }

const amcachePath = `\Device\HarddiskVolume3\WINDOWS\AppCompat\Programs\Amcache.hve`

// The raw buffers below are shared with the ETW approver fixtures.
var (
	createBuf = append([]byte{
		200, 7, 94, 150, 141, 215, 255, 255, // Irp
		80, 102, 11, 146, 141, 215, 255, 255, // FileObject
		136, 25, 0, 0, // ThreadId
		36, 128, 0, 3, // Options
		128, 0, 0, 0, // Attributes
		0, 0, 0, 0, // ShareAccess
	}, le(amcachePath)...)

	stackwalkBuf = []byte{
		41, 41, 119, 69, 58, 0, 0, 0, // Timestamp
		12, 15, 0, 0, // PID
		160, 29, 0, 0, // TID

		148, 12, 254, 189, 5, 248, 255, 255,
		175, 137, 229, 189, 5, 248, 255, 255,
		134, 47, 242, 189, 5, 248, 255, 255,
		36, 109, 255, 80, 5, 248, 255, 255,
		175, 186, 130, 79, 5, 248, 255, 255,
		160, 177, 130, 79, 5, 248, 255, 255,
		224, 104, 137, 79, 5, 248, 255, 255,
		59, 149, 250, 189, 5, 248, 255, 255,
		179, 148, 250, 189, 5, 248, 255, 255,
		59, 168, 73, 190, 5, 248, 255, 255,
		218, 136, 73, 190, 5, 248, 255, 255,
		227, 101, 73, 190, 5, 248, 255, 255,
		196, 202, 73, 190, 5, 248, 255, 255,
		85, 217, 43, 190, 5, 248, 255, 255,

		20, 69, 114, 9, 253, 127, 0, 0,
		31, 51, 25, 6, 253, 127, 0, 0,
		105, 96, 138, 36, 246, 127, 0, 0,
		109, 37, 146, 36, 246, 127, 0, 0,
		227, 37, 146, 36, 246, 127, 0, 0,
	}

	regOpenKeyBuf = append([]byte{
		248, 104, 16, 11, 5, 0, 0, 0, // InitialTime
		0, 0, 0, 0, 0, 0, 0, 0, // Status, Index
		144, 249, 47, 116, 139, 181, 255, 255, // KCB
	}, le(`Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\Capabilities`)...)

	regCreateKCBBuf = append([]byte{
		248, 104, 16, 11, 5, 0, 0, 0, // InitialTime
		0, 0, 0, 0, 0, 0, 0, 0, // Status, Index
		144, 249, 47, 116, 139, 181, 255, 255, // KCB
	}, le(`\REGISTRY\MACHINE`)...)
)

const stackwalkFrames = 19

func TestNew(t *testing.T) {
	t.Run("without stack enrichment", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		assert.Nil(t, p.linker)
		assert.NotNil(t, p.kernelTrace)
		assert.NotNil(t, p.userTrace)
		assert.NotNil(t, p.pipeline)
		assert.NotEqual(t, p.kernelTrace.SourceID(), p.userTrace.SourceID())
	})

	t.Run("with stack enrichment", func(t *testing.T) {
		cfg := testConfig()
		cfg.EventSource.StackEnrichment = true
		p := newTestProbe(t, cfg, new(ps.SnapshotterMock))
		require.NotNil(t, p.linker)
		assert.Same(t, p, p.linker.probe)
	})

	t.Run("can be built more than once", func(t *testing.T) {
		assert.NotPanics(t, func() {
			newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
			newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		})
		assert.NotNil(t, expvar.Get("probe"))
	})
}

// Stopping a session fails if somebody else already did.
func TestCloseWithoutSessions(t *testing.T) {
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("stops the sessions of a running sensor")
	}
	p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
	p.wg.Go(p.pipeline.Start)
	require.Error(t, p.Close())
	require.Error(t, p.ctx.Err())
	assert.Nil(t, p.pipeline.Acquire(pipeline.SourceKernel))
}

func TestPipelineLagFollowsFlushTimer(t *testing.T) {
	var tests = []struct {
		flush time.Duration
		want  time.Duration
	}{
		{0, 400 * time.Millisecond},
		{250 * time.Millisecond, 850 * time.Millisecond},
		{time.Second, 3100 * time.Millisecond},
		{2300 * time.Millisecond, 7 * time.Second},
	}

	for _, tt := range tests {
		t.Run(tt.flush.String(), func(t *testing.T) {
			assert.Equal(t, tt.want, pipelineLag(config.EventSourceConfig{FlushTimer: tt.flush}))
		})
	}
}

func userProviders(p *Probe) map[windows.GUID]bool {
	m := make(map[windows.GUID]bool)
	for _, provider := range p.userTrace.Trace.Providers {
		m[provider.GUID] = provider.EnableStacks
	}
	return m
}

func TestInitProviders(t *testing.T) {
	tests := []struct {
		name   string
		config func(c *config.Config)
		rules  []string
		want   []windows.GUID
	}{
		{
			name: "process provider is always enabled",
			want: []windows.GUID{etw.WindowsKernelProcessGUID},
		},
		{
			name: "providers from config",
			config: func(c *config.Config) {
				c.EventSource.EnableDNSEvents = true
				c.EventSource.EnableRegistryEvents = true
				c.EventSource.EnableAuditAPIEvents = true
			},
			want: []windows.GUID{etw.WindowsKernelProcessGUID, etw.WindowsKernelRegistryGUID, etw.DNSClientGUID, etw.KernelAuditAPICallsGUID},
		},
		{
			name: "rules take precedence over config",
			config: func(c *config.Config) {
				c.EventSource.EnableDNSEvents = true
				c.EventSource.EnableRegistryEvents = true
			},
			rules: []string{"evt.name = 'OpenProcess'"},
			want:  []windows.GUID{etw.WindowsKernelProcessGUID, etw.KernelAuditAPICallsGUID},
		},
		{
			name: "device provider from config",
			config: func(c *config.Config) {
				c.EventSource.EnableDeviceIOEvents = true
			},
			want: []windows.GUID{etw.WindowsKernelProcessGUID, etw.AttackSurfaceMonitorGUID},
		},
		{
			name:  "device provider from rules",
			rules: []string{"evt.name = 'CreateIoDevice'"},
			want:  []windows.GUID{etw.WindowsKernelProcessGUID, etw.AttackSurfaceMonitorGUID},
		},
		{
			name: "win32k provider from config",
			config: func(c *config.Config) {
				c.EventSource.EnableWin32kEvents = true
			},
			want: []windows.GUID{etw.WindowsKernelProcessGUID, etw.Win32kGUID},
		},
		{
			name:  "win32k provider from hook rules",
			rules: []string{"evt.name = 'SetWindowsHook' and evt.arg[filter_type] = 'KEYBOARD_LL'"},
			want:  []windows.GUID{etw.WindowsKernelProcessGUID, etw.Win32kGUID},
		},
		{
			name:  "win32k provider from input rules",
			rules: []string{"evt.name = 'GetAsyncKeyState'"},
			want:  []windows.GUID{etw.WindowsKernelProcessGUID, etw.Win32kGUID},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			if tt.config != nil {
				tt.config(cfg)
			}
			p := newTestProbe(t, cfg, new(ps.SnapshotterMock))
			if tt.rules != nil {
				applyRules(t, p, tt.rules...)
			}
			require.NoError(t, p.Init())

			got := userProviders(p)
			assert.Len(t, got, len(tt.want))
			for _, guid := range tt.want {
				assert.Contains(t, got, guid)
			}
		})
	}
}

func TestInitAuditAPICallstacks(t *testing.T) {
	for _, enrich := range []bool{true, false} {
		t.Run(fmt.Sprintf("stack enrichment %t", enrich), func(t *testing.T) {
			cfg := testConfig()
			cfg.EventSource.EnableAuditAPIEvents = true
			cfg.EventSource.StackEnrichment = enrich
			p := newTestProbe(t, cfg, new(ps.SnapshotterMock))
			require.NoError(t, p.Init())
			assert.Equal(t, enrich, userProviders(p)[etw.KernelAuditAPICallsGUID])
		})
	}
}

func TestNewLoadsDevicesInBackground(t *testing.T) {
	p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
	// New returns before the load completes, and the store fills up eventually
	require.Eventually(t, func() bool {
		return p.stats.IODevicesLoaded.Load() > 0
	}, 10*time.Second, 50*time.Millisecond)
	assert.Equal(t, uint32(p.deviceStore.Len()), p.stats.IODevicesLoaded.Load())
	assert.Zero(t, p.stats.IODevicesLoadFailures.Load())

	// the load goroutine is owned by the probe
	p.cancelFunc()
	p.wg.Wait()
}

func TestInitDeviceProvider(t *testing.T) {
	for _, enrich := range []bool{true, false} {
		t.Run(fmt.Sprintf("stack enrichment %t", enrich), func(t *testing.T) {
			cfg := testConfig()
			cfg.EventSource.StackEnrichment = enrich
			p := newTestProbe(t, cfg, new(ps.SnapshotterMock))
			applyRules(t, p, "evt.name in ('CreateIoDevice', 'DeviceIoControl')")
			require.NoError(t, p.Init())
			require.NotNil(t, p.deviceStore)

			var provider *libetw.ProviderInfo
			for i := range p.userTrace.Trace.Providers {
				if p.userTrace.Trace.Providers[i].GUID == etw.AttackSurfaceMonitorGUID {
					provider = &p.userTrace.Trace.Providers[i]
				}
			}
			require.NotNil(t, provider)
			assert.Equal(t, uint64(etw.AttackSurfaceKeyword), provider.Keywords)
			assert.Equal(t, uint8(etw.TraceLevelVerbose), provider.Level)
			assert.Equal(t, enrich, provider.EnableStacks)
		})
	}
}

func TestApplyRuleSetEnabledTypes(t *testing.T) {
	t.Run("nothing is dropped without rules", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		require.NoError(t, p.Init())
		assert.Nil(t, p.enabledEventTypes.Load())
		for _, typ := range event.AllTypes() {
			assert.True(t, isEnabled(p, typ), typ.String())
		}
	})

	t.Run("types absent from rules are dropped", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		applyRules(t, p, "evt.name in ('OpenProcess', 'Connect')")
		require.NoError(t, p.Init())

		for _, typ := range []event.Type{event.OpenProcess, event.Connect, event.CreateProcess, event.TerminateProcess,
			event.CreateThread, event.TerminateThread, event.LoadModule, event.UnloadModule, event.FileOpEnd, event.StackWalk} {
			assert.True(t, isEnabled(p, typ), "%s must be accepted", typ)
		}
		for _, typ := range []event.Type{event.CreateFile, event.WriteFile, event.RegSetValue, event.VirtualAlloc, event.MapViewOfSection} {
			assert.False(t, isEnabled(p, typ), "%s must be dropped", typ)
			// the configuration only holds what the user asked to drop
			assert.False(t, p.config.EventSource.HasDropType(typ))
		}
	})

	yaraTests := []struct {
		name string
		yara yara.Config
		drop bool
	}{
		{"yara scanning keeps the scanned types", yara.Config{Enabled: true}, false},
		{"yara skips", yara.Config{Enabled: true, SkipFiles: true, SkipMmaps: true, SkipAllocs: true, SkipRegistry: true}, true},
		{"yara disabled", yara.Config{}, true},
	}

	for _, tt := range yaraTests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Yara = tt.yara
			p := newTestProbe(t, cfg, new(ps.SnapshotterMock))
			applyRules(t, p)
			require.NoError(t, p.Init())
			for _, typ := range []event.Type{event.CreateFile, event.MapViewOfSection, event.VirtualAlloc, event.RegSetValue} {
				assert.Equal(t, tt.drop, !isEnabled(p, typ), typ.String())
			}
		})
	}
}

func TestToKernelEventFlags(t *testing.T) {
	const base = etw.Process | etw.Module | etw.Thread
	const file = etw.DiskFileIO | etw.FileIO | etw.FileIOInit

	tests := []struct {
		name string
		rule string
		yara yara.Config
		want etw.EventTraceFlags
	}{
		{name: "base flags", want: base},
		{name: "network", rule: "evt.name = 'Connect'", want: base | etw.NetTCPIP},
		{name: "file", rule: "evt.name = 'CreateFile'", want: base | file},
		{name: "vamap", rule: "evt.name = 'MapViewOfSection'", want: base | etw.VaMap},
		{name: "memory", rule: "evt.name = 'VirtualAlloc'", want: base | etw.VirtualAlloc},
		{name: "registry", rule: "evt.name = 'RegSetValue'", want: base | etw.Registry},
		{name: "yara", yara: yara.Config{Enabled: true}, want: base | file | etw.VaMap | etw.VirtualAlloc | etw.Registry},
		{name: "yara skips", yara: yara.Config{Enabled: true, SkipFiles: true, SkipMmaps: true, SkipAllocs: true, SkipRegistry: true}, want: base},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Probe{}
			p.config = &config.Config{Yara: tt.yara}
			rs := rules.NewRuleSet(nil)
			if tt.rule != "" {
				require.NoError(t, rs.AddRule(&policy.RuleDef{ID: "r", Name: "r", Condition: tt.rule}, nil))
			}
			assert.Equal(t, tt.want, p.toKernelEventFlags(rs))
		})
	}
}

func TestProcessEventDrops(t *testing.T) {
	t.Run("current process", func(t *testing.T) {
		defer func(drop bool) { event.DropCurrentProc = drop }(event.DropCurrentProc)
		event.DropCurrentProc = true

		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t, skipParse: true}
		r := fileRecord(t, event.ReadFileID, make([]byte, 40))
		r.Header.ProcessID = uint32(os.Getpid())

		require.NoError(t, p.ProcessEvent(r, pub))
		assert.Empty(t, pub.events)

		event.DropCurrentProc = false
		require.NoError(t, p.ProcessEvent(r, pub))
		assert.Len(t, pub.events, 1)
	})

	t.Run("drop type", func(t *testing.T) {
		cfg := testConfig()
		cfg.EventSource.AddDropType(event.CreateFile)
		p := newTestProbe(t, cfg, new(ps.SnapshotterMock))

		require.NoError(t, p.ProcessEvent(createFileRecord(t, createBuf), &fakePublisher{t: t}))
		assert.Empty(t, p.enqueuedIORequests)
	})

	t.Run("unknown event", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}
		require.NoError(t, p.ProcessEvent(newRecord(t, windows.GUID{Data1: 1}, 0, 0, nil), pub))
		assert.Empty(t, pub.events)
	})

	t.Run("registry key close", func(t *testing.T) {
		pub := &fakePublisher{t: t}
		rec := newRecord(t, event.RegistryEventGUID, event.RegCloseKeyID, 0, regOpenKeyBuf)

		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		require.NoError(t, p.ProcessEvent(rec, pub))
		applyRules(t, p, "evt.name = 'RegOpenKey'")
		require.NoError(t, p.ProcessEvent(rec, pub))
		assert.Empty(t, pub.events)

		cfg := testConfig()
		cfg.CapFile = "events.cap"
		require.NoError(t, newTestProbe(t, cfg, new(ps.SnapshotterMock)).ProcessEvent(rec, pub))
		assert.Empty(t, pub.events, "the replay of the capture ignores the event too")
	})
}

func TestProcessEventMmapRundown(t *testing.T) {
	var tests = []struct {
		name       string
		trackMmaps bool
		capFile    string
		published  int
	}{
		{"not tracked", false, "", 0},
		{"tracked", true, "", 1},
		{"capture", false, "events.cap", 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.EventSource.TrackMmaps = tt.trackMmaps
			cfg.CapFile = tt.capFile
			p := newTestProbe(t, cfg, new(ps.SnapshotterMock))
			pub := &fakePublisher{t: t, skipParse: true}

			require.NoError(t, p.ProcessEvent(fileRecord(t, event.MapViewSectionRundownID, make([]byte, 48)), pub))
			assert.Len(t, pub.events, tt.published)

			require.NoError(t, p.ProcessEvent(fileRecord(t, event.MapViewOfSectionID, make([]byte, 48)), pub))
			require.NoError(t, p.ProcessEvent(fileRecord(t, event.UnmapViewOfSectionID, make([]byte, 48)), pub))
			assert.Len(t, pub.events, tt.published+2)
		})
	}
}

func TestProcessEventPublisherError(t *testing.T) {
	p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
	pub := &fakePublisher{t: t, skipParse: true, err: errors.New("publish failed")}
	assert.ErrorIs(t, p.ProcessEvent(stackwalkRecord(t, stackwalkBuf), pub), pub.err)
}

func TestProcessEventEnqueuesIORequests(t *testing.T) {
	for _, opcode := range []uint8{event.CreateFileID, event.DeleteFileID} {
		t.Run(event.TypeFromEventRecord(fileRecord(t, opcode, createBuf)).String(), func(t *testing.T) {
			p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
			pub := &fakePublisher{t: t}
			buf := bytes.Clone(createBuf)

			require.NoError(t, p.ProcessEvent(fileRecord(t, opcode, buf), pub))
			assert.Empty(t, pub.events)
			require.Contains(t, p.enqueuedIORequests, irpOf(createBuf))

			// the ETW buffer is only valid until the callback returns
			clear(buf)
			req := p.enqueuedIORequests[irpOf(createBuf)]
			assert.Equal(t, irpOf(createBuf), req.rec.ReadUint64(0))
		})
	}
}

func TestProcessEventBoundsIORequests(t *testing.T) {
	p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
	pub := &fakePublisher{t: t}

	enqueue := func(irp, timestamp uint64) {
		r := createFileRecord(t, createFileBuf(irp, 1, 0, `\x`))
		r.Header.Timestamp = timestamp
		require.NoError(t, p.ProcessEvent(r, pub))
	}

	const n = maxEnqueuedIORequests * 2
	for irp := range uint64(n) {
		enqueue(irp+1, 1000+irp)
	}

	assert.Len(t, p.enqueuedIORequests, maxEnqueuedIORequests)
	assert.NotContains(t, p.enqueuedIORequests, uint64(1), "the oldest requests are evicted")
	require.Contains(t, p.enqueuedIORequests, uint64(n), "the newest request is accepted")

	// a reused IRP replaces the stale request without evicting another one
	oldest := uint64(n - maxEnqueuedIORequests + 1)
	enqueue(n, 5000)
	assert.Len(t, p.enqueuedIORequests, maxEnqueuedIORequests)
	assert.Contains(t, p.enqueuedIORequests, oldest)
	assert.Equal(t, uint64(5000), p.enqueuedIORequests[n].rec.Header.Timestamp)
}

func TestProcessEventFileState(t *testing.T) {
	p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
	pub := &fakePublisher{t: t}
	const object, fcb = uint64(0xffffa00012345678), uint64(0xffffb00012345678)

	require.NoError(t, p.ProcessEvent(fileRecord(t, event.FileRundownID, le(fcb, amcachePath)), pub))

	require.Contains(t, p.fcbPathSnapshot, fcb)
	assert.Equal(t, fs.GetDevMapper().Convert(amcachePath), p.fcbPathSnapshot[fcb].Path)
	assert.Equal(t, fs.Regular, p.fcbPathSnapshot[fcb].Type)
	assert.Equal(t, uint32(1), p.stats.FileRundowns.Load())

	p.filePathResolver[object] = FileInfo{Path: `C:\Temp\data.bin`, Type: fs.Regular}
	p.enqueuedDeleteOnClose[object] = ioRequest{}
	require.NoError(t, p.ProcessEvent(fileRecord(t, event.CloseFileID, le(uint64(0), object)), pub))

	assert.NotContains(t, p.filePathResolver, object)
	assert.NotContains(t, p.enqueuedDeleteOnClose, object)
	assert.Empty(t, pub.events, "state records are never published")
}

func TestProcessEventKCBState(t *testing.T) {
	p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
	pub := &fakePublisher{t: t}
	kcb := binary.LittleEndian.Uint64(regCreateKCBBuf[16:])
	rec := func(opcode uint8) *etw.EventRecord {
		return newRecord(t, event.RegistryEventGUID, opcode, 0, regCreateKCBBuf)
	}

	require.NoError(t, p.ProcessEvent(rec(event.RegCreateKCBID), pub))
	assert.Equal(t, kcbPath{path: `\REGISTRY\MACHINE`}, p.kcbPathResolver[kcb], "a root is formatted with the name")
	assert.Zero(t, p.stats.KCBRundowns.Load())

	require.NoError(t, p.ProcessEvent(rec(event.RegDeleteKCBID), pub))
	assert.NotContains(t, p.kcbPathResolver, kcb)

	require.NoError(t, p.ProcessEvent(rec(event.RegKCBRundownID), pub))
	assert.Contains(t, p.kcbPathResolver, kcb)
	assert.Equal(t, uint32(1), p.stats.KCBRundowns.Load())
	assert.Empty(t, pub.events)
}

func TestResolveKCBPath(t *testing.T) {
	const kcb = uint64(0xffffb58b742ff990)

	tests := []struct {
		name string
		kcbs map[uint64]string
		kcb  uint64
		path string
		want string
	}{
		{"full key name", nil, 0, `\REGISTRY\MACHINE\SYSTEM\Setup`, `HKEY_LOCAL_MACHINE\SYSTEM\Setup`},
		{"relative to known KCB", map[uint64]string{kcb: `\REGISTRY\MACHINE\SOFTWARE`}, kcb, `Microsoft`, `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft`},
		{"relative to a formatted KCB", map[uint64]string{kcb: `\REGISTRY\MACHINE\SOFTWARE\Microsoft`}, kcb, `Windows`, `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows`},
		{"empty name on a formatted KCB", map[uint64]string{kcb: `\REGISTRY\MACHINE\SOFTWARE\Microsoft`}, kcb, ``, `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\`},
		{"name that makes another root", map[uint64]string{kcb: `\REGISTRY\MACHINE`}, kcb, `SOFTWARE\CLASSES\CLSID`, `HKEY_CLASSES_ROOT\CLSID`},
		{"unknown KCB", nil, kcb, `Microsoft\Windows`, `Microsoft\Windows`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
			for k, v := range tt.kcbs {
				p.kcbPathResolver[k] = newKCBPath(v)
			}
			r := newRecord(t, event.RegistryEventGUID, event.RegOpenKeyID, 0, le(uint64(0), uint64(0), tt.kcb, tt.path))
			assert.Equal(t, tt.want, p.resolveKCBPath(r))
			// the second resolution is served from the string cache
			assert.Equal(t, tt.want, p.resolveKCBPath(r))
		})
	}
}

func BenchmarkResolveKCBPath(b *testing.B) {
	const kcb = uint64(0xffffb58b742ff990)
	tests := []struct{ name, base, path string }{
		{"value of an opened key", `\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer`, `ShellState`},
		{"key under the machine root", `\REGISTRY\MACHINE`, `SOFTWARE\Microsoft\Windows\CurrentVersion`},
	}
	for _, tt := range tests {
		b.Run(tt.name, func(b *testing.B) {
			p := newTestProbe(b, testConfig(), new(ps.SnapshotterMock))
			create := newRecord(b, event.RegistryEventGUID, event.RegCreateKCBID, 0, le(uint64(0), uint64(0), kcb, tt.base))
			require.NoError(b, p.ProcessEvent(create, &fakePublisher{}))
			r := newRecord(b, event.RegistryEventGUID, event.RegQueryValueID, 0, le(uint64(0), uint64(0), kcb, tt.path))
			b.ReportAllocs()
			for b.Loop() {
				_ = p.resolveKCBPath(r)
			}
		})
	}
}

func TestProcessEventRegistryPathParam(t *testing.T) {
	p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
	pub := &fakePublisher{t: t}

	require.NoError(t, p.ProcessEvent(newRecord(t, event.RegistryEventGUID, event.RegCreateKCBID, 0, regCreateKCBBuf), pub))
	require.NoError(t, p.ProcessEvent(newRecord(t, event.RegistryEventGUID, event.RegOpenKeyID, 0, regOpenKeyBuf), pub))

	require.Len(t, pub.events, 1)
	assert.Equal(t, `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\Capabilities`,
		pub.events[0].GetParamAsString(params.RegPath))
}

func TestCompleteIORequest(t *testing.T) {
	p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
	pub := &fakePublisher{t: t}

	require.NoError(t, p.ProcessEvent(createFileRecord(t, createBuf), pub))
	require.NoError(t, p.ProcessEvent(fileOpEndRecord(t, irpOf(createBuf), windows.FILE_OPEN, 0), pub))

	require.Len(t, pub.events, 1)
	e := pub.events[0]
	path := fs.GetDevMapper().Convert(amcachePath)

	assert.Equal(t, event.CreateFile, e.Type)
	assert.Equal(t, path, e.GetParamAsString(params.FilePath))
	assert.Equal(t, uint32(windows.FILE_OPEN), e.Params.GetUint32ByName(params.FileOperation))
	assert.Zero(t, e.Params.GetUint32ByName(params.NTStatus))
	assert.Equal(t, uint32(fs.Regular), e.Params.GetUint32ByName(params.FileType))
	assert.False(t, e.Params.Contains(params.Callstack))
	assert.Empty(t, p.enqueuedIORequests)
	assert.Equal(t, FileInfo{Path: path, Type: fs.Regular}, p.filePathResolver[createFileObject()])

	cached, ok := p.filePathStringCache.Lookup(createFileRecord(t, createBuf).ConsumeRawUTF16String(32))
	assert.True(t, ok)
	assert.Equal(t, path, cached)
}

func TestCompleteIORequestIgnoresUnrelatedFileOpEnd(t *testing.T) {
	t.Run("unknown IRP", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}
		require.NoError(t, p.ProcessEvent(fileOpEndRecord(t, 0xdead, windows.FILE_OPEN, 0), pub))
		assert.Empty(t, pub.events)
	})

	t.Run("completion older than the request", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}
		require.NoError(t, p.ProcessEvent(createFileRecord(t, createBuf), pub))

		end := fileOpEndRecord(t, irpOf(createBuf), windows.FILE_OPEN, 0)
		end.Header.Timestamp = createFileTimestamp - 1

		require.NoError(t, p.ProcessEvent(end, pub))
		assert.Empty(t, pub.events)
		assert.Len(t, p.enqueuedIORequests, 1)
	})
}

func TestCompleteIORequestReparse(t *testing.T) {
	tests := []struct {
		name     string
		ioStatus uint32
		want     FileInfo
	}{
		{"reparse", sys.IoReparse, FileInfo{IsReparse: true}},
		{"remount", sys.IoRemount, FileInfo{IsRemount: true}},
		{"reparse global", sys.IoReparseGlobal, FileInfo{IsReparseGlobal: true}},
		{"reparse tag", windows.IO_REPARSE_TAG_SYMLINK, FileInfo{ReparseTag: windows.IO_REPARSE_TAG_SYMLINK}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
			pub := &fakePublisher{t: t}
			options := uint32(windows.FILE_OPEN_IF)<<24 | windows.FILE_DELETE_ON_CLOSE

			require.NoError(t, p.ProcessEvent(createFileRecord(t, createFileBuf(1, 2, options, amcachePath)), pub))
			require.NoError(t, p.ProcessEvent(fileOpEndRecord(t, 1, uint64(tt.ioStatus), uint32(windows.STATUS_REPARSE)), pub))

			require.Len(t, pub.events, 1)
			assert.Equal(t, uint32(windows.FILE_OPEN_IF), pub.events[0].Params.GetUint32ByName(params.FileOperation),
				"the disposition requested by the caller is inherited")

			got := p.filePathResolver[2]
			tt.want.Path, tt.want.Type = got.Path, got.Type
			assert.Equal(t, tt.want, got)
			assert.Empty(t, p.enqueuedDeleteOnClose)
		})
	}
}

func TestCompleteIORequestTracksOpenedFiles(t *testing.T) {
	const irp, object = uint64(0x10), uint64(0x20)
	path := fs.GetDevMapper().Convert(amcachePath)

	tests := []struct {
		name    string
		status  windows.NTStatus
		tracked bool
	}{
		{"opened", windows.STATUS_SUCCESS, true},
		{"opened with informational status", windows.STATUS_OPLOCK_BREAK_IN_PROGRESS, true},
		{"missing file", windows.STATUS_OBJECT_NAME_NOT_FOUND, false},
		{"access denied", windows.STATUS_ACCESS_DENIED, false},
		{"stopped on symlink", windows.STATUS_STOPPED_ON_SYMLINK, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
			pub := &fakePublisher{t: t}
			// the address belonged to another file whose close event was lost
			p.filePathResolver[object] = FileInfo{Path: `C:\Temp\stale.txt`, Type: fs.Regular}

			require.NoError(t, p.ProcessEvent(createFileRecord(t, createFileBuf(irp, object, 0, amcachePath)), pub))
			require.NoError(t, p.ProcessEvent(fileOpEndRecord(t, irp, windows.FILE_OPEN, uint32(tt.status)), pub))

			require.Len(t, pub.events, 1, "the failed opens are published too")
			assert.Equal(t, path, pub.events[0].GetParamAsString(params.FilePath))
			if tt.tracked {
				assert.Equal(t, path, p.filePathResolver[object].Path)
			} else {
				assert.Empty(t, p.filePathResolver)
			}
		})
	}
}

func TestIORequestCallstack(t *testing.T) {
	want := stackwalkRecord(t, stackwalkBuf).ReadCallstack(16)

	t.Run("attached to the pending request", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}

		require.NoError(t, p.ProcessEvent(createFileRecord(t, createBuf), pub))
		require.NoError(t, p.ProcessEvent(stackwalkRecord(t, stackwalkBuf), pub))
		assert.Empty(t, pub.events, "the claimed stack walk doesn't enter the pipeline")
		require.Len(t, p.enqueuedIORequests[irpOf(createBuf)].stack, stackwalkFrames)

		require.NoError(t, p.ProcessEvent(fileOpEndRecord(t, irpOf(createBuf), windows.FILE_OPEN, 0), pub))
		require.Len(t, pub.events, 1)
		assert.Equal(t, []va.Address(want), callstackOf(pub.events[0]))
	})

	t.Run("repeated stack walk replaces the previous one", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}

		require.NoError(t, p.ProcessEvent(createFileRecord(t, createBuf), pub))
		require.NoError(t, p.ProcessEvent(stackwalkRecord(t, stackwalkBuf), pub))
		require.NoError(t, p.ProcessEvent(stackwalkRecord(t, stackwalkBuf[:24]), pub))

		assert.Len(t, p.enqueuedIORequests[irpOf(createBuf)].stack, 1)
	})

	t.Run("stack walk of another thread in the same tick is published", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}
		r := createFileRecord(t, createBuf)
		r.Header.ThreadID++

		require.NoError(t, p.ProcessEvent(r, pub))
		require.NoError(t, p.ProcessEvent(stackwalkRecord(t, stackwalkBuf), pub))

		assert.Nil(t, p.enqueuedIORequests[irpOf(createBuf)].stack)
		require.Len(t, pub.events, 1)
		assert.Equal(t, event.StackWalk, pub.events[0].Type)
	})

	t.Run("unrelated stack walk is published", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}
		r := createFileRecord(t, createBuf)
		r.Header.Timestamp++

		require.NoError(t, p.ProcessEvent(r, pub))
		require.NoError(t, p.ProcessEvent(stackwalkRecord(t, stackwalkBuf), pub))

		require.Len(t, pub.events, 1)
		assert.Equal(t, event.StackWalk, pub.events[0].Type)
	})
}

func TestCompleteDeleteIORequest(t *testing.T) {
	p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
	pub := &fakePublisher{t: t}
	const irp, object = uint64(0x10), uint64(0x20)
	p.filePathResolver[object] = FileInfo{Path: `C:\Temp\gone.txt`, Type: fs.Regular}

	// irp, object, key, extra info, tid, info class
	del := fileRecord(t, event.DeleteFileID, le(irp, object, uint64(0x30), uint64(0), uint32(1), uint32(13)))
	del.Header.Timestamp = createFileTimestamp
	del.Header.ThreadID = createFileTID

	require.NoError(t, p.ProcessEvent(del, pub))
	require.NoError(t, p.ProcessEvent(stackwalkRecord(t, stackwalkBuf), pub))
	require.NoError(t, p.ProcessEvent(fileOpEndRecord(t, irp, 0, uint32(windows.STATUS_ACCESS_DENIED)), pub))

	require.Len(t, pub.events, 1)
	e := pub.events[0]
	assert.Equal(t, event.DeleteFile, e.Type)
	assert.Equal(t, `C:\Temp\gone.txt`, e.GetParamAsString(params.FilePath))
	assert.Equal(t, uint32(windows.STATUS_ACCESS_DENIED), e.Params.GetUint32ByName(params.NTStatus))
	assert.Len(t, callstackOf(e), stackwalkFrames)
	assert.Empty(t, p.enqueuedIORequests)
}

func TestDeleteOnClose(t *testing.T) {
	const irp, object, key = uint64(0x10), uint64(0x20), uint64(0x30)
	options := uint32(windows.FILE_CREATE)<<24 | windows.FILE_DELETE_ON_CLOSE
	cleanup := func(t *testing.T) *etw.EventRecord {
		return fileRecord(t, event.CleanupFileID, le(uint64(0x11), object, key, uint32(1)))
	}

	t.Run("synthesizes the delete event on cleanup", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}

		require.NoError(t, p.ProcessEvent(createFileRecord(t, createFileBuf(irp, object, options, amcachePath)), pub))
		require.NoError(t, p.ProcessEvent(stackwalkRecord(t, stackwalkBuf), pub))
		require.NoError(t, p.ProcessEvent(fileOpEndRecord(t, irp, windows.FILE_CREATE, 0), pub))
		require.Contains(t, p.enqueuedDeleteOnClose, object)

		require.NoError(t, p.ProcessEvent(cleanup(t), pub))

		require.Len(t, pub.events, 2)
		e := pub.events[1]
		assert.Equal(t, event.DeleteFile, e.Type)
		assert.Equal(t, irp, e.Params.GetUint64ByName(params.FileIrpPtr))
		assert.Equal(t, object, e.Params.GetUint64ByName(params.FileObject))
		assert.Equal(t, key, e.Params.GetUint64ByName(params.FileKey))
		assert.Equal(t, uint64(windows.FILE_DELETE_ON_CLOSE), e.Params.GetUint64ByName(params.FileExtraInfo))
		assert.Equal(t, uint32(4321), e.Params.GetUint32ByName(params.ThreadID))
		assert.Equal(t, fs.GetDevMapper().Convert(amcachePath), e.GetParamAsString(params.FilePath))
		assert.Len(t, callstackOf(e), stackwalkFrames)
		assert.Empty(t, p.enqueuedDeleteOnClose)
	})

	t.Run("failed open is not tracked", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}

		require.NoError(t, p.ProcessEvent(createFileRecord(t, createFileBuf(irp, object, options, amcachePath)), pub))
		require.NoError(t, p.ProcessEvent(fileOpEndRecord(t, irp, 0, uint32(windows.STATUS_ACCESS_DENIED)), pub))
		require.NoError(t, p.ProcessEvent(cleanup(t), pub))

		assert.Len(t, pub.events, 1)
		assert.Empty(t, p.enqueuedDeleteOnClose)
	})

	t.Run("cleanup of a regular file is a noop", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}
		require.NoError(t, p.ProcessEvent(cleanup(t), pub))
		assert.Empty(t, pub.events)
	})
}

func TestFileInfoFromFCB(t *testing.T) {
	const object, key = uint64(0x20), uint64(0x30)
	const path = `C:\Temp\data.bin`

	// offset, irp, object, key, tid, size
	read := func(t *testing.T, object uint64) *etw.EventRecord {
		return fileRecord(t, event.ReadFileID, le(uint64(0), uint64(1), object, key, uint32(1), uint32(512), uint32(0), uint32(0)))
	}

	t.Run("resolved by object and backfilled by key", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}
		p.filePathResolver[object] = FileInfo{Path: path, Type: fs.Regular}

		require.NoError(t, p.ProcessEvent(read(t, object), pub))
		// the file object is gone, but the FCB is still known
		delete(p.filePathResolver, object)
		require.NoError(t, p.ProcessEvent(read(t, 0x99), pub))

		require.Len(t, pub.events, 2)
		for _, e := range pub.events {
			assert.Equal(t, path, e.GetParamAsString(params.FilePath))
			assert.Equal(t, uint32(fs.Regular), e.Params.GetUint32ByName(params.FileType))
		}
		assert.Zero(t, p.stats.FileObjectsUnresolved.Load())
	})

	t.Run("file opened before the trace starts", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}

		// the rundown identifies the file by its FCB, so the file object is never seen
		require.NoError(t, p.ProcessEvent(fileRecord(t, event.FileRundownID, le(key, amcachePath)), pub))
		require.NoError(t, p.ProcessEvent(read(t, object), pub))

		require.Len(t, pub.events, 1)
		assert.Equal(t, fs.GetDevMapper().Convert(amcachePath), pub.events[0].GetParamAsString(params.FilePath))
		assert.Zero(t, p.stats.FileObjectsUnresolved.Load())
	})

	t.Run("reused FCB of the rundown file", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}
		p.filePathResolver[object] = FileInfo{Path: path, Type: fs.Regular}

		require.NoError(t, p.ProcessEvent(fileRecord(t, event.FileRundownID, le(key, amcachePath)), pub))
		require.NoError(t, p.ProcessEvent(read(t, object), pub))
		// forget the recent FCBs, so only the rundown is left
		p.fcbPathResolver.Purge()
		require.NoError(t, p.ProcessEvent(read(t, 0x99), pub))

		require.Len(t, pub.events, 2)
		for _, e := range pub.events {
			assert.Equal(t, path, e.GetParamAsString(params.FilePath))
		}
	})

	t.Run("unresolved", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}

		require.NoError(t, p.ProcessEvent(read(t, object), pub))

		require.Len(t, pub.events, 1)
		assert.Empty(t, pub.events[0].GetParamAsString(params.FilePath))
		assert.Equal(t, uint64(1), p.stats.FileObjectsUnresolved.Load())
	})

	t.Run("file system control", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}
		p.filePathResolver[object] = FileInfo{Path: path, Type: fs.Regular}

		// irp, object, key, extra info, tid, control code
		fsctl := fileRecord(t, event.FsControlFileID, le(uint64(1), object, key, uint64(0), uint32(1), uint32(windows.FSCTL_SET_SPARSE)))
		require.NoError(t, p.ProcessEvent(fsctl, pub))

		require.Len(t, pub.events, 1)
		assert.Equal(t, path, pub.events[0].GetParamAsString(params.FilePath))
		assert.Equal(t, uint32(fs.Regular), pub.events[0].Params.GetUint32ByName(params.FileType))
		assert.Equal(t, "SET_SPARSE", pub.events[0].GetParamAsString(params.IoControlName))
	})

	t.Run("directory enumeration joins the file name", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		pub := &fakePublisher{t: t}
		p.filePathResolver[object] = FileInfo{Path: `C:\Temp`, Type: fs.Directory}

		// irp, object, key, tid, reserved, info class, reserved, pattern
		enum := fileRecord(t, event.EnumDirectoryID, le(uint64(1), object, key, uint32(1), uint32(0), uint32(37), uint32(0), `*.dll`))
		require.NoError(t, p.ProcessEvent(enum, pub))

		require.Len(t, pub.events, 1)
		assert.Equal(t, `C:\Temp\*.dll`, pub.events[0].GetParamAsString(params.FilePath))
	})
}

func TestFileInfoOfSectionViews(t *testing.T) {
	const object, key, base = uint64(0x20), uint64(0x30), uint64(0x7ffb313c0000)
	const path = `C:\Program Files\App\app.dll`

	view := func(t *testing.T, opcode uint8, typ uint32) *etw.EventRecord {
		// view base, file key, extra info, size, offset, process id
		return fileRecord(t, opcode, le(base, key, uint64(typ)<<52, uint64(0x20000), uint64(0), uint32(100)))
	}
	cleanup := func(t *testing.T, object uint64) *etw.EventRecord {
		return fileRecord(t, event.CleanupFileID, le(uint64(1), object, key, uint32(1)))
	}
	process := func(t *testing.T, p *Probe, recs ...*etw.EventRecord) []string {
		pub := &fakePublisher{t: t}
		for _, rec := range recs {
			require.NoError(t, p.ProcessEvent(rec, pub))
		}
		paths := make([]string, 0, len(pub.events))
		for _, e := range pub.events {
			paths = append(paths, e.GetParamAsString(params.FilePath))
		}
		return paths
	}

	t.Run("file opened before the trace starts", func(t *testing.T) {
		for _, typ := range []uint32{va.SectionData, va.SectionImage, va.SectionImageNoExecute} {
			p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
			p.fcbPathSnapshot[key] = FileInfo{Path: path, Type: fs.Regular}

			paths := process(t, p, view(t, event.MapViewOfSectionID, typ), view(t, event.UnmapViewOfSectionID, typ))

			assert.Equal(t, []string{path, path}, paths, "section type %#x", typ)
			assert.Zero(t, p.stats.FileObjectsUnresolved.Load())
		}
	})

	t.Run("image mapped before its file is closed", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		p.filePathResolver[object] = FileInfo{Path: path, Type: fs.Regular}

		// the loader opens the file, maps the image, and closes the file handle
		paths := process(t, p, view(t, event.MapViewOfSectionID, va.SectionImage), cleanup(t, object))
		assert.Equal(t, []string{""}, paths)
		assert.Equal(t, uint64(1), p.stats.FileObjectsUnresolved.Load())

		// the files accessed in the meantime don't evict the image
		for i := uint64(1); i <= 5000; i++ {
			p.setFileByFCB(key+i, FileInfo{Path: `C:\Temp\data.bin`})
		}
		paths = process(t, p, view(t, event.UnmapViewOfSectionID, va.SectionImage), view(t, event.MapViewOfSectionID, va.SectionImage))
		assert.Equal(t, []string{path, path}, paths)
	})

	t.Run("reused FCB", func(t *testing.T) {
		known := map[string]func(*Probe, FileInfo){
			"rundown": func(p *Probe, f FileInfo) { p.fcbPathSnapshot[key] = f },
			"file":    func(p *Probe, f FileInfo) { p.fcbPathResolver.Add(key, f) },
			"image":   func(p *Probe, f FileInfo) { p.mmapPathResolver.Add(key, f) },
		}
		for name, add := range known {
			p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
			add(p, FileInfo{Path: `C:\Temp\gone.dll`, Type: fs.Regular})
			p.filePathResolver[object] = FileInfo{Path: path, Type: fs.Regular}

			paths := process(t, p, cleanup(t, object), view(t, event.UnmapViewOfSectionID, va.SectionImage))

			assert.Equal(t, []string{path}, paths, name)
		}
	})

	t.Run("view that isn't backed by a file", func(t *testing.T) {
		for _, typ := range []uint32{va.SectionPagefile, va.SectionPhysical} {
			p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
			p.fcbPathSnapshot[key] = FileInfo{Path: path, Type: fs.Regular}

			paths := process(t, p, view(t, event.MapViewOfSectionID, typ))

			assert.Equal(t, []string{""}, paths, "section type %#x", typ)
			assert.Zero(t, p.stats.FileObjectsUnresolved.Load())
		}
	})

	t.Run("view without the FCB", func(t *testing.T) {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		p.filePathResolver[object] = FileInfo{Path: path, Type: fs.Regular}
		image := le(base, uint64(0), uint64(va.SectionImage)<<52, uint64(0x20000), uint64(0), uint32(100))

		paths := process(t, p,
			fileRecord(t, event.FileRundownID, le(uint64(0), amcachePath)),
			fileRecord(t, event.MapViewOfSectionID, image),
			fileRecord(t, event.CleanupFileID, le(uint64(1), object, uint64(0), uint32(1))),
			fileRecord(t, event.UnmapViewOfSectionID, image))

		assert.Equal(t, []string{"", ""}, paths)
	})
}

// TestProcessEventThroughPipeline exercises the real publisher, pipeline and
// sink with the CreateFile request lifecycle.
func TestProcessEventThroughPipeline(t *testing.T) {
	p, h, _ := newHandlerProbe(t, testConfig())

	require.NoError(t, p.ProcessEvent(createFileRecord(t, createBuf), p.kernelTrace))
	require.NoError(t, p.ProcessEvent(fileOpEndRecord(t, irpOf(createBuf), windows.FILE_OPEN, 0), p.kernelTrace))
	p.pipeline.Close() // drains the pending events

	require.Len(t, h.events, 1)
	assert.Equal(t, fs.GetDevMapper().Convert(amcachePath), h.events[0].GetParamAsString(params.FilePath))
	assert.ErrorIs(t, p.kernelTrace.Publish(stackwalkRecord(t, stackwalkBuf)), pipeline.ErrClosed)
}

// newEvent builds an event with the parameter slots of its type's schema, as the
// parser does. The probe only fills in slots that exist, so an event missing them
// would silently lose the attributes. The given parameters replace the slots with
// the same name or are appended.
// The kernel reports the views under the process they are mapped to.
func TestHandleEventAttributesViewsToCaller(t *testing.T) {
	const tid = uint32(7)
	view := event.NewParam(params.FileViewBase, params.Address, params.U64(0x5000))

	var tests = []struct {
		name   string
		owner  uint32
		known  bool
		target uint32
		want   uint32
	}{
		{"remote", 100, true, 200, 100},
		{"local", 200, true, 200, 200},
		{"unknown thread", 0, false, 200, 200},
		{"process without an id", 100, true, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.EventSource.TrackMmaps = true
			p, h, psnap := newHandlerProbe(t, cfg)
			psnap.On("FindThreadOwner", tid).Return(tt.owner, tt.known)
			psnap.On("AddMmap", tt.target, mock.Anything)
			psnap.On("RemoveMmap", tt.target, mock.Anything)

			for _, typ := range []event.Type{event.MapViewOfSection, event.UnmapViewOfSection} {
				e := newEvent(typ, tt.target, view, pidParam(tt.target))
				e.Tid = tid
				require.NoError(t, p.handleEvent(e))
			}

			require.Len(t, h.events, 2)
			for _, e := range h.events {
				assert.Equal(t, tt.want, e.PID)
				assert.Equal(t, tt.target, e.Params.GetPid())
			}
			psnap.AssertCalled(t, "Find", tt.want)
			if tt.target != 0 {
				psnap.AssertCalled(t, "AddMmap", tt.target, mock.Anything)
			}
			psnap.AssertCalled(t, "RemoveMmap", tt.target, mock.Anything)
		})
	}
}

func newEvent(typ event.Type, pid uint32, pars ...event.Param) *event.Event {
	e := &event.Event{Type: typ, PID: pid, Timestamp: baseTime.UnixNano()}
	e.Params = e.Params.Init(typ)
	for _, par := range pars {
		if i := e.Params.Index(par.Name()); i >= 0 {
			e.Params[i] = par
		} else {
			e.Params = append(e.Params, par)
		}
	}
	return e
}

func pidParam(pid uint32) event.Param {
	return event.NewParam(params.ProcessID, params.PID, params.U32(pid))
}

func strParam(name, v string) event.Param { return event.NewParam(name, params.String, params.Str(v)) }

func TestHandleEventDispatch(t *testing.T) {
	t.Run("attaches process state", func(t *testing.T) {
		p, h, _ := newHandlerProbe(t, testConfig())
		require.NoError(t, p.handleEvent(newEvent(event.ReadFile, 100)))
		require.Len(t, h.events, 1)
		require.NotNil(t, h.events[0].PS)
		assert.Equal(t, "svchost.exe", h.events[0].PS.Name)
	})

	t.Run("retains existing process state", func(t *testing.T) {
		p, h, _ := newHandlerProbe(t, testConfig())
		e := newEvent(event.ReadFile, 100)
		e.PS = &pstypes.PS{Name: "replayed.exe"}
		require.NoError(t, p.handleEvent(e))
		assert.Equal(t, "replayed.exe", h.events[0].PS.Name)
	})

	t.Run("excluded process", func(t *testing.T) {
		cfg := testConfig()
		cfg.EventSource.ExcludedProcesses = []string{"svchost.exe"}
		cfg.EventSource.Init()
		p, h, _ := newHandlerProbe(t, cfg)

		require.NoError(t, p.handleEvent(newEvent(event.ReadFile, 100)))
		assert.Empty(t, h.events)
	})

	t.Run("target process attributes", func(t *testing.T) {
		psnap := new(ps.SnapshotterMock)
		psnap.On("Find", uint32(100)).Return(&pstypes.PS{}, true)
		psnap.On("FindAndPut", uint32(200)).Return(&pstypes.PS{Name: "lsass.exe", Exe: `C:\Windows\System32\lsass.exe`})
		p := newTestProbe(t, testConfig(), psnap)
		h := &recordingHandler{}
		p.AddEventHandler(h)

		require.NoError(t, p.handleEvent(newEvent(event.OpenProcess, 100, pidParam(200))))

		require.Len(t, h.events, 1)
		assert.Equal(t, "lsass.exe", h.events[0].GetParamAsString(params.ProcessName))
		assert.Equal(t, `C:\Windows\System32\lsass.exe`, h.events[0].GetParamAsString(params.Exe))
	})

	t.Run("state events are only dispatched in capture mode", func(t *testing.T) {
		for _, capFile := range []string{"", "events.cap"} {
			cfg := testConfig()
			cfg.CapFile = capFile
			cfg.EventSource.TrackMmaps = true
			p, h, psnap := newHandlerProbe(t, cfg)
			psnap.On("AddMmap", mock.Anything, mock.Anything)

			require.NoError(t, p.handleEvent(newEvent(event.MapViewSectionRundown, 100, pidParam(100))))

			assert.Equal(t, capFile != "", len(h.events) == 1, "capture file %q", capFile)
			psnap.AssertNumberOfCalls(t, "AddMmap", 1)
		}
	})

	t.Run("handler error", func(t *testing.T) {
		p, h, _ := newHandlerProbe(t, testConfig())
		h.err = errors.New("handler failed")
		assert.ErrorIs(t, p.handleEvent(newEvent(event.ReadFile, 100)), h.err)

		p.Handle(newEvent(event.ReadFile, 100))
		assert.ErrorIs(t, <-p.errs, h.err)
	})

	t.Run("full error channel doesn't block the pipeline", func(t *testing.T) {
		p, h, _ := newHandlerProbe(t, testConfig())
		h.err = errors.New("handler failed")
		done := make(chan struct{})
		go func() {
			defer close(done)
			for range cap(p.errs) + 1 {
				p.Handle(newEvent(event.ReadFile, 100))
			}
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("Handle blocked on the error channel")
		}
	})
}

type testConsumer struct{ types []event.Type }

func (*testConsumer) ID() probehandlers.ID           { return probehandlers.Aggregator }
func (*testConsumer) ChanSize() int                  { return 1 }
func (*testConsumer) HandleEvent(*event.Event) error { return nil }
func (c *testConsumer) EventTypes() []event.Type     { return c.types }

func TestHandleEventRoutesToConsumers(t *testing.T) {
	p, _, _ := newHandlerProbe(t, testConfig())
	require.NoError(t, p.AddEventConsumer(&testConsumer{types: []event.Type{event.ReadFile}}))
	c := p.consumers[0]

	e := newEvent(event.ReadFile, 100)
	require.NoError(t, p.handleEvent(e))
	require.NoError(t, p.handleEvent(newEvent(event.CloseFile, 100)))
	require.NoError(t, p.handleEvent(e)) // the channel is full

	require.Len(t, c.eventCh, 1)
	assert.NotSame(t, e, <-c.eventCh, "consumers receive a copy")
	assert.Equal(t, int64(1), c.eventDropped.Load())
}

// Consumers only subscribe to state events while capturing, as those events
// are otherwise never dispatched.
func TestAddEventConsumerStateEvents(t *testing.T) {
	require.True(t, event.CloseFile.OnlyState())

	for _, capturing := range []bool{false, true} {
		t.Run(fmt.Sprintf("capture %t", capturing), func(t *testing.T) {
			cfg := testConfig()
			if capturing {
				cfg.CapFile = "fake.cap"
			}
			p, _, _ := newHandlerProbe(t, cfg)
			require.NoError(t, p.AddEventConsumer(&testConsumer{types: []event.Type{event.CloseFile, event.ReadFile}}))
			require.Len(t, p.consumers, 1)

			assert.Len(t, p.eventConsumers[event.ReadFile], 1)
			assert.Equal(t, capturing, len(p.eventConsumers[event.CloseFile]) == 1)
		})
	}
}

func TestHandleEventStackEnrichment(t *testing.T) {
	cfg := testConfig()
	cfg.EventSource.StackEnrichment = true

	// ts, pid, tid, return addresses
	stackwalk := func(e *event.Event) *event.Event {
		s := &event.Event{}
		require.NoError(t, s.Parse(stackwalkRecord(t, le(e.SystemTime(), e.PID, e.Tid, uint64(0x1000), uint64(0x2000))), &event.ParamDecoder{}))
		return s
	}

	t.Run("event waits for its stack walk", func(t *testing.T) {
		p, h, _ := newHandlerProbe(t, cfg)
		e := newEvent(event.CreateFile, 100)

		require.NoError(t, p.handleEvent(e))
		require.Empty(t, h.events)
		require.NoError(t, p.handleEvent(stackwalk(e)))

		require.Len(t, h.events, 1)
		assert.Equal(t, event.CreateFile, h.events[0].Type, "the stack walk itself is never dispatched")
		assert.Equal(t, []va.Address{0x1000, 0x2000}, callstackOf(h.events[0]))
	})

	t.Run("early stack walk", func(t *testing.T) {
		p, h, _ := newHandlerProbe(t, cfg)
		e := newEvent(event.CreateFile, 100)

		require.NoError(t, p.handleEvent(stackwalk(e)))
		require.NoError(t, p.handleEvent(e))

		require.Len(t, h.events, 1)
		assert.Len(t, callstackOf(h.events[0]), 2)
	})

	t.Run("event with callstack is dispatched at once", func(t *testing.T) {
		p, h, _ := newHandlerProbe(t, cfg)
		e := newEvent(event.CreateFile, 100, event.NewParam(params.Callstack, params.Slice, params.Addresses(testStack())))
		require.NoError(t, p.handleEvent(e))
		assert.Len(t, h.events, 1)
		assert.Empty(t, p.linker.buckets)
	})

	t.Run("event not eligible for stack enrichment", func(t *testing.T) {
		p, h, _ := newHandlerProbe(t, cfg)
		require.NoError(t, p.handleEvent(newEvent(event.ReadFile, 100)))
		assert.Len(t, h.events, 1)
	})

	t.Run("later events evict expired entries", func(t *testing.T) {
		p, h, _ := newHandlerProbe(t, cfg)
		require.NoError(t, p.handleEvent(newEvent(event.CreateFile, 100)))

		later := newEvent(event.ReadFile, 100)
		later.Timestamp = baseTime.Add(maxStackWait).UnixNano()
		require.NoError(t, p.handleEvent(later))

		require.Len(t, h.events, 2)
		assert.Equal(t, event.CreateFile, h.events[0].Type)
		assert.Equal(t, event.ReadFile, h.events[1].Type)
	})

	t.Run("stack walk without linker is ignored", func(t *testing.T) {
		p, h, _ := newHandlerProbe(t, testConfig())
		require.NoError(t, p.handleEvent(stackwalk(newEvent(event.CreateFile, 100))))
		assert.Empty(t, h.events)
	})
}

func TestHandleEventProcessState(t *testing.T) {
	t.Run("create process", func(t *testing.T) {
		p, h, psnap := newHandlerProbe(t, testConfig())
		psnap.On("AddProcess", mock.Anything).Return(nil)
		psnap.On("Contains", mock.Anything).Return(&pstypes.PS{}, true)

		e := newEvent(event.CreateProcess, 200, pidParam(200),
			strParam(params.ProcessName, "svchost.exe"),
			strParam(params.Cmdline, `"%SystemRoot%\system32\svchost.exe" -k netsvcs`))
		require.NoError(t, p.handleEvent(e))

		require.Len(t, h.events, 1)
		exe := h.events[0].GetParamAsString(params.Exe)
		assert.NotContains(t, exe, `"`)
		assert.NotContains(t, exe, "%")
		assert.Contains(t, exe, `svchost.exe`)
		assert.True(t, h.events[0].Params.Contains(params.StartTime))
	})

	t.Run("snapshotter error is reported", func(t *testing.T) {
		p, h, psnap := newHandlerProbe(t, testConfig())
		failure := errors.New("add process failed")
		psnap.On("AddProcess", mock.Anything).Return(failure)
		psnap.On("Contains", mock.Anything).Return(&pstypes.PS{}, true)

		err := p.handleEvent(newEvent(event.CreateProcess, 200, pidParam(200), strParam(params.ProcessName, "a.exe")))

		assert.ErrorIs(t, err, failure)
		assert.Len(t, h.events, 1, "the event is still dispatched")
	})

	t.Run("terminate process", func(t *testing.T) {
		p, h, psnap := newHandlerProbe(t, testConfig())
		psnap.On("RemoveProcess", uint32(200)).Once()
		require.NoError(t, p.handleEvent(newEvent(event.TerminateProcess, 200, pidParam(200))))
		assert.Len(t, h.events, 1)
		psnap.AssertExpectations(t)
	})

	t.Run("threads", func(t *testing.T) {
		p, _, psnap := newHandlerProbe(t, testConfig())
		psnap.On("FindAndPut", uint32(200)).Return(&pstypes.PS{})
		psnap.On("AddThread", mock.MatchedBy(func(th pstypes.Thread) bool { return th.Pid == 200 && th.Tid == 7 })).Once()
		psnap.On("RemoveThread", uint32(200), uint32(7)).Once()
		psnap.On("Contains", mock.Anything).Return(&pstypes.PS{}, true)
		tid := event.NewParam(params.ThreadID, params.TID, params.U32(7))

		require.NoError(t, p.handleEvent(newEvent(event.CreateThread, 200, pidParam(200), tid)))
		require.NoError(t, p.handleEvent(newEvent(event.TerminateThread, 200, pidParam(200), tid)))
		psnap.AssertExpectations(t)
	})

	t.Run("internal module load", func(t *testing.T) {
		p, h, psnap := newHandlerProbe(t, testConfig())
		psnap.On("AddModule", uint32(200), mock.Anything).Once()
		psnap.On("Contains", mock.Anything).Return(&pstypes.PS{}, true)
		require.NoError(t, p.handleEvent(newEvent(event.LoadModuleInternal, 200, pidParam(200))))
		psnap.AssertCalled(t, "AddModule", uint32(200), mock.Anything)
		assert.Empty(t, h.events, "state events are not dispatched")
	})

	t.Run("module unload", func(t *testing.T) {
		const base = va.Address(0x7ff600000000)
		for _, tt := range []struct{ paramPID, wantPID uint32 }{{200, 200}, {0, 100}} {
			p, _, psnap := newHandlerProbe(t, testConfig())
			psnap.On("RemoveModule", tt.wantPID, base).Once()
			e := newEvent(event.UnloadModule, 100, pidParam(tt.paramPID),
				event.NewParam(params.ModuleBase, params.Address, params.U64(base.Uint64())))
			require.NoError(t, p.handleEvent(e))
			psnap.AssertExpectations(t)
		}
	})

	t.Run("view of section", func(t *testing.T) {
		cfg := testConfig()
		cfg.EventSource.TrackMmaps = true
		p, _, psnap := newHandlerProbe(t, cfg)
		psnap.On("AddMmap", uint32(100), mock.Anything).Once()
		psnap.On("FindThreadOwner", mock.Anything).Return(uint32(0), false)
		psnap.On("RemoveMmap", uint32(100), va.Address(0x5000)).Once()
		view := event.NewParam(params.FileViewBase, params.Address, params.U64(0x5000))

		require.NoError(t, p.handleEvent(newEvent(event.MapViewOfSection, 100, view, pidParam(100))))
		require.NoError(t, p.handleEvent(newEvent(event.UnmapViewOfSection, 100, view, pidParam(100))))
		psnap.AssertExpectations(t)

		// the process that is being created doesn't have an id yet
		require.NoError(t, p.handleEvent(newEvent(event.MapViewOfSection, 0, view, pidParam(0))))
		psnap.AssertNumberOfCalls(t, "AddMmap", 1)

		// the events are still delivered if the mappings are not tracked
		p, h, psnap := newHandlerProbe(t, testConfig())
		psnap.On("FindThreadOwner", mock.Anything).Return(uint32(0), false)
		require.NoError(t, p.handleEvent(newEvent(event.MapViewOfSection, 100, view, pidParam(100))))
		require.NoError(t, p.handleEvent(newEvent(event.UnmapViewOfSection, 100, view, pidParam(100))))
		assert.Len(t, h.events, 2)
		psnap.AssertNotCalled(t, "AddMmap", mock.Anything, mock.Anything)
		psnap.AssertNotCalled(t, "RemoveMmap", mock.Anything, mock.Anything)
	})
}

func TestHandleRegSetValue(t *testing.T) {
	const subkey = `Software\FibratusProbeTest`

	// registry events carry native key names
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	nativeKey := `\REGISTRY\USER\` + user.User.Sid.String() + `\` + subkey

	setValue := func(path, value string) *event.Event {
		// the name of the value is already a part of the path
		return newEvent(event.RegSetValue, 100, strParam(params.RegPath, path+`\`+value), strParam(params.RegValue, value))
	}

	t.Run("merges the captured data of the internal event", func(t *testing.T) {
		p, h, _ := newHandlerProbe(t, testConfig())

		internal := newEvent(event.RegSetValueInternal, 100, strParam(params.RegValue, "Run"),
			event.NewParam(params.RegValueType, params.Uint32, params.U32(registry.SZ)),
			strParam(params.RegData, "calc.exe"))
		require.NoError(t, p.handleEvent(internal))
		require.Empty(t, h.events)

		require.NoError(t, p.handleEvent(setValue(`HKEY_CURRENT_USER\`+subkey, "Run")))

		require.Len(t, h.events, 1)
		assert.Equal(t, `HKEY_CURRENT_USER\`+subkey+`\Run`, h.events[0].GetParamAsString(params.RegPath))
		assert.Equal(t, "calc.exe", h.events[0].GetParamAsString(params.RegData))
		assert.Equal(t, uint32(registry.SZ), h.events[0].Params.GetUint32ByName(params.RegValueType))
		assert.Zero(t, p.enqueuedRegSetValues.Len(), "the internal event is consumed")
	})

	t.Run("falls back to the registry API", func(t *testing.T) {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, subkey, registry.ALL_ACCESS)
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = k.Close()
			_ = registry.DeleteKey(registry.CURRENT_USER, subkey)
		})
		require.NoError(t, k.SetDWordValue("Dword", 42))
		require.NoError(t, k.SetStringValue("String", "fibratus"))

		p, h, _ := newHandlerProbe(t, testConfig())
		require.NoError(t, p.handleEvent(setValue(nativeKey, "Dword")))
		require.NoError(t, p.handleEvent(setValue(nativeKey, "String")))
		require.NoError(t, p.handleEvent(setValue(`HKEY_CURRENT_USER\`+subkey, "String")))

		require.Len(t, h.events, 3)
		assert.Equal(t, "fibratus", h.events[2].GetParamAsString(params.RegData), "the path is formatted")
		assert.Equal(t, uint32(42), h.events[0].Params.GetUint32ByName(params.RegData))
		assert.Equal(t, "fibratus", h.events[1].GetParamAsString(params.RegData))
	})

	t.Run("the path of a value without a name ends with a separator", func(t *testing.T) {
		k, _, err := registry.CreateKey(registry.CURRENT_USER, subkey, registry.ALL_ACCESS)
		require.NoError(t, err)
		t.Cleanup(func() {
			_ = k.Close()
			_ = registry.DeleteKey(registry.CURRENT_USER, subkey)
		})
		require.NoError(t, k.SetStringValue("", "default"))

		p, h, _ := newHandlerProbe(t, testConfig())
		require.NoError(t, p.handleEvent(setValue(`HKEY_CURRENT_USER\`+subkey, "")))
		assert.Equal(t, `HKEY_CURRENT_USER\`+subkey+`\`, h.events[0].GetParamAsString(params.RegPath))
		assert.Equal(t, "default", h.events[0].GetParamAsString(params.RegData))
	})

	for _, tt := range []struct{ name, path string }{
		{"missing value", nativeKey},
		{"missing key", nativeKey + `Missing`},
		{"sandboxed hive", `\REGISTRY\WC\Silo`},
	} {
		t.Run(tt.name+" is not an error", func(t *testing.T) {
			p, h, _ := newHandlerProbe(t, testConfig())
			require.NoError(t, p.handleEvent(setValue(tt.path, "Nope")))
			require.Len(t, h.events, 1)
			assert.False(t, h.events[0].Params.Contains(params.RegData))
		})
	}
}

func TestHandleVirtualAlloc(t *testing.T) {
	addr, err := windows.VirtualAlloc(0, 4096, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE)
	require.NoError(t, err)
	t.Cleanup(func() { _ = windows.VirtualFree(addr, 0, windows.MEM_RELEASE) })

	p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
	pid := uint32(os.Getpid())
	e := &event.Event{Type: event.VirtualAlloc, PID: pid}
	e.Params = e.Params.Init(event.VirtualAlloc)
	e.SetParam(params.MemBaseAddress, params.U64(uint64(addr)))
	e.SetParam(params.ProcessID, params.U32(pid))

	p.handleVirtualAlloc(e)

	assert.Equal(t, va.MemPrivate, e.Params.GetUint32ByName(params.MemPageType))
	assert.Equal(t, "RW", e.GetParamAsString(params.MemProtectMask))
}

func TestResolvePortName(t *testing.T) {
	tests := []struct {
		name  string
		proto network.L4Proto
		sport uint16
		dport uint16
		want  [2]string
	}{
		{"tcp", network.TCP, 22, 443, [2]string{ports.TCPPortNames[22], ports.TCPPortNames[443]}},
		{"udp", network.UDP, 123, 53, [2]string{ports.UDPPortNames[123], ports.UDPPortNames[53]}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NotEmpty(t, tt.want[0])
			require.NotEmpty(t, tt.want[1])
			e := newEvent(event.Connect, 100,
				event.NewParam(params.NetL4Proto, params.Uint32, params.U32(uint32(tt.proto))),
				event.NewParam(params.NetSport, params.Port, params.U16(tt.sport)),
				event.NewParam(params.NetDport, params.Port, params.U16(tt.dport)))
			(&Probe{}).resolvePortName(e)
			assert.Equal(t, tt.want[0], e.GetParamAsString(params.NetSportName))
			assert.Equal(t, tt.want[1], e.GetParamAsString(params.NetDportName))
		})
	}
}

const (
	shadowCopyDevice = `\Device\HarddiskVolumeShadowCopy3`
	// shadowCopyHash is the tail hash reported by Ast.IoctlCalled for the shadow copy device
	shadowCopyHash = uint64(7454799432968230557)
)

// deviceRecord builds the AttackSurfaceMonitor record whose TraceLogging
// schema carries the given event name.
func deviceRecord(t *testing.T, name string, buf []byte) *etw.EventRecord {
	t.Helper()
	r := newRecord(t, event.AttackSurfaceEventGUID, 0, 0, buf)
	schema := append([]byte{0x20, 0x00, 0x00}, name+"\x00"...)
	r.ExtendedDataCount = 1
	r.ExtendedData = &etw.EventHeaderExtendedDataItem{
		ExtType:  etw.EventHeaderExtTypeEventSchemaTL,
		DataSize: uint16(len(schema)),
		DataPtr:  uint64(uintptr(unsafe.Pointer(&schema[0]))),
	}
	t.Cleanup(func() { runtime.KeepAlive(schema) })
	return r
}

func TestProcessEventDeviceIoControl(t *testing.T) {
	const devObject = uint64(0xffffd50f3a7ec2f0)

	p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
	p.deviceStore = device.NewStore()
	pub := &fakePublisher{t: t}

	// the I/O control request to an unknown device has no name
	ioctl := le(uint64(0x80000000), devObject, uint32(0x2d1400), shadowCopyHash, uint32(50))
	require.NoError(t, p.ProcessEvent(deviceRecord(t, "Ast.IoctlCalled", ioctl), pub))
	require.Len(t, pub.events, 1)
	assert.Equal(t, event.DeviceIoControl, pub.events[0].Type)
	assert.False(t, pub.events[0].Params.Contains(params.DeviceName))
	assert.Equal(t, uint64(1), p.stats.IODevicesUnresolved.Load())

	// the created device is registered and published
	name := utf16.Encode([]rune(shadowCopyDevice))
	created := le(uint64(0x80000000), uint16(len(name)*2), name, uint32(0x07), uint32(0x100), devObject)
	require.NoError(t, p.ProcessEvent(deviceRecord(t, "Ast.DeviceCreated", created), pub))
	require.Len(t, pub.events, 2)
	assert.Equal(t, event.CreateIoDevice, pub.events[1].Type)
	assert.Equal(t, shadowCopyDevice, pub.events[1].GetParamAsString(params.DeviceName))

	require.NoError(t, p.ProcessEvent(deviceRecord(t, "Ast.IoctlCalled", ioctl), pub))
	require.Len(t, pub.events, 3)
	assert.Equal(t, shadowCopyDevice, pub.events[2].GetParamAsString(params.DeviceName))
	assert.Equal(t, uint32(0x2d1400), pub.events[2].Params.GetUint32ByName(params.IoControlCode))
	assert.Equal(t, devObject, pub.events[2].Params.GetUint64ByName(params.DeviceObject))
}
