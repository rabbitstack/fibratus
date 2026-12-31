/*
 * Copyright 2021-present by Nedim Sabic Sabic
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

package yara

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/probe"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/signature"
	"github.com/rabbitstack/fibratus/pkg/util/testutil"
	"github.com/rabbitstack/fibratus/pkg/yara/client"
	"github.com/rabbitstack/fibratus/pkg/yara/config"
	ytypes "github.com/rabbitstack/fibratus/pkg/yara/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// recorder collects the scans and the alerts.
type recorder struct {
	mu     sync.Mutex
	scans  []*client.Scan
	alerts []alertsender.Alert
	// kills are the ended processes, and killErr is what KillProcess returns
	kills   []kill
	killErr error
}

type kill struct {
	rule string
	pid  uint32
	// alerts is the number of alerts that were sent before
	alerts int
}

func (r *recorder) KillProcess(rule string, proc *pstypes.PS) error {
	r.kills = append(r.kills, kill{rule, proc.PID, len(r.alerts)})
	return r.killErr
}

func (r *recorder) Submit(scan *client.Scan) bool {
	r.scans = append(r.scans, scan)
	return true
}

func (r *recorder) SendAlert(alert alertsender.Alert) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.alerts = append(r.alerts, alert)
}

func (r *recorder) takeAlerts() []alertsender.Alert {
	r.mu.Lock()
	defer r.mu.Unlock()
	alerts := r.alerts
	r.alerts = nil
	return alerts
}

var (
	target = &pstypes.PS{PID: 700, Name: "target.exe", Exe: `C:\Temp\target.exe`, StartTime: time.Unix(1000, 0)}
	actor  = &pstypes.PS{PID: 800, Name: "actor.exe", Exe: `C:\Temp\actor.exe`, StartTime: time.Unix(900, 0)}
	limits = config.Scanner{MemoryLimit: 512 << 20, CPULimit: 100}
)

func newSnapshotter() *ps.SnapshotterMock {
	psnap := new(ps.SnapshotterMock)
	for _, proc := range []*pstypes.PS{target, actor} {
		psnap.On("Find", proc.PID).Return(proc, true)
		psnap.On("Contains", proc.PID).Return(proc, true)
	}
	unknown := (*pstypes.PS)(nil)
	for _, pid := range []uint32{900, uint32(os.Getpid())} {
		psnap.On("Find", pid).Return(unknown, false)
		psnap.On("Contains", pid).Return(unknown, false)
	}
	return psnap
}

func newTestScanner(t *testing.T, cfg config.Config) (*Scanner, *recorder) {
	t.Helper()
	signature.InitStore()
	cfg.Scanner = limits
	rec := new(recorder)
	s, err := NewScanner(newSnapshotter(), rec, rec, cfg)
	require.NoError(t, err)
	s.scans = rec
	return s, rec
}

func pid(n uint32) event.Param { return event.NewParam(params.ProcessID, params.PID, params.U32(n)) }

func str(name, value string) event.Param {
	return event.NewParam(name, params.String, params.Str(value))
}

func u32(name string, value uint32) event.Param {
	return event.NewParam(name, params.Uint32, params.U32(value))
}

func boolean(name string) event.Param { return event.NewParam(name, params.Bool, params.Boolean(true)) }

func status(code windows.NTStatus) event.Param {
	return event.NewParam(params.NTStatus, params.Status, params.U32(uint32(code)))
}

func newEvent(typ event.Type, proc *pstypes.PS, ps ...event.Param) *event.Event {
	return testutil.MakeEvent(typ, testutil.WithPID(proc.PID), testutil.WithPS(proc), testutil.WithParams(ps...))
}

func alloc(protect uint32) *event.Event {
	return newEvent(event.VirtualAlloc, actor, pid(target.PID), u32(params.MemProtect, protect))
}

func view(protect uint32, size uint64, path string) *event.Event {
	return newEvent(event.MapViewOfSection, actor, pid(target.PID), u32(params.MemProtect, protect),
		event.NewParam(params.FileViewSize, params.Uint64, params.U64(size)), str(params.FilePath, path))
}

func file(path string, ps ...event.Param) *event.Event {
	return newEvent(event.CreateFile, actor, append(ps, str(params.FilePath, path))...)
}

func regValue(typ uint32, data []byte) *event.Event {
	return newEvent(event.RegSetValue, actor, u32(params.RegValueType, typ), event.NewParam(params.RegData, params.Binary, params.Bin(data)))
}

// padded returns the text followed by zeros.
func padded(text string, size int) []byte {
	b := make([]byte, size)
	copy(b, text)
	return b
}

func module(path string, checksum uint32) *event.Event {
	return newEvent(event.LoadModule, actor, str(params.ModulePath, path), u32(params.ModuleCheckSum, checksum))
}

func TestScannerSignals(t *testing.T) {
	process := client.Target{PID: target.PID, StartTime: target.StartTime}
	creator := client.Target{PID: actor.PID, StartTime: actor.StartTime}
	const dll = `C:\Temp\a.dll`
	const trusted = `C:\Windows\System32\kernel32.dll`

	signature.InitStore()
	signature.GetSignatures().PutSignature(signature.MakeKey(dll, 0, 1, 0), signature.TypeNone, 0)
	signature.GetSignatures().PutSignature(signature.MakeKey(trusted, 0, 2, 0), signature.TypeEmbedded, signature.LevelWindows)
	unbacked := module(trusted, 2)
	unbacked.Callstack = callstack.Callstack{callstack.Frame{Addr: 0x1000, Module: "unbacked"}}
	system := alloc(windows.PAGE_EXECUTE_READWRITE)
	system.PID = systemPID
	cut := regValue(registry.BINARY, padded("abc", maxCapturedValue))
	cut.Params.Append(params.RegPath, params.Key, params.Str(`HKEY_LOCAL_MACHINE\SOFTWARE\a`))
	cut.Params.Append(params.RegValue, params.String, params.Str("a"))
	local := view(sys.SectionRWX, 8192, "")
	local.PID = target.PID
	toSystem := newEvent(event.MapViewOfSection, actor, pid(systemPID), u32(params.MemProtect, sys.SectionRX),
		event.NewParam(params.FileViewSize, params.Uint64, params.U64(8192)))

	toUnknown := newEvent(event.MapViewOfSection, actor, pid(0), u32(params.MemProtect, sys.SectionRX),
		event.NewParam(params.FileViewSize, params.Uint64, params.U64(8192)))

	var tests = []struct {
		name string
		cfg  config.Config
		evt  *event.Event
		want client.Target
	}{
		{"new process", config.Config{}, newEvent(event.CreateProcess, actor, pid(target.PID)), process},
		{"new process that is unknown", config.Config{}, newEvent(event.CreateProcess, actor, pid(900)), client.Target{PID: 900}},
		{"new process that is excluded", config.Config{ExcludedProcesses: []string{`?:\*\target.exe`}}, newEvent(event.CreateProcess, actor, pid(target.PID)), client.Target{}},
		{"the sensor itself", config.Config{}, newEvent(event.CreateProcess, actor, pid(uint32(os.Getpid()))), client.Target{}},

		{"unsigned module", config.Config{}, module(dll, 1), creator},
		{"unsigned module that is excluded", config.Config{ExcludedFiles: []string{`*\a.dll`}}, module(dll, 1), client.Target{}},
		{"trusted module", config.Config{}, module(trusted, 2), client.Target{}},
		{"trusted module from unbacked memory", config.Config{}, unbacked, creator},
		{"module with an unknown signature", config.Config{}, module(dll, 3), client.Target{}},

		{"program", config.Config{}, file(`C:\Temp\a.EXE`), client.Target{Path: `C:\Temp\a.EXE`}},
		{"library", config.Config{}, file(dll), client.Target{Path: dll}},
		{"driver", config.Config{}, file(`C:\Temp\a.sys`), client.Target{Path: `C:\Temp\a.sys`}},
		{"program with another extension", config.Config{}, file(`C:\Temp\a.txt`, boolean(params.FileIsExecutable)), client.Target{Path: `C:\Temp\a.txt`}},
		{"text file", config.Config{}, file(`C:\Temp\a.txt`), client.Target{}},
		{"alternate data stream", config.Config{}, file(`C:\Temp\a.txt:b`), client.Target{Path: `C:\Temp\a.txt:b`}},
		{"opened file", config.Config{}, file(dll, u32(params.FileOperation, windows.FILE_OPEN)), client.Target{}},
		{"file that wasn't created", config.Config{}, file(dll, status(windows.STATUS_OBJECT_PATH_NOT_FOUND)), client.Target{}},
		{"file that others still use", config.Config{}, file(dll, status(windows.STATUS_OPLOCK_BREAK_IN_PROGRESS)), client.Target{Path: dll}},
		{"files are skipped", config.Config{SkipFiles: true}, file(dll), client.Target{}},
		{"excluded file", config.Config{ExcludedFiles: []string{dll}}, file(dll), client.Target{}},
		{"file of an excluded process", config.Config{ExcludedProcesses: []string{actor.Exe}}, file(dll), client.Target{}},

		{"RWX allocation", config.Config{}, alloc(windows.PAGE_EXECUTE_READWRITE), process},
		{"RW allocation", config.Config{}, alloc(windows.PAGE_READWRITE), client.Target{}},
		{"RWX allocation of the kernel", config.Config{}, system, client.Target{}},
		{"allocations are skipped", config.Config{SkipAllocs: true}, alloc(windows.PAGE_EXECUTE_READWRITE), client.Target{}},

		{"RX view in another process", config.Config{}, view(sys.SectionRX, 8192, ""), process},
		{"RWX copy-on-write view in another process", config.Config{}, view(sys.SectionWXC, 8192, ""), process},
		{"view in the same process", config.Config{}, local, client.Target{}},
		{"read-only view", config.Config{}, view(sys.SectionR, 8192, ""), client.Target{}},
		{"writable view", config.Config{}, view(sys.SectionRW, 8192, ""), client.Target{}},
		{"copy-on-write view", config.Config{}, view(sys.SectionWC, 8192, ""), client.Target{}},
		{"small view", config.Config{}, view(sys.SectionRX, 4095, ""), client.Target{}},
		{"RWX view of a file", config.Config{}, view(sys.SectionRWX, 8192, dll), client.Target{Path: dll}},
		{"view of an excluded file", config.Config{ExcludedFiles: []string{dll}}, view(sys.SectionRWX, 8192, dll), client.Target{}},
		{"view in the kernel", config.Config{}, toSystem, client.Target{}},
		{"view in no known process", config.Config{}, toUnknown, client.Target{}},
		{"views are skipped", config.Config{SkipMmaps: true}, view(sys.SectionRX, 8192, ""), client.Target{}},

		{"binary registry value", config.Config{}, regValue(registry.BINARY, padded("abc", minRegValueSize)), client.Target{Data: padded("abc", minRegValueSize)}},
		{"empty registry value", config.Config{}, regValue(registry.BINARY, nil), client.Target{}},
		{"registry value that was cut off", config.Config{}, cut, client.Target{Data: padded("abc", maxCapturedValue), Key: `HKEY_LOCAL_MACHINE\SOFTWARE\a`, Value: "a"}},
		{"small registry value", config.Config{}, regValue(registry.BINARY, padded("abc", minRegValueSize-1)), client.Target{}},
		{"other registry value", config.Config{}, regValue(registry.SZ, padded("abc", minRegValueSize)), client.Target{}},
		{"registry is skipped", config.Config{SkipRegistry: true}, regValue(registry.BINARY, padded("abc", minRegValueSize)), client.Target{}},
		{"registry value of an excluded process", config.Config{ExcludedProcesses: []string{actor.Exe}}, regValue(registry.BINARY, padded("abc", minRegValueSize)), client.Target{}},

		{"event of another type", config.Config{}, newEvent(event.DeleteFile, actor, str(params.FilePath, dll)), client.Target{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, rec := newTestScanner(t, tt.cfg)
			require.NoError(t, s.HandleEvent(tt.evt))
			if tt.want.PID == 0 && tt.want.Path == "" && tt.want.Data == nil {
				assert.Empty(t, rec.scans)
				return
			}
			require.Len(t, rec.scans, 1)
			assert.Equal(t, tt.want, rec.scans[0].Target)
		})
	}
}

// Windows updates write thousands of files that are of no interest.
func TestScannerSkipsWindowsUpdates(t *testing.T) {
	windir, err := windows.GetSystemWindowsDirectory()
	require.NoError(t, err)
	const system, user = "S-1-5-18", "S-1-5-21-1-2-3-1001"
	stack := windir + `\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.26100.1_none_065309a92fd714e9\TiWorker.exe`
	installer := windir + `\servicing\TrustedInstaller.exe`
	svchost := windir + `\System32\svchost.exe`
	dll := windir + `\WinSxS\Temp\InFlight\a.dll`
	download := windir + `\SoftwareDistribution\Download\1\a.dll`

	var tests = []struct {
		name    string
		exe     string
		sid     string
		path    string
		scanned bool
	}{
		{"component installer", stack, system, dll, false},
		{"component installer in upper case", strings.ToUpper(stack), system, dll, false},
		{"module installer", installer, system, dll, false},
		{"update service", svchost, system, download, false},
		{"update service in other directories", svchost, system, `C:\Temp\a.dll`, true},
		{"update service leaves the directory", svchost, system, windir + `\SoftwareDistribution\Download\..\..\a.dll`, true},
		{"another program in the download directory", `C:\Temp\a.exe`, system, download, true},
		{"component installer of a user", stack, user, dll, true},
		{"program with the same name", `C:\Temp\TiWorker.exe`, system, dll, true},
		{"program in another component", windir + `\WinSxS\amd64_evil_1\TiWorker.exe`, system, dll, true},
		{"program below the component", windir + `\WinSxS\amd64_microsoft-windows-servicingstack_1\a\TiWorker.exe`, system, dll, true},
		{"directory on another drive", `Q:\Windows\servicing\TrustedInstaller.exe`, system, dll, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, rec := newTestScanner(t, config.Config{})
			proc := &pstypes.PS{PID: actor.PID, Exe: tt.exe, SID: tt.sid}
			require.NoError(t, s.HandleEvent(newEvent(event.CreateFile, proc, str(params.FilePath, tt.path))))
			assert.Equal(t, tt.scanned, len(rec.scans) == 1)
		})
	}

	t.Run("registry", func(t *testing.T) {
		s, rec := newTestScanner(t, config.Config{})
		for _, exe := range []string{stack, svchost} {
			evt := regValue(registry.BINARY, padded("abc", minRegValueSize))
			evt.PS = &pstypes.PS{PID: actor.PID, Exe: exe, SID: system}
			require.NoError(t, s.HandleEvent(evt))
		}
		assert.Len(t, rec.scans, 1, "only the installers are trusted")
	})
}

func match(metas ...ytypes.Meta) client.Result {
	return client.Result{Matches: []ytypes.MatchRule{{Rule: "evil", Tags: []string{"T1055"}, Metas: metas}}}
}

func TestScannerSkipsMatchedProcesses(t *testing.T) {
	var tests = []struct {
		name string
		evt  func() *event.Event
	}{
		{"allocation", func() *event.Event { return alloc(windows.PAGE_EXECUTE_READWRITE) }},
		{"view of the page file", func() *event.Event { return view(sys.SectionRX, 8192, "") }},
		{"view of a file", func() *event.Event { return view(sys.SectionRX, 8192, `C:\Temp\a.dll`) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, rec := newTestScanner(t, config.Config{})
			handle := func() int {
				before := len(rec.scans)
				require.NoError(t, s.HandleEvent(tt.evt()))
				return len(rec.scans) - before
			}

			require.Equal(t, 1, handle())
			rec.scans[0].Done(client.Result{}, nil)
			require.Equal(t, 1, handle(), "nothing matched")
			rec.scans[1].Done(match(), nil)
			assert.Zero(t, handle(), "the process is known to be bad")

			require.NoError(t, s.HandleEvent(newEvent(event.TerminateProcess, actor, pid(target.PID))))
			assert.Equal(t, 1, handle(), "another process can have this identifier")
		})
	}

	t.Run("process ends during the scan", func(t *testing.T) {
		s, rec := newTestScanner(t, config.Config{})
		require.NoError(t, s.HandleEvent(newEvent(event.VirtualAlloc, actor, pid(900), u32(params.MemProtect, windows.PAGE_EXECUTE_READWRITE))))
		rec.scans[0].Done(match(), nil)
		assert.Empty(t, s.rwxs)
	})
}

func TestScannerAlerts(t *testing.T) {
	s, rec := newTestScanner(t, config.Config{})
	require.NoError(t, s.HandleEvent(alloc(windows.PAGE_EXECUTE_READWRITE)))
	require.NoError(t, s.HandleEvent(file(`C:\Temp\a.exe`)))

	rec.scans[0].Done(match(
		ytypes.Meta{Identifier: "id", Value: "42"},
		ytypes.Meta{Identifier: "threat_name", Value: "Evil.A"},
		ytypes.Meta{Identifier: "description", Value: "It is evil"},
		ytypes.Meta{Identifier: "score", Value: 90},
	), nil)
	alerts := rec.takeAlerts()
	require.Len(t, alerts, 1)
	assert.Equal(t, "Memory Threat Detected", alerts[0].Title)
	assert.Equal(t, "Threat detected Evil.A", alerts[0].Text)
	assert.Equal(t, "42", alerts[0].ID)
	assert.Equal(t, "It is evil", alerts[0].Description)
	assert.Equal(t, alertsender.Critical, alerts[0].Severity)
	assert.Equal(t, []string{"T1055"}, alerts[0].Tags)
	assert.Equal(t, "90", alerts[0].Labels["score"])
	require.Len(t, alerts[0].Events, 1)
	assert.Equal(t, event.VirtualAlloc, alerts[0].Events[0].Type)

	rec.scans[1].Done(match(), nil)
	alerts = rec.takeAlerts()
	require.Len(t, alerts, 1)
	assert.Equal(t, "File Threat Detected", alerts[0].Title)
	assert.Equal(t, "Threat detected evil", alerts[0].Text)
	assert.NotEmpty(t, alerts[0].ID)

	rec.scans[1].Done(client.Result{}, nil)
	rec.scans[1].Done(client.Result{}, os.ErrNotExist)
	assert.Empty(t, rec.takeAlerts())
}

func TestScannerRemediation(t *testing.T) {
	enabled := config.Config{Remediation: config.Remediation{Enabled: true}}
	critical := match(ytypes.Meta{Identifier: "score", Value: 80})
	mixed := client.Result{Matches: []ytypes.MatchRule{
		{Rule: "harmless", Metas: []ytypes.Meta{{Identifier: "score", Value: 79}}},
		{Rule: "evil", Metas: []ytypes.Meta{{Identifier: "score", Value: 95}}},
	}}
	unknown := newEvent(event.CreateProcess, actor, pid(900))

	var tests = []struct {
		name   string
		cfg    config.Config
		evt    *event.Event
		result client.Result
		err    error
		kills  []kill
		// texts are the texts of the alerts
		texts []string
	}{
		{"off by default", config.Config{}, alloc(windows.PAGE_EXECUTE_READWRITE), critical, nil, nil, []string{"Threat detected evil"}},
		// the actor allocates in the target
		{"ends the scanned process", enabled, alloc(windows.PAGE_EXECUTE_READWRITE), critical, nil,
			[]kill{{"evil", target.PID, 0}}, []string{"Threat detected evil. Process target.exe (700) was ended"}},
		{"only critical rules count", enabled, alloc(windows.PAGE_EXECUTE_READWRITE), match(ytypes.Meta{Identifier: "score", Value: 79}), nil,
			nil, []string{"Threat detected evil"}},
		{"rules without a score don't count", enabled, alloc(windows.PAGE_EXECUTE_READWRITE), match(), nil,
			nil, []string{"Threat detected evil"}},
		{"one of the rules is critical", enabled, alloc(windows.PAGE_EXECUTE_READWRITE), mixed, nil,
			[]kill{{"evil", target.PID, 0}}, []string{"Threat detected harmless", "Threat detected evil. Process target.exe (700) was ended"}},
		{"file", enabled, file(`C:\Temp\a.exe`), critical, nil, nil, []string{"Threat detected evil"}},
		{"file of a view", enabled, view(sys.SectionRWX, 8192, `C:\Temp\a.dll`), critical, nil, nil, []string{"Threat detected evil"}},
		{"registry value", enabled, regValue(registry.BINARY, padded("x", minRegValueSize)), critical, nil, nil, []string{"Threat detected evil"}},
		{"process that can't be told apart", enabled, unknown, critical, nil,
			nil, []string{"Threat detected evil. Process 900 was not ended: its start time is unknown"}},
		{"protected process", enabled, alloc(windows.PAGE_EXECUTE_READWRITE), critical, errors.New("the process is protected"),
			[]kill{{"evil", target.PID, 0}}, []string{"Threat detected evil. Process target.exe (700) was not ended: the process is protected"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, rec := newTestScanner(t, tt.cfg)
			rec.killErr = tt.err
			require.NoError(t, s.HandleEvent(tt.evt))
			rec.scans[0].Done(tt.result, nil)

			assert.Equal(t, tt.kills, rec.kills)
			var texts []string
			for _, alert := range rec.takeAlerts() {
				texts = append(texts, alert.Text)
			}
			assert.Equal(t, tt.texts, texts)
		})
	}

	t.Run("process that was replaced during the scan", func(t *testing.T) {
		s, rec := newTestScanner(t, enabled)
		require.NoError(t, s.HandleEvent(alloc(windows.PAGE_EXECUTE_READWRITE)))
		replaced := &pstypes.PS{PID: target.PID, StartTime: target.StartTime.Add(time.Second)}
		psnap := new(ps.SnapshotterMock)
		psnap.On("Contains", target.PID).Return(replaced, true)
		psnap.On("Find", target.PID).Return(replaced, true)
		s.psnap = psnap
		rec.scans[0].Done(critical, nil)
		assert.Empty(t, rec.kills)
		assert.Equal(t, "Threat detected evil. Process 700 had already ended", rec.takeAlerts()[0].Text)
	})

	t.Run("alert template", func(t *testing.T) {
		cfg := enabled
		cfg.AlertTemplate = "{{ .Match.Rule }}"
		s, rec := newTestScanner(t, cfg)
		require.NoError(t, s.HandleEvent(alloc(windows.PAGE_EXECUTE_READWRITE)))
		rec.scans[0].Done(critical, nil)
		alert := rec.takeAlerts()[0]
		assert.Equal(t, "evil", alert.Text)
		assert.Equal(t, "Process target.exe (700) was ended", alert.Labels[remediationLabel])
	})
}

func TestScannerReportsCrashes(t *testing.T) {
	s, rec := newTestScanner(t, config.Config{})
	require.NoError(t, s.HandleEvent(file(`C:\Temp\a.exe`)))

	rec.scans[0].Done(client.Result{}, fmt.Errorf("%w: exit code 0xc0000409", client.ErrScannerEnded))
	alerts := rec.takeAlerts()
	require.Len(t, alerts, 1)
	assert.Equal(t, ScannerUnstableTitle, alerts[0].Title)
	assert.Contains(t, alerts[0].Text, `file C:\Temp\a.exe`)
	assert.Contains(t, alerts[0].Text, "0xc0000409")
	assert.Equal(t, alertsender.Medium, alerts[0].Severity)
	assert.Len(t, alerts[0].Events, 1)

	s.onUnstable(errors.New("exit code 0x1"))
	alerts = rec.takeAlerts()
	require.Len(t, alerts, 1)
	assert.Contains(t, alerts[0].Text, "exit code 0x1")
	assert.Empty(t, alerts[0].Events)
}

func TestNewScannerValidatesLimits(t *testing.T) {
	_, err := NewScanner(newSnapshotter(), new(recorder), new(recorder), config.Config{Scanner: config.Scanner{MemoryLimit: 1 << 20, CPULimit: 20}})
	require.ErrorContains(t, err, "yara.scanner.memory-limit")
}

// TestScannerEndToEnd runs the scanner program. FIBRATUS_SCANNER is its path
// in CI, so it can't be missing there.
func TestScannerEndToEnd(t *testing.T) {
	path := os.Getenv("FIBRATUS_SCANNER")
	if path == "" {
		path, _ = filepath.Abs(filepath.Join("..", "..", "scanner", "target", "release", programName))
		if _, err := os.Stat(path); err != nil {
			t.Skip("build the scanner with `make.bat release` in the scanner directory first")
		}
	}
	signature.InitStore()

	dir := t.TempDir()
	rules := filepath.Join(dir, "rules")
	require.NoError(t, os.Mkdir(rules, 0o700))
	const ping = `rule ping { meta: threat_name = "Ping" score = 90 strings: $a = "ping.pdb" condition: $a }`
	require.NoError(t, os.WriteFile(filepath.Join(rules, "ping.yar"), []byte(ping), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(rules, "broken.yar"), []byte("rule {"), 0o600))

	cmd := exec.Command(`C:\Windows\System32\PING.EXE`, "-n", "120", "127.0.0.1")
	started := time.Now()
	require.NoError(t, cmd.Start())
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	proc := &pstypes.PS{PID: uint32(cmd.Process.Pid), Exe: cmd.Path, StartTime: started}
	psnap := newSnapshotter()
	psnap.On("Find", proc.PID).Return(proc, true)

	rec := new(recorder)
	s, err := newScanner(path, psnap, rec, rec, config.Config{
		ScanTimeout:  10 * time.Second,
		FastScanMode: true,
		Scanner:      limits,
		Rule: config.Rule{
			Paths:   []config.RulePath{{Path: "_fixtures/rules", Namespace: "default"}, {Path: rules}},
			Strings: []config.RuleString{{String: `rule marker { strings: $a = "fibratus-marker" condition: $a }`}},
		},
	})
	require.NoError(t, err)
	s.Start()
	defer func() { require.NoError(t, s.Close()) }()

	stream := filepath.Join(dir, "file.txt") + ":stream"
	require.NoError(t, os.WriteFile(stream, []byte("a fibratus-marker b"), 0o600))

	var tests = []struct {
		name string
		evt  *event.Event
		text string
	}{
		{"process", newEvent(event.CreateProcess, actor, pid(proc.PID)), "Threat detected Ping"},
		{"file", file(`C:\Windows\notepad.exe`), "Threat detected Notepad.Shell"},
		{"alternate data stream", file(stream), "Threat detected marker"},
		{"registry", regValue(registry.BINARY, padded("fibratus-marker", minRegValueSize)), "Threat detected marker"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// the process may not be initialized yet
			require.EventuallyWithT(t, func(c *assert.CollectT) {
				require.NoError(t, s.HandleEvent(tt.evt))
				time.Sleep(50 * time.Millisecond)
				alerts := rec.takeAlerts()
				if assert.NotEmpty(c, alerts) {
					assert.Equal(c, tt.text, alerts[0].Text)
				}
			}, 15*time.Second, 50*time.Millisecond)
		})
	}

	t.Run("changed rules", func(t *testing.T) {
		rule := `rule changed { strings: $a = "fibratus-changed" condition: $a }`
		require.NoError(t, os.WriteFile(filepath.Join(rules, "new.yar"), []byte(rule), 0o600))
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			require.NoError(t, s.HandleEvent(regValue(registry.BINARY, padded("fibratus-changed", minRegValueSize))))
			assert.NotEmpty(c, rec.takeAlerts())
		}, 15*time.Second, 100*time.Millisecond)
	})

	t.Run("remediation", func(t *testing.T) {
		s.config.Remediation.Enabled = true
		s.killer = osKiller{probe.NewProcessKiller(probe.NewProcessKillerOS(psnap))}
		require.NoError(t, s.HandleEvent(tests[0].evt))
		require.Eventually(t, func() bool {
			return slices.ContainsFunc(rec.takeAlerts(), func(alert alertsender.Alert) bool {
				return strings.HasSuffix(alert.Text, "was ended")
			})
		}, 15*time.Second, 50*time.Millisecond)
		// ping would end with another code
		err := cmd.Wait()
		require.Error(t, err)
		assert.Equal(t, 1, cmd.ProcessState.ExitCode())
	})
}

// osKiller is the process killer of the probe without the probe.
type osKiller struct{ *probe.ProcessKiller }

func (k osKiller) KillProcess(rule string, proc *pstypes.PS) error {
	_, err := k.ProcessKiller.KillProcess(rule, proc)
	return err
}
