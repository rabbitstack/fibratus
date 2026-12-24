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
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

const openFile = "evt.name = 'CreateFile' and file.operation = 'OPEN'"

func TestIsFileApproved(t *testing.T) {
	const path = `C:\Windows\AppCompat\Programs\Amcache.hve`

	// the other dispositions never reach the approvers, see TestProcessEventApprovers
	tests := []struct {
		name       string
		rules      []string
		want       bool
		approvals  uint64
		rejections uint64
	}{
		{"no rule set", nil, true, 0, 0},
		{"path approver", []string{openFile + " and file.path icontains 'windows\\\\appcompat'"}, true, 1, 0},
		{"name approver", []string{openFile + " and file.name ~= 'amcache.hve'"}, true, 1, 0},
		{"extension approver", []string{openFile + " and file.extension iin ('.hve')"}, true, 1, 0},
		{"no approver matches", []string{openFile + " and file.extension in ('.exe', '.cpl')"}, false, 0, 1},
		{"any rule approves", []string{
			openFile + " and file.extension in ('.exe')",
			openFile + " and file.name ~= 'amcache.hve'",
		}, true, 1, 0},
		{"rule without file attributes approves all", []string{
			openFile + " and file.extension in ('.exe')",
			openFile + " and ps.name = 'cmd.exe'",
		}, true, 1, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
			if tt.rules != nil {
				applyRules(t, p, tt.rules...)
			}
			assert.Equal(t, tt.want, p.isFileApproved(path))
			assert.Equal(t, tt.approvals, p.stats.Approver.FileApprovals.Load(), "approvals")
			assert.Equal(t, tt.rejections, p.stats.Approver.FileRejections.Load(), "rejections")
		})
	}
}

func TestIsRegistryPathApproved(t *testing.T) {
	const path = `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet`
	probe := func(rules ...string) *Probe {
		p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
		if rules != nil {
			applyRules(t, p, rules...)
		}
		return p
	}

	assert.True(t, probe().isRegistryPathApproved(path), "no rule set")
	assert.True(t, probe("evt.name = 'RegOpenKey'").isRegistryPathApproved(path), "no key approvers")
	assert.True(t, probe(`evt.name = 'RegOpenKey' and registry.path imatches 'hkey_local_machine\\system\\*'`).isRegistryPathApproved(path))
	assert.False(t, probe(`evt.name = 'RegOpenKey' and registry.path imatches 'hkey_local_machine\\software\\*'`).isRegistryPathApproved(path))
	// the registry reads share the approvers
	assert.False(t, probe(`evt.name = 'RegQueryValue' and registry.path imatches 'hkey_local_machine\\software\\*'`).isRegistryPathApproved(path))
	assert.True(t, probe(`evt.name = 'RegSetValue' and registry.path imatches 'hkey_local_machine\\software\\*'`).isRegistryPathApproved(path), "the writes aren't narrowed down")
}

func TestPathApprovers(t *testing.T) {
	p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
	applyRules(t, p, openFile+" and file.extension in ('.exe')")
	approvers := p.approvers.Load().file

	var consulted int
	approve := func(path string) bool {
		return approvers.Approve(path, rules.ApproverProviderFunc(func(eval.Field) (string, bool) {
			consulted++
			return filepath.Ext(path), true
		}))
	}

	tests := []struct {
		name      string
		path      string
		want      bool
		consulted int
	}{
		{"approved path", `C:\Windows\cmd.exe`, true, 1},
		{"rejected path", `C:\Windows\cmd.txt`, false, 1},
		{"empty path", "", false, 1},
		{"longest remembered path", strings.Repeat("p", maxDecisionPathLen), false, 1},
		{"outlier path", strings.Repeat("p", maxDecisionPathLen+1), false, 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			consulted = 0
			for range 3 {
				assert.Equal(t, tt.want, approve(tt.path))
			}
			assert.Equal(t, tt.consulted, consulted)
		})
	}

	t.Run("oldest path is forgotten", func(t *testing.T) {
		for i := range maxPathDecisions {
			approve(fmt.Sprintf(`C:\%d.exe`, i))
		}
		assert.Equal(t, maxPathDecisions, approvers.decisions.Len())

		consulted = 0
		assert.True(t, approve(`C:\Windows\cmd.exe`))
		assert.Equal(t, 1, consulted)
		assert.Equal(t, maxPathDecisions, approvers.decisions.Len())
	})
}

// The next rule set can decide differently on the paths the previous one saw.
func TestApplyRuleSetForgetsPathDecisions(t *testing.T) {
	p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))

	for _, tt := range []struct {
		extension string
		hive      string
		want      bool
	}{
		{".exe", "system", true},
		{".dll", "software", false},
		{".exe", "system", true},
	} {
		applyRules(t, p,
			openFile+" and file.extension in ('"+tt.extension+"')",
			`evt.name = 'RegOpenKey' and registry.path imatches 'hkey_local_machine\\`+tt.hive+`\\*'`)
		for range 2 {
			assert.Equal(t, tt.want, p.isFileApproved(`C:\Windows\cmd.exe`))
			assert.Equal(t, tt.want, p.isRegistryPathApproved(`HKEY_LOCAL_MACHINE\SYSTEM\Setup`))
		}
	}

	// the remembered decisions are accounted too
	stats := &p.stats.Approver
	assert.EqualValues(t, 4, stats.FileApprovals.Load())
	assert.EqualValues(t, 2, stats.FileRejections.Load())
	assert.EqualValues(t, 4, stats.RegistryApprovals.Load())
	assert.EqualValues(t, 2, stats.RegistryRejections.Load())
}

func TestIsExecutablePathApproved(t *testing.T) {
	const pid = uint32(1234)
	system32 := []string{`evt.name = 'OpenProcess' and ps.target.exe imatches 'c:\\windows\\system32\\*'`}

	tests := []struct {
		name       string
		rules      []string
		pid        uint32
		remote     bool
		proc       *pstypes.PS
		found      bool
		lookup     bool
		want       bool
		approvals  uint64
		rejections uint64
	}{
		{name: "no rule set", pid: pid, want: true},
		{name: "no executable approvers", rules: []string{"evt.name = 'OpenProcess'"}, pid: pid, want: true, approvals: 1},
		{name: "remote access", rules: system32, pid: pid, remote: true, want: true, approvals: 1},
		{name: "invalid pid", rules: system32, pid: sys.InvalidProcessID, want: true, approvals: 1},
		{name: "unknown process", rules: system32, pid: pid, lookup: true, want: true, approvals: 1},
		{name: "nil process", rules: system32, pid: pid, lookup: true, found: true, want: true, approvals: 1},
		{name: "unresolved executable", rules: system32, pid: pid, lookup: true, found: true, proc: &pstypes.PS{}, want: true, approvals: 1},
		{name: "matching executable", rules: system32, pid: pid, lookup: true, found: true, proc: &pstypes.PS{Exe: `C:\Windows\System32\svchost.exe`}, want: true, approvals: 1},
		{name: "rejected executable", rules: system32, pid: pid, lookup: true, found: true, proc: &pstypes.PS{Exe: `C:\Users\cmd.exe`}, rejections: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			psnap := new(ps.SnapshotterMock)
			if tt.lookup {
				psnap.On("Contains", tt.pid).Return(tt.proc, tt.found).Once()
			}
			p := newTestProbe(t, testConfig(), psnap)
			if tt.rules != nil {
				applyRules(t, p, tt.rules...)
			}

			assert.Equal(t, tt.want, p.isExecutablePathApproved(tt.pid, tt.remote))
			assert.Equal(t, tt.approvals, p.stats.Approver.ProcessApprovals.Load(), "approvals")
			assert.Equal(t, tt.rejections, p.stats.Approver.ProcessRejections.Load(), "rejections")
			psnap.AssertExpectations(t)
			// the approver runs on the record callback, so it must never
			// fall back to the expensive OS query that Find performs
			psnap.AssertNotCalled(t, "Find", mock.Anything)
			if !tt.lookup {
				psnap.AssertNotCalled(t, "Contains", mock.Anything)
			}
		})
	}
}

// The approver runs on the record callback, while the event thread completes the
// path of the same process once its executable module is loaded.
func TestIsExecutablePathApprovedConcurrentAccess(t *testing.T) {
	proc := &pstypes.PS{PID: 1234, Name: "cmd.exe", Exe: "cmd.exe"}
	psnap := new(ps.SnapshotterMock)
	psnap.On("Contains", mock.Anything).Return(proc, true)
	p := newTestProbe(t, testConfig(), psnap)
	applyRules(t, p, "evt.name = 'OpenProcess' and ps.target.exe imatches '*\\\\cmd.exe'")

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 200 {
			p.isExecutablePathApproved(1234, false)
		}
	})
	wg.Go(func() {
		for i := range 200 {
			proc.AddModule(pstypes.Module{Name: `C:\` + strings.Repeat("d", i) + `\cmd.exe`, BaseAddress: va.Address(i + 1)})
		}
	})
	wg.Wait()
	assert.True(t, p.isExecutablePathApproved(1234, false))
}

// isEnabled determines if the event type passes the probe. The table is nil
// in the forward mode, where the configuration drops the types instead.
func isEnabled(p *Probe, t event.Type) bool {
	if enabled := p.enabledEventTypes.Load(); enabled != nil {
		return enabled[t]
	}
	return !p.config.EventSource.HasDropType(t)
}

func TestApplyRuleSetEnablesEventTypes(t *testing.T) {
	p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
	// nothing is dropped until the rule set is applied
	assert.Nil(t, p.enabledEventTypes.Load())
	assert.True(t, isEnabled(p, event.RegSetValue))

	applyRules(t, p, "evt.name = 'RegOpenKey'")
	assert.True(t, isEnabled(p, event.RegOpenKey))
	assert.False(t, isEnabled(p, event.RegSetValue))
	// the events the process state depends on are never dropped
	assert.True(t, isEnabled(p, event.CreateProcess))
	assert.True(t, isEnabled(p, event.LoadModule))

	// the next rule set replaces the enabled types
	applyRules(t, p, "evt.name = 'RegSetValue'")
	assert.False(t, isEnabled(p, event.RegOpenKey))
	assert.True(t, isEnabled(p, event.RegSetValue))

	// the configuration drops apply to the forward mode only
	cfg := testConfig()
	cfg.EventSource.AddDropType(event.RegOpenKey)
	p = newTestProbe(t, cfg, new(ps.SnapshotterMock))
	assert.False(t, isEnabled(p, event.RegOpenKey))
	applyRules(t, p, "evt.name = 'RegOpenKey'")
	assert.True(t, isEnabled(p, event.RegOpenKey))
}

func BenchmarkIsFileApproved(b *testing.B) {
	benchmarkApprovers(b, `C:\Users\admin\AppData\Local\Temp\notes%d.txt`, (*Probe).isFileApproved)
}

func BenchmarkIsRegistryPathApproved(b *testing.B) {
	benchmarkApprovers(b, `HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\{%08d-1C4B-11D1-9B8C-0000F8757FCC}`, (*Probe).isRegistryPathApproved)
}

// benchmarkApprovers runs the approvers of the shipped rules on the paths that repeat,
// which is by far the most common case on a live host, and on the paths that are
// always new.
func benchmarkApprovers(b *testing.B, format string, approve func(*Probe, string) bool) {
	loader := policy.NewLoader(policy.NewDirProvider([]string{"../../rules/*.yml"}, []string{"../../rules/macros/macros.yml"}))
	rs := rules.NewRuleSet(nil)
	require.NoError(b, rs.LoadPolicies(loader, policy.LoadOptions{}))
	p := newTestProbe(b, testConfig(), new(ps.SnapshotterMock))
	require.NoError(b, p.ApplyRuleSet(rs))

	for _, bb := range []struct {
		name  string
		paths int
	}{
		{"recent", 1000},
		{"new", 2 * maxPathDecisions},
	} {
		b.Run(bb.name, func(b *testing.B) {
			paths := make([]string, bb.paths)
			for i := range paths {
				paths[i] = fmt.Sprintf(format, i)
			}
			b.ReportAllocs()
			for i := 0; b.Loop(); i++ {
				approve(p, paths[i%len(paths)])
			}
		})
	}
}

// TestProcessEventApprovers drives the approvers through the probe entry point
// with the raw records used by the ETW approver fixtures.
func TestProcessEventApprovers(t *testing.T) {
	t.Run("file", func(t *testing.T) {
		tests := []struct {
			name        string
			rule        string
			disposition uint64
			published   int
		}{
			{"approved by path", openFile + " and file.path icontains 'windows\\\\appcompat'", windows.FILE_OPEN, 1},
			{"rejected by extension", openFile + " and file.extension in ('.exe', '.cpl')", windows.FILE_OPEN, 0},
			{"create disposition bypasses approvers", openFile + " and file.extension in ('.exe')", windows.FILE_CREATE, 1},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
				applyRules(t, p, tt.rule)
				pub := &fakePublisher{t: t}

				require.NoError(t, p.ProcessEvent(createFileRecord(t, createBuf), pub))
				require.NoError(t, p.ProcessEvent(fileOpEndRecord(t, irpOf(createBuf), tt.disposition, 0), pub))

				assert.Len(t, pub.events, tt.published)
				assert.Empty(t, p.enqueuedIORequests)
				assert.Len(t, p.filePathResolver, 1, "file state is tracked even for rejected events")
			})
		}
	})

	t.Run("registry", func(t *testing.T) {
		tests := []struct {
			name      string
			opcode    uint8
			pattern   string
			published int
		}{
			{"open key approved", event.RegOpenKeyID, `hkey_local_machine\\software\\*`, 1},
			{"open key rejected", event.RegOpenKeyID, `hkey_local_machine\\system\\*`, 0},
			{"query key rejected", event.RegQueryKeyID, `hkey_local_machine\\system\\*`, 0},
			{"query value rejected", event.RegQueryValueID, `hkey_local_machine\\system\\*`, 0},
			{"mutating operations bypass approvers", event.RegCreateKeyID, `hkey_local_machine\\system\\*`, 1},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
				applyRules(t, p,
					"evt.name in ('RegOpenKey', 'RegQueryKey', 'RegQueryValue') and registry.path imatches '"+tt.pattern+"'",
					"evt.name = 'RegCreateKey'")
				pub := &fakePublisher{t: t}

				// seed the KCB with \REGISTRY\MACHINE the open key path is relative to
				require.NoError(t, p.ProcessEvent(newRecord(t, event.RegistryEventGUID, event.RegCreateKCBID, 0, regCreateKCBBuf), pub))
				require.NoError(t, p.ProcessEvent(newRecord(t, event.RegistryEventGUID, tt.opcode, 0, regOpenKeyBuf), pub))

				assert.Len(t, pub.events, tt.published)
			})
		}
	})

	t.Run("process", func(t *testing.T) {
		const caller, other = uint32(1234), uint32(5678)

		tests := []struct {
			name      string
			id        uint16
			target    uint32
			published int
		}{
			{"open process of rejected executable", event.OpenProcessID, caller, 0},
			{"open local thread of rejected executable", event.OpenThreadID, caller, 0},
			{"open remote thread is always approved", event.OpenThreadID, other, 1},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				psnap := new(ps.SnapshotterMock)
				psnap.On("Contains", mock.Anything).Return(&pstypes.PS{Exe: `C:\Users\cmd.exe`}, true)
				p := newTestProbe(t, testConfig(), psnap)
				applyRules(t, p, "evt.name in ('OpenProcess', 'OpenThread') and ps.target.exe imatches 'c:\\\\windows\\\\*'")
				pub := &fakePublisher{t: t, skipParse: true}

				rec := newRecord(t, event.AuditAPIEventGUID, 0, tt.id, le(tt.target, uint32(0), uint32(0), uint32(0)))
				rec.Header.ProcessID = caller

				require.NoError(t, p.ProcessEvent(rec, pub))
				assert.Len(t, pub.events, tt.published)
			})
		}
	})
}
