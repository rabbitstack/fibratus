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
	"testing"

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func rulesWith(a config.Approvers) *config.RulesCompileResult {
	return &config.RulesCompileResult{Approvers: a}
}

func TestMatchesApprover(t *testing.T) {
	const svchost = `C:\Windows\System32\svchost.exe`

	tests := []struct {
		name string
		m    map[string][]string
		val  string
		want bool
	}{
		{"no approvers", nil, svchost, false},
		{"unknown operator", map[string][]string{"~~": {svchost}}, svchost, false},
		{"imatches hit", map[string][]string{"IMATCHES": {`c:\windows\*`}}, svchost, true},
		{"imatches miss", map[string][]string{"IMATCHES": {`c:\windows\*`}}, `C:\Users\cmd.exe`, false},
		{"imatches single char wildcard", map[string][]string{"IMATCHES": {`?:\windows\*`}}, svchost, true},
		{"icontains hit", map[string][]string{"ICONTAINS": {"svchost"}}, `C:\Windows\SVCHOST.EXE`, true},
		{"icontains miss", map[string][]string{"ICONTAINS": {"evil"}}, svchost, false},
		{"eq hit", map[string][]string{"=": {svchost}}, svchost, true},
		{"eq is case sensitive", map[string][]string{"=": {`c:\windows\system32\svchost.exe`}}, svchost, false},
		{"in hit", map[string][]string{"IN": {".dll", ".exe"}}, ".exe", true},
		{"in is case sensitive", map[string][]string{"IN": {".exe"}}, ".EXE", false},
		{"ieq hit", map[string][]string{"~=": {`c:\windows\system32\svchost.exe`}}, svchost, true},
		{"iin hit", map[string][]string{"IIN": {".exe"}}, ".EXE", true},
		{"istartswith hit", map[string][]string{"ISTARTSWITH": {`c:\windows`}}, svchost, true},
		{"istartswith miss", map[string][]string{"ISTARTSWITH": {`windows`}}, svchost, false},
		{"iendswith hit", map[string][]string{"IENDSWITH": {`svchost.exe`}}, `C:\Windows\SvcHost.EXE`, true},
		{"iendswith miss", map[string][]string{"IENDSWITH": {`.dll`}}, svchost, false},
		{"later pattern hits", map[string][]string{"IMATCHES": {`d:\*`, `c:\*`}}, svchost, true},
		{"any operator hits", map[string][]string{"IMATCHES": {`d:\*`}, "ICONTAINS": {"svchost"}}, svchost, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, (&Probe{}).matchesApprover(tt.m, tt.val))
		})
	}
}

func TestIsFileApproved(t *testing.T) {
	const path = `C:\Windows\AppCompat\Programs\Amcache.hve`

	tests := []struct {
		name        string
		rs          *config.RulesCompileResult
		disposition uint32
		want        bool
		approvals   uint64
		rejections  uint64
	}{
		{"no rules", nil, windows.FILE_OPEN, true, 0, 0},
		{"non open disposition bypasses approvers", rulesWith(config.Approvers{}), windows.FILE_CREATE, true, 1, 0},
		{"path approver", rulesWith(config.Approvers{Paths: map[string][]string{"ICONTAINS": {`windows\appcompat`}}}), windows.FILE_OPEN, true, 1, 0},
		{"basename approver", rulesWith(config.Approvers{Bases: map[string][]string{"~=": {"amcache.hve"}}}), windows.FILE_OPEN, true, 1, 0},
		{"extension approver", rulesWith(config.Approvers{Extensions: map[string][]string{"IIN": {".hve"}}}), windows.FILE_OPEN, true, 1, 0},
		{"no approver matches", rulesWith(config.Approvers{Extensions: map[string][]string{"IN": {".exe", ".cpl"}}}), windows.FILE_OPEN, false, 0, 1},
		{"rules without file approvers", rulesWith(config.Approvers{}), windows.FILE_OPEN, false, 0, 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Probe{rs: tt.rs}
			assert.Equal(t, tt.want, p.isFileApproved(path, tt.disposition))
			assert.Equal(t, tt.approvals, p.stats.Approver.FileApprovals.Load(), "approvals")
			assert.Equal(t, tt.rejections, p.stats.Approver.FileRejections.Load(), "rejections")
		})
	}
}

func TestIsRegistryPathApproved(t *testing.T) {
	const path = `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet`
	keys := func(pattern string) *config.RulesCompileResult {
		return rulesWith(config.Approvers{Keys: map[string][]string{"IMATCHES": {pattern}}})
	}

	assert.True(t, (&Probe{}).isRegistyPathApproved(path), "no rules")
	assert.True(t, (&Probe{rs: rulesWith(config.Approvers{})}).isRegistyPathApproved(path), "no key approvers")
	assert.True(t, (&Probe{rs: keys(`hkey_local_machine\system\*`)}).isRegistyPathApproved(path))
	assert.False(t, (&Probe{rs: keys(`hkey_local_machine\software\*`)}).isRegistyPathApproved(path))
}

func TestIsExecutablePathApproved(t *testing.T) {
	const pid = uint32(1234)
	system32 := rulesWith(config.Approvers{Executables: map[string][]string{"IMATCHES": {`c:\windows\system32\*`}}})

	tests := []struct {
		name       string
		rs         *config.RulesCompileResult
		pid        uint32
		remote     bool
		proc       *pstypes.PS
		found      bool
		lookup     bool
		want       bool
		approvals  uint64
		rejections uint64
	}{
		{name: "no rules", pid: pid, want: true},
		{name: "no executable approvers", rs: rulesWith(config.Approvers{}), pid: pid, want: true},
		{name: "remote access", rs: system32, pid: pid, remote: true, want: true, approvals: 1},
		{name: "invalid pid", rs: system32, pid: sys.InvalidProcessID, want: true, approvals: 1},
		{name: "unknown process", rs: system32, pid: pid, lookup: true, want: true, approvals: 1},
		{name: "nil process", rs: system32, pid: pid, lookup: true, found: true, want: true, approvals: 1},
		{name: "unresolved executable", rs: system32, pid: pid, lookup: true, found: true, proc: &pstypes.PS{}, want: true, approvals: 1},
		{name: "matching executable", rs: system32, pid: pid, lookup: true, found: true, proc: &pstypes.PS{Exe: `C:\Windows\System32\svchost.exe`}, want: true, approvals: 1},
		{name: "rejected executable", rs: system32, pid: pid, lookup: true, found: true, proc: &pstypes.PS{Exe: `C:\Users\cmd.exe`}, rejections: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			psnap := new(ps.SnapshotterMock)
			if tt.lookup {
				psnap.On("Contains", tt.pid).Return(tt.proc, tt.found).Once()
			}
			p := &Probe{rs: tt.rs, psnap: psnap}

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

// TestProcessEventApprovers drives the approvers through the probe entry point
// with the raw records used by the ETW approver fixtures.
func TestProcessEventApprovers(t *testing.T) {
	t.Run("file", func(t *testing.T) {
		tests := []struct {
			name        string
			approvers   config.Approvers
			disposition uint64
			published   int
		}{
			{"approved by path", config.Approvers{Paths: map[string][]string{"ICONTAINS": {`windows\appcompat`}}}, windows.FILE_OPEN, 1},
			{"rejected by extension", config.Approvers{Extensions: map[string][]string{"IN": {".exe", ".cpl"}}}, windows.FILE_OPEN, 0},
			{"create disposition bypasses approvers", config.Approvers{Extensions: map[string][]string{"IN": {".exe"}}}, windows.FILE_CREATE, 1},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
				p.rs = rulesWith(tt.approvers)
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
			{"open key approved", event.RegOpenKeyID, `hkey_local_machine\software\*`, 1},
			{"open key rejected", event.RegOpenKeyID, `hkey_local_machine\system\*`, 0},
			{"query key rejected", event.RegQueryKeyID, `hkey_local_machine\system\*`, 0},
			{"query value rejected", event.RegQueryValueID, `hkey_local_machine\system\*`, 0},
			{"mutating operations bypass approvers", event.RegCreateKeyID, `hkey_local_machine\system\*`, 1},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				p := newTestProbe(t, testConfig(), new(ps.SnapshotterMock))
				p.rs = rulesWith(config.Approvers{Keys: map[string][]string{"IMATCHES": {tt.pattern}}})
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
				p.rs = rulesWith(config.Approvers{Executables: map[string][]string{"IMATCHES": {`c:\windows\*`}}})
				pub := &fakePublisher{t: t, skipParse: true}

				rec := newRecord(t, event.AuditAPIEventGUID, 0, tt.id, le(tt.target, uint32(0), uint32(0), uint32(0)))
				rec.Header.ProcessID = caller

				require.NoError(t, p.ProcessEvent(rec, pub))
				assert.Len(t, pub.events, tt.published)
			})
		}
	})
}
