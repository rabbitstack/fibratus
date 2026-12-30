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

package probe

import (
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/policy"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeKillerOS records the kills, and fails the pids it is told to. The
// event sequence stands for the process start time.
type fakeKillerOS struct {
	killed [][]killContext
	fail   map[uint32]bool
}

func (f *fakeKillerOS) Kill(kcs []killContext) ([]uint32, []uint32) {
	f.killed = append(f.killed, append([]killContext(nil), kcs...))
	var failed, killed []uint32
	for _, kc := range kcs {
		if f.fail[kc.pid] {
			failed = append(failed, kc.pid)
			continue
		}
		killed = append(killed, kc.pid)
	}
	return failed, killed
}

func (f *fakeKillerOS) getProcesses(events []*event.Event) []killContext {
	kcs := make([]killContext, 0, len(events))
	for _, e := range events {
		if containsPid(kcs, e.PID) {
			continue
		}
		kcs = append(kcs, killContext{pid: e.PID, name: e.PS.Name, createdAt: e.Num})
	}
	return kcs
}

func (f *fakeKillerOS) numKilled() int {
	n := 0
	for _, kcs := range f.killed {
		n += len(kcs)
	}
	return n
}

func newTestKiller(opts ...ProcessKillerOption) (*ProcessKiller, *fakeKillerOS, *time.Time) {
	pkos := &fakeKillerOS{fail: make(map[uint32]bool)}
	now := time.Unix(1700000000, 0)
	k := NewProcessKiller(pkos, opts...)
	k.self = 9999
	k.now = func() time.Time { return now }
	return k, pkos, &now
}

func testRule(actions ...policy.ActionDefinition) *rules.Rule {
	return &rules.Rule{RuleDef: &policy.RuleDef{ID: "r", Name: "r", Action: actions}}
}

func psEvent(pid uint32, name string) *event.Event {
	return &event.Event{Num: 1000, PID: pid, PS: &pstypes.PS{PID: pid, Name: name}}
}

func TestProcessKillerKillsProcessesOfMatchedEvents(t *testing.T) {
	k, pkos, now := newTestKiller()
	a, b := psEvent(100, "a"), psEvent(200, "b")

	report := k.KillAndReport(testRule(), []*event.Event{a, b, psEvent(100, "a")})
	require.NotNil(t, report)
	assert.Equal(t, KillActionStatusPerformed, report.Status)
	assert.Equal(t, []uint32{100, 200}, report.KilledPids)
	assert.Empty(t, report.FailedPids)
	assert.Equal(t, "r", report.Rule)
	assert.Equal(t, *now, report.CreatedAt)
	assert.Equal(t, *now, report.KilledAt)
	require.Len(t, pkos.killed, 1)
	assert.Equal(t, uint64(1000), pkos.killed[0][0].createdAt)
}

func TestProcessKillerNeverKillsProtectedProcesses(t *testing.T) {
	k, pkos, _ := newTestKiller()
	evts := []*event.Event{
		psEvent(0, "idle"),
		psEvent(1, "init"),
		psEvent(9999, "fibratus"), // self
	}
	assert.Nil(t, k.KillAndReport(testRule(), evts))
	assert.Empty(t, pkos.killed)

	// but a regular process is killed
	report := k.KillAndReport(testRule(), []*event.Event{psEvent(600, "evil")})
	require.NotNil(t, report)
	assert.Equal(t, []uint32{600}, report.KilledPids)
}

func TestProcessKillerKillsProcessOnce(t *testing.T) {
	k, pkos, now := newTestKiller()
	e := psEvent(100, "a")

	require.NotNil(t, k.KillAndReport(testRule(), []*event.Event{e}))
	assert.Nil(t, k.KillAndReport(testRule(), []*event.Event{e}))
	assert.Equal(t, 1, pkos.numKilled())

	// the process with the same pid, but a different start time is another process
	reused := psEvent(100, "a")
	reused.Num = 2000
	require.NotNil(t, k.KillAndReport(testRule(), []*event.Event{reused}))
	assert.Equal(t, 2, pkos.numKilled())

	// the record of the kill is forgotten after the ttl
	*now = now.Add(defaultKillTTL + time.Second)
	require.NotNil(t, k.KillAndReport(testRule(), []*event.Event{e}))
	assert.Equal(t, 3, pkos.numKilled())
}

func TestProcessKillerDisarms(t *testing.T) {
	k, pkos, now := newTestKiller(WithKillLimit(2, time.Minute))

	k.KillAndReport(testRule(), []*event.Event{psEvent(100, "a")})
	k.KillAndReport(testRule(), []*event.Event{psEvent(101, "a")})
	report := k.KillAndReport(testRule(), []*event.Event{psEvent(102, "a")})
	require.NotNil(t, report)
	assert.Equal(t, KillActionStatusRuleDisarmed, report.Status)
	assert.Equal(t, []uint32{102}, report.FailedPids)
	assert.True(t, report.KilledAt.IsZero())
	assert.Equal(t, 2, pkos.numKilled())

	// the limit applies to the sliding window
	*now = now.Add(2 * time.Minute)
	report = k.KillAndReport(testRule(), []*event.Event{psEvent(102, "a")})
	require.NotNil(t, report)
	assert.Equal(t, KillActionStatusPerformed, report.Status)
	assert.Equal(t, 3, pkos.numKilled())
}

func TestProcessKillerKillProcess(t *testing.T) {
	k, pkos, _ := newTestKiller(WithKillLimit(2, time.Minute))

	report, err := k.KillProcess("yara", maliciousProcess(100))
	require.NoError(t, err)
	assert.Equal(t, "yara", report.Rule)
	assert.Equal(t, KillActionStatusPerformed, report.Status)
	require.Len(t, pkos.killed, 1)
	assert.Equal(t, []killContext{newKillContext(maliciousProcess(100))}, pkos.killed[0])

	report, err = k.KillProcess("yara", maliciousProcess(100))
	require.NoError(t, err)
	assert.Nil(t, report, "the process is already gone")

	for _, pid := range []uint32{0, 1, k.self} {
		_, err = k.KillProcess("yara", maliciousProcess(pid))
		require.ErrorIs(t, err, ErrKillProtected)
	}
	_, err = k.KillProcess("yara", &pstypes.PS{PID: 101})
	require.ErrorIs(t, err, ErrKillUnidentified)

	pkos.fail[101] = true
	report, err = k.KillProcess("yara", maliciousProcess(101))
	require.ErrorContains(t, err, "process evil (pid 101) couldn't be killed")
	assert.Equal(t, KillActionStatusError, report.Status)
	assert.Equal(t, 2, len(pkos.killed))

	// the matches of the behaviour rules count too
	k.KillAndReport(testRule(), []*event.Event{psEvent(102, "a")})
	report, err = k.KillProcess("yara", maliciousProcess(103))
	require.ErrorIs(t, err, ErrKillDisarmed)
	assert.Equal(t, KillActionStatusRuleDisarmed, report.Status)
	assert.Equal(t, 3, len(pkos.killed))
}

func TestProbeKillProcess(t *testing.T) {
	proc := maliciousProcess(100)
	require.ErrorIs(t, new(Probe).KillProcess("yara", proc), ErrKillUnavailable)

	k, pkos, _ := newTestKiller()
	p := &Probe{PlatformProbe: PlatformProbe{processKiller: k}}
	require.NoError(t, p.KillProcess("yara", proc))
	require.NoError(t, p.KillProcess("yara", proc))
	assert.Equal(t, 1, pkos.numKilled())
}

func TestProcessKillerFailures(t *testing.T) {
	k, pkos, _ := newTestKiller()
	pkos.fail[100] = true
	evts := []*event.Event{psEvent(100, "a"), psEvent(200, "b")}

	report := k.KillAndReport(testRule(), evts)
	require.NotNil(t, report)
	assert.Equal(t, KillActionStatusPartiallyPerformed, report.Status)
	assert.Equal(t, []uint32{100}, report.FailedPids)
	assert.Equal(t, []uint32{200}, report.KilledPids)

	// the failed kill is retried and the killed process is not killed twice
	report = k.KillAndReport(testRule(), evts)
	require.NotNil(t, report)
	assert.Equal(t, KillActionStatusError, report.Status)
	assert.Equal(t, []uint32{100}, report.FailedPids)
	require.Len(t, pkos.killed, 2)
	assert.Len(t, pkos.killed[1], 1)
}

func TestHandleActions(t *testing.T) {
	k, pkos, _ := newTestKiller()
	p := &Probe{PlatformProbe: PlatformProbe{processKiller: k}}

	// the rule without actions does nothing
	p.HandleActions(testRule(), []*event.Event{psEvent(100, "a")})
	assert.Empty(t, pkos.killed)

	p.HandleActions(testRule(policy.ActionDefinition{Kill: &policy.KillAction{}}), []*event.Event{psEvent(100, "a")})
	assert.Equal(t, 1, pkos.numKilled())

	// the probe without the killer skips the kill
	(&Probe{}).HandleActions(testRule(policy.ActionDefinition{Kill: &policy.KillAction{}}), []*event.Event{psEvent(200, "b")})
	assert.Equal(t, 1, pkos.numKilled())
}

func TestKillActionReportString(t *testing.T) {
	r := &KillActionReport{Rule: "r", Status: KillActionStatusPartiallyPerformed, KilledPids: []uint32{1}, FailedPids: []uint32{2}}
	assert.Equal(t, "rule=r status=partially_performed killed=[1] failed=[2]", r.String())
}
