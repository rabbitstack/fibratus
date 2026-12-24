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

package ruleengine

import (
	"context"
	"net"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	semver "github.com/hashicorp/go-version"
	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/fs"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/ps"
	"github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/rulemodel"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/testutil"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func makeEvent(typ event.Type, pid uint32, opts ...testutil.EventOption) *event.Event {
	opts = append([]testutil.EventOption{
		testutil.WithPID(pid),
		testutil.WithPS(testutil.MakePS(pid, "p.exe", testutil.PSSID("S-1-5-18"))),
	}, opts...)
	return testutil.MakeEvent(typ, opts...)
}

func testSnapshotter() ps.Snapshotter { return new(ps.SnapshotterMock) }

func TestEngineStartAndHandleEvent(t *testing.T) {
	kill := def("kill", "evt.name = 'CreateProcess' and ps.name = 'evil.exe'")
	kill.Action = []policy.ActionDefinition{{Kill: &policy.KillAction{}}}
	iso := def("isolate", "evt.name = 'CreateFile'")
	whitelist := []net.IP{net.ParseIP("10.0.0.1")}
	iso.Action = []policy.ActionDefinition{{Isolate: &policy.IsolateAction{Whitelist: whitelist}}}

	p := &fakeProvider{policies: []*policy.Policy{behaviour("p", kill, iso, def("plain", "evt.name = 'WriteFile'"))}}
	fa := &fakeAlerts{}
	rec := &recorder{}
	// the probe would carry out the actions, so it is left out
	e := newTestEngine(t, true, p, nil, fa, WithRuleSetListeners(rec))
	startEngine(t, e)

	assert.True(t, p.started)
	assert.Equal(t, 3, e.GetRuleSet().Len())

	// event that no rule is interested in
	require.NoError(t, e.HandleEvent(testutil.MakeEvent(event.RegSetValue)))
	assert.Empty(t, fa.alerts)

	// rule with the kill action
	evil := testutil.MakeEvent(event.CreateProcess, testutil.WithPS(testutil.MakePS(7, "evil.exe")))
	require.NoError(t, e.HandleEvent(evil))
	require.Len(t, fa.alerts, 1)
	matches := rec.take()
	require.Len(t, matches, 1)
	assert.Equal(t, "kill", matches[0].Rule.Name)
	assert.NotNil(t, matches[0].Rule.Action[0].Kill)
	assert.Equal(t, []*event.Event{evil}, matches[0].Events)

	// the rule with the isolate action
	require.NoError(t, e.HandleEvent(testutil.MakeEvent(event.CreateFile)))
	matches = rec.take()
	require.Len(t, matches, 1)
	assert.Equal(t, whitelist, matches[0].Rule.Action[0].Isolate.Whitelist)

	// rule without explicit actions only sends the alert
	require.NoError(t, e.HandleEvent(testutil.MakeEvent(event.WriteFile)))
	assert.Len(t, fa.alerts, 3)
	matches = rec.take()
	require.Len(t, matches, 1)
	// only the built-in log action
	require.Len(t, matches[0].Rule.Action, 1)
	assert.NotNil(t, matches[0].Rule.Action[0].Log)

	// the event that doesn't satisfy the rule condition doesn't match
	benign := testutil.MakeEvent(event.CreateProcess, testutil.WithPS(testutil.MakePS(8, "good.exe")))
	require.NoError(t, e.HandleEvent(benign))
	assert.Empty(t, rec.take())
	assert.Len(t, fa.alerts, 3)
}

func TestEngineRuleMatchIsRuleSetListener(t *testing.T) {
	p := &fakeProvider{policies: []*policy.Policy{behaviour("p", def("a", "evt.name = 'CreateFile'"))}}
	fa := &fakeAlerts{}
	e := newTestEngine(t, true, p, nil, fa)
	startEngine(t, e)

	rule := e.GetRuleSet().GetRuleByID("id-a")
	evt := testutil.MakeEvent(event.CreateFile)
	// the engine always lets the other listeners be notified
	assert.True(t, e.RuleMatch(rule, []*event.Event{evt}))
	assert.Len(t, fa.alerts, 1)
	assert.Equal(t, []*event.Event{evt}, fa.alerts[0].Events)
}

func TestEngineMatchAll(t *testing.T) {
	policies := []*policy.Policy{behaviour("p", def("a", "evt.name = 'CreateFile'"), def("b", "evt.name = 'CreateFile'"))}

	for _, matchAll := range []bool{true, false} {
		p := &fakeProvider{policies: policies}
		fa := &fakeAlerts{}
		e := newTestEngine(t, matchAll, p, nil, fa)
		startEngine(t, e)
		require.NoError(t, e.HandleEvent(testutil.MakeEvent(event.CreateFile)))
		if matchAll {
			assert.Len(t, fa.alerts, 2)
		} else {
			assert.Len(t, fa.alerts, 1)
		}
	}
}

func TestEngineAlert(t *testing.T) {
	r := def("r", "evt.name = 'CreateFile'")
	r.Output = "%ps.name created file"
	r.Severity = "high"
	r.Description = "desc"
	r.Tags = []string{"t1"}
	r.Labels = map[string]string{"tactic.id": "TA0002"}
	p := &fakeProvider{policies: []*policy.Policy{behaviour("p", r)}}
	fa := &fakeAlerts{}
	e := newTestEngine(t, true, p, nil, fa)
	startEngine(t, e)

	evt := testutil.MakeEvent(event.CreateFile, testutil.WithPS(testutil.MakePS(7, "evil.exe")))
	require.NoError(t, e.HandleEvent(evt))
	require.Len(t, fa.alerts, 1)
	alert := fa.alerts[0]
	assert.Equal(t, "id-r", alert.ID)
	assert.Equal(t, "r", alert.Title)
	assert.Equal(t, "evil.exe created file", alert.Text)
	assert.Equal(t, "desc", alert.Description)
	assert.Equal(t, []string{"t1"}, alert.Tags)
	assert.Equal(t, r.Labels, alert.Labels)
	assert.Equal(t, alertsender.High, alert.Severity)
	assert.Equal(t, []*event.Event{evt}, alert.Events)
}

func TestEngineWithoutActionImplementations(t *testing.T) {
	r := def("r", "evt.name = 'CreateFile'")
	r.Action = []policy.ActionDefinition{{Kill: &policy.KillAction{}}, {Isolate: &policy.IsolateAction{}}}
	p := &fakeProvider{policies: []*policy.Policy{behaviour("p", r)}}
	e := newTestEngine(t, true, p, nil, nil)
	startEngine(t, e)

	proc := &event.Event{
		Type:   event.CreateProcess,
		PID:    859,
		Params: event.Params{},
		Tags:   make(map[string]string),
	}
	netevt := &event.Event{
		Type: event.Recv,
		PID:  859,
		Params: event.ParamsOf(
			event.NewParam(params.NetDport, params.Uint16, params.U16(uint16(443))),
		),
		Tags: make(map[string]string),
	}

	require.NoError(t, e.HandleEvent(proc))
	require.NoError(t, e.HandleEvent(netevt))
}

func TestEngineReloadsOnSignal(t *testing.T) {
	p := &fakeProvider{policies: []*policy.Policy{behaviour("p", def("a", "evt.name = 'CreateFile'"))}}
	e := newTestEngine(t, true, p, nil, nil)
	reload := startEngine(t, e)

	// the provider changed the policies without notifying the loader
	p.mu.Lock()
	p.policies = []*policy.Policy{behaviour("p", def("a", "evt.name = 'CreateFile'"), def("b", "evt.name = 'WriteFile'"))}
	p.mu.Unlock()
	assert.Equal(t, 1, e.GetRuleSet().Len())

	reload <- struct{}{}
	waitFor(t, func() bool { return e.GetRuleSet().Len() == 2 })
}

func TestEngineReloadDiscardsSequenceState(t *testing.T) {
	seq := `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| by ps.pid
		  |evt.name = 'CreateFile'| by ps.pid
	`
	p := &fakeProvider{policies: []*policy.Policy{behaviour("p", def("seq", seq))}}
	fa := &fakeAlerts{}
	e := newTestEngine(t, true, p, nil, fa)
	startEngine(t, e)

	require.NoError(t, e.HandleEvent(makeEvent(event.CreateProcess, 1)))
	// the rule set built after the reload starts from the clean sequence state
	before := e.GetRuleSet()
	p.update(nil, behaviour("p", def("seq", seq)))
	waitFor(t, func() bool { return e.GetRuleSet() != before })
	require.NoError(t, e.HandleEvent(makeEvent(event.CreateFile, 1)))
	assert.Empty(t, fa.alerts)

	require.NoError(t, e.HandleEvent(makeEvent(event.CreateProcess, 2)))
	require.NoError(t, e.HandleEvent(makeEvent(event.CreateFile, 2)))
	require.Len(t, fa.alerts, 1)

	// all events that participated in the sequence match are part of the alert
	assert.Equal(t, "seq", fa.alerts[0].Title)
	assert.Len(t, fa.alerts[0].Events, 2)
}

func TestEngineHeartbeats(t *testing.T) {
	p := &fakeProvider{policies: []*policy.Policy{
		behaviour("a.yml", def("a", "evt.name = 'CreateFile'"), def("b", "evt.name = 'WriteFile'")),
		behaviour("b.yml", def("c", "evt.name = 'CreateProcess'")),
	}}
	hb := &fakeHeartbeats{}
	e := newTestEngine(t, true, p, nil, nil,
		WithHeartbeatSender(hb), WithHeartbeatIntervals(10*time.Millisecond, 20*time.Millisecond))
	startEngine(t, e)

	// the heartbeat is sent when the rules are loaded, and then periodically
	waitFor(t, func() bool { return hb.count() >= 4 })

	last := hb.last()
	assert.Equal(t, 3, last.NumberRules)
	require.Len(t, last.Policies, 2)
	assert.Equal(t, HeartbeatPolicy{Name: "a.yml", Source: "a.yml", Rules: 2}, last.Policies[0])
	assert.Equal(t, 1, last.Policies[1].Rules)
	assert.False(t, last.Time.IsZero())
}

func TestEngineReloadSendsHeartbeatImmediately(t *testing.T) {
	p := &fakeProvider{policies: []*policy.Policy{behaviour("p", def("a", "evt.name = 'CreateFile'"))}}
	hb := &fakeHeartbeats{}
	// the period is long, so only the load triggered heartbeats are observed
	e := newTestEngine(t, true, p, nil, nil,
		WithHeartbeatSender(hb), WithHeartbeatIntervals(time.Hour, time.Hour))
	startEngine(t, e)

	waitFor(t, func() bool { return hb.count() == 1 })
	assert.Equal(t, 1, hb.last().NumberRules)

	p.update(nil, behaviour("p", def("a", "evt.name = 'CreateFile'"), def("b", "evt.name = 'WriteFile'")))
	waitFor(t, func() bool { return hb.count() == 2 })
	assert.Equal(t, 2, hb.last().NumberRules)
}

func TestEngineConcurrentHandleEventAndReload(t *testing.T) {
	p := &fakeProvider{policies: []*policy.Policy{behaviour("p", def("a", "evt.name = 'CreateFile'"))}}
	fa := &fakeAlerts{}
	e := newTestEngine(t, true, p, nil, fa)
	startEngine(t, e)

	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = e.HandleEvent(testutil.MakeEvent(event.CreateFile))
				}
			}
		}()
	}
	for i := 0; i < 20; i++ {
		p.update(nil, behaviour("p", def("a", "evt.name = 'CreateFile'"), def("b", "evt.name = 'WriteFile'")))
		time.Sleep(time.Millisecond)
	}
	close(stop)
	wg.Wait()
	waitFor(t, func() bool { return e.GetRuleSet().Len() == 2 })
}

func TestEngineLoadsPoliciesPartially(t *testing.T) {
	p := &fakeProvider{policies: []*policy.Policy{behaviour("p",
		def("good", "evt.name = 'CreateFile'"),
		def("bad", "evt.nnname = 'x'"),
		&policy.RuleDef{ID: "future", Name: "future", Condition: "evt.name = 'WriteFile'", MinEngineVersion: "99.0.0"},
	)}}
	fa := &fakeAlerts{}
	var loadErr error
	e := newTestEngine(t, true, p, nil, fa,
		WithRuleFilters(rules.NewEngineVersionFilter(semver.Must(semver.NewVersion("3.0.0")))))
	e.SetRulesetLoadedCallback(func(_ *rules.RuleSet, err error) { loadErr = err })
	startEngine(t, e)

	// the broken rule doesn't disable the others
	require.Error(t, loadErr)
	assert.Contains(t, loadErr.Error(), `"bad"`)
	rs := e.GetRuleSet()
	assert.Equal(t, []policy.RuleID{"id-good"}, rs.ListRuleIDs())
	// the rule that needs a newer engine is filtered out and reported
	require.Len(t, rs.GetDiscarded(), 1)
	assert.Equal(t, "future", rs.GetDiscarded()[0].Name)

	require.NoError(t, e.HandleEvent(testutil.MakeEvent(event.CreateFile)))
	assert.Len(t, fa.alerts, 1)
}

func TestEngineReloadsWhenProviderReportsChanges(t *testing.T) {
	p := &fakeProvider{policies: []*policy.Policy{behaviour("p",
		def("reg", "evt.name = 'RegOpenKey' and registry.path imatches ('a*')"))}}
	fa := &fakeAlerts{}
	pr := newTestProbe(t)
	e := newTestEngine(t, true, p, pr, fa)
	startEngine(t, e)

	scope := rules.Scope{Type: event.RegOpenKey}
	b := rules.ApproverProviderFunc(func(eval.Field) (string, bool) { return "bcd", true })
	assert.False(t, e.GetRuleSet().GetApprovers().Approve(scope, b))

	p.update(nil, behaviour("p",
		def("reg", "evt.name = 'RegOpenKey' and registry.path imatches ('a*')"),
		def("reg2", "evt.name = 'RegOpenKey' and registry.path imatches ('b*')"),
		def("file", "evt.name = 'CreateFile'"),
	))

	waitFor(t, func() bool { return e.GetRuleSet().Len() == 3 })
	// the event source receives every rule set the engine loads
	assert.Same(t, e.GetRuleSet(), pr.GetRuleSet())
	assert.True(t, e.GetRuleSet().GetApprovers().Approve(scope, b))
	assert.True(t, e.GetRuleSet().ContainsCategory(event.File))

	require.NoError(t, e.HandleEvent(testutil.MakeEvent(event.CreateFile)))
	assert.Len(t, fa.alerts, 1)
}

func TestEngineRunsSequenceRuleFromFile(t *testing.T) {
	fa := &fakeAlerts{}
	p := policy.NewDirProvider([]string{"_fixtures/sequence_rule_complex.yml"}, nil)
	e := newTestEngine(t, true, p, nil, fa)
	startEngine(t, e)
	require.Equal(t, 1, e.GetRuleSet().Len())

	firefox := &types.PS{
		PID:  2243,
		Name: "firefox.exe",
		Exe:  "C:\\Program Files\\Mozilla Firefox\\firefox.exe",
	}
	e1 := testutil.MakeEvent(event.CreateProcess, testutil.WithNum(1), testutil.WithPS(firefox),
		testutil.WithParams(
			event.NewParam(params.ProcessID, params.PID, params.U32(2243)),
			event.NewParam(params.ProcessName, params.String, params.Str("firefox.exe")),
		))
	e2 := testutil.MakeEvent(event.CreateFile, testutil.WithNum(2), testutil.WithOffset(250*time.Millisecond), testutil.WithPS(firefox),
		testutil.WithParams(
			event.NewParam(params.FilePath, params.String, params.Str("C:\\Temp\\dropper.exe")),
			event.NewParam(params.FileOperation, params.Enum, params.U32(2), params.WithEnum(fs.FileCreateDispositions)),
		))
	e3 := testutil.MakeEvent(event.Connect, testutil.WithNum(4), testutil.WithOffset(time.Second), testutil.WithPS(firefox),
		testutil.WithParams(
			event.NewParam(params.NetDIP, params.IPv4, params.IPAddr(net.ParseIP("10.0.2.3"))),
		))

	require.NoError(t, e.HandleEvent(e1))
	require.NoError(t, e.HandleEvent(e2))
	assert.Empty(t, fa.alerts)
	require.NoError(t, e.HandleEvent(e3))

	require.Len(t, fa.alerts, 1)
	m := fa.alerts[0]
	assert.Equal(t, "572902be-76e9-4ee7-a48a-6275fa571cf4", m.ID)
	assert.Len(t, m.Events, 3)
	assert.Equal(t, "firefox.exe process initiated outbound communication to 10.0.2.3", m.Text)
}

// startVictim starts the process the kill action terminates. It returns the
// creation time that the killer expects in the process creation event, and the
// channel that is closed when the process exits.
func startVictim(t *testing.T) (*exec.Cmd, time.Time, <-chan struct{}) {
	t.Helper()
	cmd := exec.Command("cmd.exe", "/c", "ping -n 60 127.0.0.1 > nul")
	require.NoError(t, cmd.Start())
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
	require.NoError(t, err)
	defer windows.CloseHandle(h)
	var creation, exit, kernel, user windows.Filetime
	require.NoError(t, windows.GetProcessTimes(h, &creation, &exit, &kernel, &user))
	return cmd, time.Unix(0, creation.Nanoseconds()), exited
}

func assertExited(t *testing.T, exited <-chan struct{}) {
	t.Helper()
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Fatal("the process should have been killed")
	}
}

func assertRunning(t *testing.T, exited <-chan struct{}) {
	t.Helper()
	select {
	case <-exited:
		t.Fatal("the process shouldn't have been killed")
	default:
	}
}

func TestEngineKillActionAndAlert(t *testing.T) {
	fa := &fakeAlerts{}
	rec := &recorder{}
	p := policy.NewDirProvider([]string{"_fixtures/kill_action.yml"}, nil)
	e := newTestEngine(t, true, p, newTestProbe(t), fa, WithRuleSetListeners(rec))
	startEngine(t, e)
	require.Equal(t, 1, e.GetRuleSet().Len())

	cmd, started, exited := startVictim(t)
	pid := uint32(cmd.Process.Pid)
	newEvent := func(name string) *event.Event {
		return testutil.MakeEvent(event.CreateProcess, testutil.WithTimestamp(started), testutil.WithPID(pid), testutil.WithPS(testutil.MakePS(pid, name)),
			testutil.WithParams(
				event.NewParam(params.ProcessID, params.PID, params.U32(pid)),
				event.NewParam(params.ProcessName, params.String, params.Str(name)),
			))
	}

	// the event that doesn't satisfy the condition leaves the process alone
	require.NoError(t, e.HandleEvent(newEvent("benign.exe")))
	assert.Empty(t, fa.alerts)
	assertRunning(t, exited)

	evt := newEvent("victim.exe")
	require.NoError(t, e.HandleEvent(evt))
	assertExited(t, exited)

	matches := rec.take()
	require.Len(t, matches, 1)
	assert.Equal(t, []*event.Event{evt}, matches[0].Events)
	require.Len(t, fa.alerts, 1)
	alert := fa.alerts[0]
	assert.Equal(t, "172902be-76e9-4ee7-a48a-6275fa571cf4", alert.ID)
	assert.Equal(t, "Kill victim process", alert.Title)
	assert.Equal(t, "victim.exe process was killed", alert.Text)
	assert.Equal(t, alertsender.Critical, alert.Severity)
	assert.Equal(t, []string{"tag1", "tag2"}, alert.Tags)
}

func TestEngineKillActionOnSequenceRule(t *testing.T) {
	fa := &fakeAlerts{}
	p := policy.NewDirProvider([]string{"_fixtures/sequence_kill_action.yml"}, nil)
	e := newTestEngine(t, true, p, newTestProbe(t), fa)
	startEngine(t, e)
	require.Equal(t, 1, e.GetRuleSet().Len())

	cmd, started, exited := startVictim(t)
	pid := uint32(cmd.Process.Pid)
	ps := testutil.MakePS(pid, "seqvictim.exe")
	e1 := testutil.MakeEvent(event.CreateProcess, testutil.WithNum(1), testutil.WithTimestamp(started), testutil.WithPID(pid), testutil.WithPS(ps),
		testutil.WithParams(
			event.NewParam(params.ProcessID, params.PID, params.U32(pid)),
			event.NewParam(params.ProcessName, params.String, params.Str("seqvictim.exe")),
		))
	e2 := testutil.MakeEvent(event.CreateFile, testutil.WithNum(2), testutil.WithTimestamp(started.Add(100*time.Millisecond)), testutil.WithPID(pid), testutil.WithPS(ps),
		testutil.WithParams(event.NewParam(params.FilePath, params.String, params.Str("C:\\Temp\\dropper.exe"))))

	// the first step alone doesn't complete the sequence
	require.NoError(t, e.HandleEvent(e1))
	assert.Empty(t, fa.alerts)
	assertRunning(t, exited)

	require.NoError(t, e.HandleEvent(e2))
	assertExited(t, exited)
	require.Len(t, fa.alerts, 1)
	alert := fa.alerts[0]
	assert.Equal(t, "272902be-76e9-4ee7-a48a-6275fa571cf4", alert.ID)
	assert.Equal(t, alertsender.High, alert.Severity)
	assert.Len(t, alert.Events, 2)
	assert.Equal(t, "seqvictim.exe dropped C:\\Temp\\dropper.exe", alert.Text)
}

func TestEngineSimpleAndSequenceRulesTogether(t *testing.T) {
	fa := &fakeAlerts{}
	rec := &recorder{}
	p := policy.NewDirProvider([]string{"_fixtures/kill_action.yml", "_fixtures/sequence_kill_action.yml"}, nil)
	e := newTestEngine(t, true, p, newTestProbe(t), fa, WithRuleSetListeners(rec))
	startEngine(t, e)
	require.Equal(t, 2, e.GetRuleSet().Len())

	simple, simpleStarted, exitedSimple := startVictim(t)
	seq, seqStarted, exitedSeq := startVictim(t)
	sp, qp := uint32(simple.Process.Pid), uint32(seq.Process.Pid)

	createProcess := func(pid uint32, name string, started time.Time, seqNo uint64) *event.Event {
		return testutil.MakeEvent(event.CreateProcess, testutil.WithNum(seqNo), testutil.WithTimestamp(started), testutil.WithPID(pid),
			testutil.WithPS(testutil.MakePS(pid, name)),
			testutil.WithParams(
				event.NewParam(params.ProcessID, params.PID, params.U32(pid)),
				event.NewParam(params.ProcessName, params.String, params.Str(name)),
			))
	}

	// the interleaved events, only the simple rule matches so far
	require.NoError(t, e.HandleEvent(createProcess(qp, "seqvictim.exe", seqStarted, 1)))
	require.NoError(t, e.HandleEvent(createProcess(sp, "victim.exe", simpleStarted, 2)))
	assertExited(t, exitedSimple)
	assertRunning(t, exitedSeq)
	require.Len(t, fa.alerts, 1)
	assert.Equal(t, "Kill victim process", fa.alerts[0].Title)

	dropper := testutil.MakeEvent(event.CreateFile, testutil.WithNum(3), testutil.WithTimestamp(seqStarted.Add(100*time.Millisecond)),
		testutil.WithPID(qp), testutil.WithPS(testutil.MakePS(qp, "seqvictim.exe")),
		testutil.WithParams(event.NewParam(params.FilePath, params.String, params.Str("C:\\Temp\\dropper.exe"))))
	require.NoError(t, e.HandleEvent(dropper))
	assertExited(t, exitedSeq)
	require.Len(t, fa.alerts, 2)
	assert.Equal(t, "Kill sequence victim process", fa.alerts[1].Title)

	var names []string
	for _, m := range rec.take() {
		names = append(names, m.Rule.Name)
		assert.NotNil(t, m.Rule.Action[0].Kill)
	}
	assert.Equal(t, []string{"Kill victim process", "Kill sequence victim process"}, names)
}

const (
	bundledRules  = "../../rules/*.yml"
	bundledMacros = "../../rules/macros/macros.yml"
	// stepGap is the distance between the consecutive events of a scenario.
	stepGap = 100 * time.Millisecond
)

// scenario describes the synthetic events that make the bundled rule match, along with
// the variants of the same events that must leave the rule silent. Events are built by
// the function, so each run gets its own process state and sequence state.
type scenario struct {
	rule  string
	match func() []*event.Event
	// variants are other event chains that must produce the alert
	variants map[string]func() []*event.Event
	benign   map[string]func() []*event.Event
}

func proc(pid uint32, name, exe string, opts ...testutil.PSOption) *types.PS {
	opts = append([]testutil.PSOption{testutil.PSExe(exe), testutil.PSSID("S-1-5-21-1")}, opts...)
	return testutil.MakePS(pid, name, opts...)
}

func createProcess(ps *types.PS) *event.Event {
	return testutil.MakeEvent(event.CreateProcess, testutil.WithPS(ps), testutil.WithParams(
		event.NewParam(params.ProcessID, params.PID, params.U32(ps.PID)),
		event.NewParam(params.ProcessName, params.String, params.Str(ps.Name)),
		event.NewParam(params.Exe, params.String, params.Str(ps.Exe)),
		event.NewParam(params.Cmdline, params.String, params.Str(ps.Cmdline)),
	))
}

func fileEvent(typ event.Type, ps *types.PS, path string, disposition uint32) *event.Event {
	return testutil.MakeEvent(typ, testutil.WithPS(ps), testutil.WithParams(
		event.NewParam(params.FilePath, params.DOSPath, params.Str(path)),
		event.NewParam(params.FileOperation, params.Enum, params.U32(disposition), params.WithEnum(fs.FileCreateDispositions)),
		event.NewParam(params.NTStatus, params.Status, params.U32(0)),
	))
}

// openFile is a successful open of the existing file.
func openFile(ps *types.PS, path string) *event.Event {
	return fileEvent(event.CreateFile, ps, path, 1)
}

// createFile is a successful creation of the new file.
func createFile(ps *types.PS, path string) *event.Event {
	return fileEvent(event.CreateFile, ps, path, 2)
}

func registryEvent(typ event.Type, ps *types.PS, path string) *event.Event {
	return testutil.MakeEvent(typ, testutil.WithPS(ps), testutil.WithParams(
		event.NewParam(params.RegPath, params.Key, params.Str(path)),
		event.NewParam(params.NTStatus, params.Status, params.U32(0)),
	))
}

func openRegistry(ps *types.PS, path string) *event.Event {
	return registryEvent(event.RegOpenKey, ps, path)
}

func setValue(ps *types.PS, path string) *event.Event {
	return registryEvent(event.RegSetValue, ps, path)
}

// targets are the processes the events act on, by their pid.
var targets sync.Map

// trackTarget makes the process the event acts on known to the engine,
// unless the process acts on itself.
func trackTarget(ps *types.PS, pid uint32, exe string) {
	if pid != ps.PID {
		targets.Store(pid, proc(pid, filepath.Base(exe), exe))
	}
}

func findTarget(pid uint32) *types.PS {
	v, ok := targets.Load(pid)
	if !ok {
		return nil
	}
	return v.(*types.PS)
}

func openProcess(ps *types.PS, target string, mask uint32) *event.Event {
	trackTarget(ps, 500, target)
	return testutil.MakeEvent(event.OpenProcess, testutil.WithPS(ps), testutil.WithParams(
		event.NewParam(params.ProcessID, params.PID, params.U32(500)),
		event.NewParam(params.DesiredAccess, params.Flags32, params.U32(mask), params.WithFlags(params.PsAccessRightFlags)),
		event.NewParam(params.NTStatus, params.Status, params.U32(0)),
	))
}

func loadModule(ps *types.PS, path string) *event.Event {
	return testutil.MakeEvent(event.LoadModule, testutil.WithPS(ps), testutil.WithParams(
		event.NewParam(params.ModulePath, params.DOSPath, params.Str(path)),
	))
}

// loadExecutable loads the executable into the target process.
func loadExecutable(ps *types.PS, target uint32, path string, base uint64) *event.Event {
	trackTarget(ps, target, allowExe)
	return testutil.MakeEvent(event.LoadModule, testutil.WithPS(ps), testutil.WithParams(
		event.NewParam(params.ProcessID, params.PID, params.U32(target)),
		event.NewParam(params.ModulePath, params.DOSPath, params.Str(path)),
		event.NewParam(params.ModuleBase, params.Address, params.U64(base)),
	))
}

func loadUnsignedDLL(ps *types.PS) *event.Event {
	return testutil.MakeEvent(event.LoadModule, testutil.WithPS(ps), testutil.WithParams(
		append(testutil.ModuleParams(`C:\Users\bob\evil.dll`, false), event.NewParam(params.ProcessID, params.PID, params.U32(ps.PID)))...))
}

// unmapImage unmaps the executable view of the image section from the target process.
func unmapImage(ps *types.PS, target uint32, path string, base uint64) *event.Event {
	trackTarget(ps, target, allowExe)
	return testutil.MakeEvent(event.UnmapViewOfSection, testutil.WithPS(ps), testutil.WithParams(
		event.NewParam(params.ProcessID, params.PID, params.U32(target)),
		event.NewParam(params.FilePath, params.Path, params.Str(path)),
		event.NewParam(params.FileViewBase, params.Address, params.U64(base)),
		event.NewParam(params.FileViewSize, params.Uint64, params.U64(0x100000)),
		event.NewParam(params.FileViewSectionType, params.Enum, params.U32(va.SectionImage)),
		event.NewParam(params.MemProtect, params.Uint32, params.U32(uint32(sys.SectionRWX))),
	))
}

// mapView maps the view of the pagefile section into the target process.
func mapView(ps *types.PS, target, prot uint32) *event.Event {
	trackTarget(ps, target, allowExe)
	return testutil.MakeEvent(event.MapViewOfSection, testutil.WithPS(ps), testutil.WithParams(
		event.NewParam(params.ProcessID, params.PID, params.U32(target)),
		event.NewParam(params.FileViewSize, params.Uint64, params.U64(0x5000)),
		event.NewParam(params.FileViewSectionType, params.Enum, params.U32(va.SectionPagefile)),
		event.NewParam(params.MemProtect, params.Flags32, params.U32(prot), params.WithFlags(params.ViewProtectionFlags)),
	))
}

func connect(ps *types.PS, dip string, dport uint16) *event.Event {
	return testutil.MakeEvent(event.Connect, testutil.WithPS(ps), testutil.WithParams(
		event.NewParam(params.NetDIP, params.IPv4, params.IPAddr(net.ParseIP(dip))),
		event.NewParam(params.NetDport, params.Uint16, params.U16(dport)),
	))
}

// evts is a shorthand for the event chain of a scenario.
func evts(e ...*event.Event) []*event.Event { return e }

const (
	lsass    = `C:\Windows\System32\lsass.exe`
	evilExe  = `C:\Users\bob\AppData\Local\Temp\evil.exe`
	allowExe = `C:\Program Files\Vendor\agent.exe`
)

var bundledScenarios = []scenario{
	{
		rule: "File access to SAM database",
		match: func() []*event.Event {
			return evts(openFile(proc(10, "evil.exe", evilExe), `C:\Windows\System32\config\SAM`))
		},
		benign: map[string]func() []*event.Event{
			"allowed process": func() []*event.Event {
				return evts(openFile(proc(10, "lsass.exe", lsass), `C:\Windows\System32\config\SAM`))
			},
			"file is created": func() []*event.Event {
				return evts(createFile(proc(10, "evil.exe", evilExe), `C:\Windows\System32\config\SAM`))
			},
			"other file": func() []*event.Event {
				return evts(openFile(proc(10, "evil.exe", evilExe), `C:\Windows\System32\config\SOFTWARE`))
			},
		},
	},
	{
		rule: "Credential Manager access via known tools",
		match: func() []*event.Event {
			return evts(createProcess(proc(10, "cmdkey.exe", `C:\Windows\System32\cmdkey.exe`, testutil.PSCmdline(`cmdkey.exe /list`))))
		},
		benign: map[string]func() []*event.Event{
			"no list argument": func() []*event.Event {
				return evts(createProcess(proc(10, "cmdkey.exe", `C:\Windows\System32\cmdkey.exe`, testutil.PSCmdline(`cmdkey.exe /add:x`))))
			},
			"other tool": func() []*event.Event {
				return evts(createProcess(proc(10, "notepad.exe", `C:\Windows\notepad.exe`, testutil.PSCmdline(`notepad.exe /list`))))
			},
		},
	},
	{
		rule: "LSASS memory dump preparation via SilentProcessExit",
		match: func() []*event.Event {
			return evts(setValue(proc(10, "evil.exe", evilExe),
				`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\lsass.exe\ReportingMode`))
		},
		benign: map[string]func() []*event.Event{
			"other image": func() []*event.Event {
				return evts(setValue(proc(10, "evil.exe", evilExe),
					`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe\ReportingMode`))
			},
			"key is only opened": func() []*event.Event {
				return evts(openRegistry(proc(10, "evil.exe", evilExe),
					`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\lsass.exe`))
			},
		},
	},
	{
		rule: "LSASS memory dump via Windows Error Reporting",
		match: func() []*event.Event {
			w := proc(10, "WerFault.exe", `C:\Windows\System32\WerFault.exe`)
			return evts(createProcess(w), createFile(w, `C:\Windows\Temp\lsass.exe.dmp`))
		},
		benign: map[string]func() []*event.Event{
			"other process": func() []*event.Event {
				w := proc(10, "notepad.exe", `C:\Windows\notepad.exe`)
				return evts(createProcess(w), createFile(w, `C:\Windows\Temp\lsass.exe.dmp`))
			},
			"other file": func() []*event.Event {
				w := proc(10, "WerFault.exe", `C:\Windows\System32\WerFault.exe`)
				return evts(createProcess(w), createFile(w, `C:\Windows\Temp\notepad.exe.dmp`))
			},
			"file created by other process": func() []*event.Event {
				w := proc(10, "WerFault.exe", `C:\Windows\System32\WerFault.exe`)
				return evts(createProcess(w), createFile(proc(11, "WerFault.exe", `C:\Windows\System32\WerFault.exe`), `C:\Windows\Temp\lsass.exe.dmp`))
			},
		},
	},
	{
		rule: "Potential LSASS memory dump",
		match: func() []*event.Event {
			p := proc(10, "evil.exe", evilExe)
			return evts(openProcess(p, lsass, windows.PROCESS_VM_READ), createFile(p, `C:\Users\bob\lsass.dmp`))
		},
		benign: map[string]func() []*event.Event{
			"allowed process": func() []*event.Event {
				p := proc(10, "svchost.exe", `C:\Windows\System32\svchost.exe`)
				return evts(openProcess(p, lsass, windows.PROCESS_VM_READ), createFile(p, `C:\Users\bob\lsass.dmp`))
			},
			"harmless access mask": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(openProcess(p, lsass, windows.PROCESS_QUERY_LIMITED_INFORMATION), createFile(p, `C:\Users\bob\lsass.dmp`))
			},
			"other target": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(openProcess(p, `C:\Windows\notepad.exe`, windows.PROCESS_VM_READ), createFile(p, `C:\Users\bob\lsass.dmp`))
			},
			"other extension": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(openProcess(p, lsass, windows.PROCESS_VM_READ), createFile(p, `C:\Users\bob\lsass.txt`))
			},
		},
	},
	{
		rule: "Suspicious LSASS process access",
		match: func() []*event.Event {
			return evts(openProcess(proc(10, "evil.exe", evilExe), lsass, windows.PROCESS_VM_READ))
		},
		// the final user module has to be trusted and signed by Microsoft to be excused,
		// and the certificate subject can't be synthesized, so these only match
		variants: map[string]func() []*event.Event{
			"unsigned final user module": func() []*event.Event {
				app := testutil.UserFrame(`C:\Users\bob\AppData\Local\Temp\app.dll`, "Run")
				return evts(with(openProcess(proc(10, "evil.exe", evilExe, testutil.PSFrameModule(app, false)), lsass, windows.PROCESS_VM_READ),
					stack(ntdll("NtOpenProcess"), kernelbase("OpenProcess"), app)))
			},
			"trusted final user module without Microsoft certificate": func() []*event.Event {
				app := testutil.UserFrame(`C:\Users\bob\AppData\Local\Temp\app.dll`, "Run")
				return evts(with(openProcess(proc(10, "evil.exe", evilExe, testutil.PSFrameModule(app, true)), lsass, windows.PROCESS_VM_READ),
					stack(ntdll("NtOpenProcess"), kernelbase("OpenProcess"), app)))
			},
			"trusted final user module with the dump module in the stack": func() []*event.Event {
				app := testutil.UserFrame(`C:\Users\bob\AppData\Local\Temp\app.dll`, "Run")
				return evts(with(openProcess(proc(10, "evil.exe", evilExe, testutil.PSFrameModule(app, true)), lsass, windows.PROCESS_VM_READ),
					stack(ntdll("NtOpenProcess"), kernelbase("OpenProcess"),
						testutil.UserFrame(`C:\Windows\System32\dbgcore.dll`, "MiniDumpWriteDump"), app)))
			},
		},
		benign: map[string]func() []*event.Event{
			"installed software": func() []*event.Event {
				return evts(openProcess(proc(10, "agent.exe", allowExe), lsass, windows.PROCESS_VM_READ))
			},
			"lsass spawned by wininit": func() []*event.Event {
				parent := proc(5, "wininit.exe", `C:\Windows\System32\wininit.exe`)
				return evts(openProcess(proc(10, "lsass.exe", lsass, testutil.PSParent(parent)), lsass, windows.PROCESS_VM_READ))
			},
		},
	},
	{
		rule: "Potential NTLM hash leak via MS Photos",
		match: func() []*event.Event {
			photos := proc(10, "Photos.exe", `C:\Program Files\WindowsApps\Photos.exe`,
				testutil.PSParent(proc(5, "explorer.exe", `C:\Windows\explorer.exe`)),
				testutil.PSCmdline(`Photos.exe ms-photos:viewer?fileName=%5C%5C8.8.8.8%5Cshare%5Cimg.png`))
			return evts(createProcess(photos), connect(proc(4, "System", ""), "8.8.8.8", 445))
		},
		benign: map[string]func() []*event.Event{
			"internal share": func() []*event.Event {
				photos := proc(10, "Photos.exe", `C:\Program Files\WindowsApps\Photos.exe`,
					testutil.PSParent(proc(5, "explorer.exe", `C:\Windows\explorer.exe`)),
					testutil.PSCmdline(`Photos.exe ms-photos:viewer?fileName=%5C%5C8.8.8.8%5Cshare%5Cimg.png`))
				return evts(createProcess(photos), connect(proc(4, "System", ""), "10.0.0.8", 445))
			},
			"other port": func() []*event.Event {
				photos := proc(10, "Photos.exe", `C:\Program Files\WindowsApps\Photos.exe`,
					testutil.PSParent(proc(5, "explorer.exe", `C:\Windows\explorer.exe`)),
					testutil.PSCmdline(`Photos.exe ms-photos:viewer?fileName=%5C%5C8.8.8.8%5Cshare%5Cimg.png`))
				return evts(createProcess(photos), connect(proc(4, "System", ""), "8.8.8.8", 443))
			},
		},
	},
	{
		rule: "Registry access to SAM database",
		match: func() []*event.Event {
			p := proc(10, "evil.exe", evilExe)
			return evts(createProcess(p), openRegistry(p, `HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Account\F`))
		},
		benign: map[string]func() []*event.Event{
			"allowed process": func() []*event.Event {
				p := proc(10, "lsass.exe", lsass)
				return evts(createProcess(p), openRegistry(p, `HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Account\F`))
			},
			"excluded key": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(createProcess(p), openRegistry(p, `HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Account\Users`))
			},
			"other hive": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(createProcess(p), openRegistry(p, `HKEY_LOCAL_MACHINE\SOFTWARE\Vendor`))
			},
		},
	},
	{
		rule: "Suspicious access to Active Directory domain database",
		match: func() []*event.Event {
			return evts(openFile(proc(10, "evil.exe", evilExe), `C:\Windows\NTDS\ntds.dit`))
		},
		benign: map[string]func() []*event.Event{
			"lsass": func() []*event.Event { return evts(openFile(proc(10, "lsass.exe", lsass), `C:\Windows\NTDS\ntds.dit`)) },
		},
	},
	{
		rule: "Unusual access to SSH keys",
		match: func() []*event.Event {
			return evts(openFile(proc(10, "evil.exe", evilExe), `C:\Users\bob\.ssh\known_hosts`))
		},
		benign: map[string]func() []*event.Event{
			"ssh client": func() []*event.Event {
				return evts(openFile(proc(10, "ssh.exe", `C:\Windows\System32\OpenSSH\ssh.exe`), `C:\Users\bob\.ssh\known_hosts`))
			},
		},
	},
	{
		rule: "Direct disk device access",
		match: func() []*event.Event {
			return evts(openFile(proc(10, "evil.exe", evilExe), `\Device\HarddiskVolume3`))
		},
		benign: map[string]func() []*event.Event{
			"chkdsk": func() []*event.Event {
				return evts(openFile(proc(10, "chkdsk.exe", `C:\Windows\System32\chkdsk.exe`), `\Device\HarddiskVolume3`))
			},
		},
	},
	{
		rule: "BindFlt DLL loaded by an unusual process",
		match: func() []*event.Event {
			return evts(loadModule(proc(10, "evil.exe", evilExe), `C:\Windows\System32\bindfltapi.dll`))
		},
		benign: map[string]func() []*event.Event{
			"wsl": func() []*event.Event {
				return evts(loadModule(proc(10, "wsl.exe", `C:\Windows\System32\wsl.exe`), `C:\Windows\System32\bindfltapi.dll`))
			},
			"other dll": func() []*event.Event {
				return evts(loadModule(proc(10, "evil.exe", evilExe), `C:\Windows\System32\kernel32.dll`))
			},
		},
	},
}

var (
	policiesOnce sync.Once
	policiesList []*policy.Policy
	policiesErr  error
)

// bundledPolicies loads the policies once, since every test builds its own engine.
// The maxspan deadlines are taken from them.
func bundledPolicies(t testing.TB) []*policy.Policy {
	t.Helper()
	policiesOnce.Do(func() {
		policiesList, policiesErr = policy.NewDirProvider([]string{bundledRules}, []string{bundledMacros}).LoadPolicies()
	})
	require.NoError(t, policiesErr)
	return policiesList
}

var maxspanRe = regexp.MustCompile(`\bmaxspan\s+(\S+)`)

// maxspans returns the sequence deadlines keyed by rule name.
func maxspans(t testing.TB) map[string]time.Duration {
	t.Helper()
	spans := make(map[string]time.Duration)
	for _, p := range bundledPolicies(t) {
		for _, r := range p.Rules {
			if m := maxspanRe.FindStringSubmatch(r.Condition); m != nil {
				d, err := time.ParseDuration(m[1])
				require.NoError(t, err, r.Name)
				spans[r.Name] = d
			}
		}
	}
	return spans
}

func bundledEngine(t testing.TB) (*RuleEngine, *fakeAlerts) {
	t.Helper()
	fa := &fakeAlerts{}
	// the provider doesn't watch the directory, so stopping the engine is cheap and deterministic
	p := &fakeProvider{policies: bundledPolicies(t)}
	resolvers := rulemodel.DefaultResolvers()
	resolvers.Process = eval.NewResolver("process", findTarget)
	e := NewRuleEngine(config.RulesConfig{Enabled: true, MatchAll: true}, nil, WithProviders(p), WithAlertSender(fa),
		WithModel(rulemodel.New(rulemodel.WithResolvers(resolvers))))
	t.Cleanup(e.Stop)
	require.NoError(t, e.Start(context.Background(), make(chan struct{})))
	return e, fa
}

// feed pushes the events in order. The events are spaced by stepGap, so that the
// maxspan deadline can be exercised by moving the timestamp of the last event.
func feed(t testing.TB, e *RuleEngine, evts []*event.Event) {
	t.Helper()
	for i, evt := range evts {
		evt.Num = uint64(i + 1)
		evt.Timestamp = testutil.BaseTime().Add(time.Duration(i) * stepGap).UnixNano()
		require.NoError(t, e.HandleEvent(evt))
	}
}

func (a *fakeAlerts) count(rule string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, alert := range a.alerts {
		if alert.Title == rule {
			n++
		}
	}
	return n
}

func TestBundledRulesLoad(t *testing.T) {
	e, _ := bundledEngine(t)
	files, err := filepath.Glob(bundledRules)
	require.NoError(t, err)
	assert.Equal(t, len(files), e.GetRuleSet().Len())
	assert.Empty(t, e.GetRuleSet().GetDiscarded())
}

func TestBundledRulesScenarios(t *testing.T) {
	spans := maxspans(t)
	seen := make(map[string]bool)

	for _, sc := range bundledScenarios {
		require.False(t, seen[sc.rule], "duplicate scenario for %q", sc.rule)
		seen[sc.rule] = true

		t.Run(sc.rule, func(t *testing.T) {
			t.Run("match", func(t *testing.T) {
				e, fa := bundledEngine(t)
				feed(t, e, sc.match())
				assert.Equal(t, 1, fa.count(sc.rule))
			})

			for name, build := range sc.variants {
				t.Run("match/"+name, func(t *testing.T) {
					e, fa := bundledEngine(t)
					feed(t, e, build())
					assert.Equal(t, 1, fa.count(sc.rule))
				})
			}

			for name, build := range sc.benign {
				t.Run("benign/"+name, func(t *testing.T) {
					e, fa := bundledEngine(t)
					feed(t, e, build())
					assert.Zero(t, fa.count(sc.rule))
				})
			}

			span, isSeq := spans[sc.rule]
			if !isSeq {
				return
			}

			// the incomplete chain is not enough
			t.Run("incomplete sequence", func(t *testing.T) {
				chain := sc.match()
				for n := 1; n < len(chain); n++ {
					e, fa := bundledEngine(t)
					feed(t, e, sc.match()[:n])
					assert.Zero(t, fa.count(sc.rule), "first %d event(s)", n)
				}
			})

			t.Run("maxspan elapsed", func(t *testing.T) {
				e, fa := bundledEngine(t)
				chain := sc.match()
				feed(t, e, chain[:len(chain)-1])
				last := chain[len(chain)-1]
				last.Num = uint64(len(chain))
				last.Timestamp = testutil.BaseTime().Add(span + time.Second).UnixNano()
				require.NoError(t, e.HandleEvent(last))
				assert.Zero(t, fa.count(sc.rule))
			})

			t.Run("maxspan not elapsed", func(t *testing.T) {
				e, fa := bundledEngine(t)
				chain := sc.match()
				feed(t, e, chain[:len(chain)-1])
				last := chain[len(chain)-1]
				last.Num = uint64(len(chain))
				last.Timestamp = testutil.BaseTime().Add(span - time.Second).UnixNano()
				require.NoError(t, e.HandleEvent(last))
				assert.Equal(t, 1, fa.count(sc.rule))
			})
		})
	}

	// the rules that have no scenario yet
	var missing []string
	for _, p := range bundledPolicies(t) {
		for _, r := range p.Rules {
			if !seen[r.Name] {
				missing = append(missing, r.Name)
			}
		}
	}
	t.Logf("%d bundled rules have no scenario yet", len(missing))
}

// The executable that is loaded before the view was unmapped doesn't run from the
// hollowed section, even if the module load is delivered after the unmap.
func TestBundledHollowingRuleIgnoresLateModuleLoad(t *testing.T) {
	const rule = "Process execution from hollowed memory section"
	ps := proc(10, "evil.exe", evilExe)
	load := with(loadExecutable(ps, 20, allowExe, 0x7ff6b0a40000), testutil.WithOffset(0))
	unmap := with(unmapImage(ps, 20, allowExe, 0x7ff6b0a40000), testutil.WithOffset(200*time.Millisecond))
	reload := with(loadExecutable(ps, 20, allowExe, 0x7ff6b0a40000), testutil.WithOffset(300*time.Millisecond))

	e, fa := bundledEngine(t)
	for _, evt := range evts(unmap, load) {
		require.NoError(t, e.HandleEvent(evt))
	}
	assert.Zero(t, fa.count(rule))

	// the executable that is loaded after its view was unmapped is still detected
	require.NoError(t, e.HandleEvent(reload))
	assert.Equal(t, 1, fa.count(rule))
	assert.Contains(t, fa.alerts[len(fa.alerts)-1].Text, "into the hollowed memory section of "+allowExe)
}

// A single rule the approvers can't evaluate makes the event source deliver every
// process and thread open.
func TestBundledRulesNarrowProcessOpens(t *testing.T) {
	e, _ := bundledEngine(t)
	approvers := e.GetRuleSet().GetApprovers()
	scope := rules.Scope{Type: event.OpenProcess}
	require.True(t, approvers.Narrows(scope), "accept-all rule: %v", approvers.AcceptAllRule(scope))

	target := func(exe string) rules.ApproverProviderFunc {
		return func(f eval.Field) (string, bool) { return exe, f.Name == fields.PsTargetExe }
	}
	assert.True(t, approvers.Approve(scope, target(lsass)))
	assert.False(t, approvers.Approve(scope, target(allowExe)))
}

// FuzzBundledSequenceMaxspan stretches the distance between the first and the last
// event of every sequence scenario. The sequence completes only if the last event
// arrives within the maxspan deadline. The one second margin keeps the boundary
// inclusiveness out of the property.
func FuzzBundledSequenceMaxspan(f *testing.F) {
	spans := maxspans(f)
	var seqs []scenario
	for _, sc := range bundledScenarios {
		if _, ok := spans[sc.rule]; ok {
			seqs = append(seqs, sc)
		}
	}
	require.NotEmpty(f, seqs)

	e, fa := bundledEngine(f)
	for i := range seqs {
		f.Add(uint8(i), int64(time.Second/time.Millisecond))
		f.Add(uint8(i), int64(time.Hour/time.Millisecond))
	}

	f.Fuzz(func(t *testing.T, idx uint8, gapMs int64) {
		sc := seqs[int(idx)%len(seqs)]
		span := spans[sc.rule]
		gap := time.Duration(gapMs) * time.Millisecond
		if gap < stepGap || gap > 24*time.Hour {
			t.Skip()
		}

		chain := sc.match()
		// distinct processes per iteration, so the pending chains of the shared
		// engine don't interfere with each other
		for _, evt := range chain {
			for _, ps := range []*types.PS{evt.PS, findTarget(evt.Params.GetPid())} {
				if ps != nil {
					ps.StartTime = testutil.BaseTime().Add(time.Duration(gapMs) * time.Nanosecond)
				}
			}
		}
		before := fa.count(sc.rule)
		for i, evt := range chain {
			evt.Num = uint64(i + 1)
			evt.Timestamp = testutil.BaseTime().UnixNano()
			if i == len(chain)-1 {
				evt.Timestamp = testutil.BaseTime().Add(gap).UnixNano()
			}
			require.NoError(t, e.HandleEvent(evt))
		}
		matched := fa.count(sc.rule) > before

		switch {
		case gap > span+time.Second:
			assert.False(t, matched, "%q matched %s after the first event, maxspan is %s", sc.rule, gap, span)
		case gap < span-time.Second:
			// the intermediate events are at the base time, so the whole chain fits
			assert.True(t, matched, "%q should match %s after the first event, maxspan is %s", sc.rule, gap, span)
		}
	})
}

// FuzzBundledRulesNoPanic throws arbitrary strings at the fields the bundled rules read.
// A malformed event may match or not, but must never crash the engine.
func FuzzBundledRulesNoPanic(f *testing.F) {
	e, _ := bundledEngine(f)
	typs := []event.Type{
		event.Connect, event.CreateFile, event.CreateProcess, event.CreateThread, event.DeleteFile,
		event.LoadModule, event.MapViewOfSection, event.OpenProcess, event.OpenThread, event.RegCreateKey,
		event.RegOpenKey, event.RegSetValue, event.RenameFile, event.SetFileInformation,
		event.SetThreadContext, event.UnloadModule, event.UnmapViewOfSection, event.CreateSymbolicLinkObject,
	}

	f.Add(uint8(0), uint32(10), `C:\Windows\System32\lsass.exe`, `\Device\HarddiskVolume3\a.dll`, uint64(0))
	f.Add(uint8(5), uint32(4), ``, `HKEY_LOCAL_MACHINE\SAM\SAM\Domains\Account\F`, uint64(1<<63))
	f.Add(uint8(7), uint32(0), "\x00\xff\xfe", strings.Repeat("A", 1<<12), uint64(0xFFFFFFFF))

	f.Fuzz(func(t *testing.T, typ uint8, pid uint32, exe, path string, n uint64) {
		ps := testutil.MakePS(pid, filepath.Base(exe), testutil.PSExe(exe), testutil.PSCmdline(path),
			testutil.PSParent(testutil.MakePS(pid+1, filepath.Base(path), testutil.PSExe(path))))
		evt := testutil.MakeEvent(typs[int(typ)%len(typs)], testutil.WithPS(ps), testutil.WithParams(
			event.NewParam(params.FilePath, params.DOSPath, params.Str(path)),
			event.NewParam(params.RegPath, params.Key, params.Str(path)),
			event.NewParam(params.ModulePath, params.DOSPath, params.Str(path)),
			event.NewParam(params.Exe, params.String, params.Str(exe)),
			event.NewParam(params.Cmdline, params.String, params.Str(path)),
			event.NewParam(params.ProcessName, params.String, params.Str(exe)),
			event.NewParam(params.DesiredAccess, params.Flags32, params.U32(uint32(n)), params.WithFlags(params.PsAccessRightFlags)),
			event.NewParam(params.NetDport, params.Uint16, params.U16(uint16(n))),
			event.NewParam(params.FileViewSize, params.Uint64, params.U64(n)),
		))
		evt.Num = n
		assert.NotPanics(t, func() { _ = e.HandleEvent(evt) })
	})
}

// with applies the options to the event that was already built.
func with(e *event.Event, opts ...testutil.EventOption) *event.Event {
	for _, opt := range opts {
		opt(e)
	}
	return e
}

func ntdll(sym string) callstack.Frame {
	return testutil.UserFrame(`C:\Windows\System32\ntdll.dll`, sym)
}
func kernelbase(sym string) callstack.Frame {
	return testutil.UserFrame(`C:\Windows\System32\KernelBase.dll`, sym)
}
func kernel32(sym string) callstack.Frame {
	return testutil.UserFrame(`C:\Windows\System32\kernel32.dll`, sym)
}

// stack builds the callstack from the frames closest to the syscall. The thread start
// frames are appended, so the stack looks like the one of the regular thread.
func stack(top ...callstack.Frame) testutil.EventOption {
	return testutil.WithCallstack(append(top, testutil.SystemFrames()...)...)
}

func createThread(ps *types.PS, targetPID uint32, target string) *event.Event {
	trackTarget(ps, targetPID, target)
	return testutil.MakeEvent(event.CreateThread, testutil.WithPS(ps), testutil.WithParams(
		event.NewParam(params.ProcessID, params.PID, params.U32(targetPID)),
	))
}

func setThreadContext(ps *types.PS) *event.Event {
	return testutil.MakeEvent(event.SetThreadContext, testutil.WithPS(ps), testutil.WithParams(
		event.NewParam(params.NTStatus, params.Status, params.U32(0)),
	))
}

func init() { bundledScenarios = append(bundledScenarios, callstackScenarios...) }

// callstackScenarios exercise the rules that inspect the callstack, or the signature
// of the process and the loaded modules.
var callstackScenarios = []scenario{
	{
		rule: "LSASS handle leak via Seclogon",
		match: func() []*event.Event {
			return evts(with(openProcess(proc(10, "svchost.exe", `C:\Windows\System32\svchost.exe`), lsass, windows.PROCESS_DUP_HANDLE),
				stack(ntdll("NtOpenProcess"), kernelbase("OpenProcess"),
					testutil.UserFrame(`C:\Windows\System32\seclogon.dll`, "SlrCreateProcessWithLogon"))))
		},
		benign: map[string]func() []*event.Event{
			"no seclogon in the stack": func() []*event.Event {
				return evts(with(openProcess(proc(10, "svchost.exe", `C:\Windows\System32\svchost.exe`), lsass, windows.PROCESS_DUP_HANDLE),
					stack(ntdll("NtOpenProcess"), kernelbase("OpenProcess"))))
			},
			"other process": func() []*event.Event {
				return evts(with(openProcess(proc(10, "evil.exe", evilExe), lsass, windows.PROCESS_DUP_HANDLE),
					stack(ntdll("NtOpenProcess"), testutil.UserFrame(`C:\Windows\System32\seclogon.dll`, "SlrCreateProcessWithLogon"))))
			},
		},
	},
	{
		rule: "LSASS memory dump via MiniDumpWriteDump",
		match: func() []*event.Event {
			return evts(with(openProcess(proc(10, "evil.exe", evilExe), lsass, windows.PROCESS_VM_READ),
				stack(ntdll("NtOpenProcess"), kernelbase("OpenProcess"),
					testutil.UserFrame(`C:\Windows\System32\dbgcore.dll`, "MiniDumpWriteDump"))))
		},
		benign: map[string]func() []*event.Event{
			"plain open": func() []*event.Event {
				return evts(with(openProcess(proc(10, "evil.exe", evilExe), lsass, windows.PROCESS_VM_READ),
					stack(ntdll("NtOpenProcess"), kernelbase("OpenProcess"))))
			},
			"other target": func() []*event.Event {
				return evts(with(openProcess(proc(10, "evil.exe", evilExe), `C:\Windows\notepad.exe`, windows.PROCESS_VM_READ),
					stack(ntdll("NtOpenProcess"), testutil.UserFrame(`C:\Windows\System32\dbgcore.dll`, "MiniDumpWriteDump"))))
			},
		},
	},
	{
		rule: "LSASS process clone creation via reflection",
		match: func() []*event.Event {
			clone := proc(11, "lsass.exe", lsass, testutil.PSParent(proc(10, "lsass.exe", lsass)))
			return evts(with(createProcess(clone), stack(ntdll("NtCreateUserProcess"), ntdll("RtlCloneUserProcess"))))
		},
		benign: map[string]func() []*event.Event{
			"regular spawn": func() []*event.Event {
				clone := proc(11, "lsass.exe", lsass, testutil.PSParent(proc(10, "lsass.exe", lsass)))
				return evts(with(createProcess(clone), stack(ntdll("NtCreateUserProcess"), kernelbase("CreateProcessInternalW"))))
			},
			"parent is not lsass": func() []*event.Event {
				clone := proc(11, "lsass.exe", lsass, testutil.PSParent(proc(5, "wininit.exe", `C:\Windows\System32\wininit.exe`)))
				return evts(with(createProcess(clone), stack(ntdll("NtCreateUserProcess"), ntdll("RtlCloneUserProcess"))))
			},
		},
	},
	{
		rule: "Remote thread creation into LSASS",
		match: func() []*event.Event {
			return evts(createThread(proc(10, "evil.exe", evilExe, testutil.PSSignature(false, false, "")), 500, lsass))
		},
		benign: map[string]func() []*event.Event{
			"trusted signed process": func() []*event.Event {
				return evts(createThread(proc(10, "backup.exe", allowExe, testutil.PSSignature(true, true, "Vendor Inc")), 500, lsass))
			},
			"thread in own process": func() []*event.Event {
				return evts(createThread(proc(10, "evil.exe", evilExe, testutil.PSSignature(false, false, "")), 10, lsass))
			},
		},
	},
	{
		rule: "Sensitive registry hive dump",
		match: func() []*event.Event {
			p := proc(10, "evil.exe", evilExe)
			return evts(openRegistry(p, `HKEY_LOCAL_MACHINE\SAM`),
				with(createFile(p, `C:\Users\bob\sam.hive`), stack(ntdll("NtCreateFile"), kernelbase("RegSaveKeyExW"))))
		},
		benign: map[string]func() []*event.Event{
			"file created without the registry save": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(openRegistry(p, `HKEY_LOCAL_MACHINE\SAM`),
					with(createFile(p, `C:\Users\bob\sam.hive`), stack(ntdll("NtCreateFile"), kernelbase("CreateFileW"))))
			},
			"backup software": func() []*event.Event {
				p := proc(10, "wbadmin.exe", `C:\Windows\System32\wbadmin.exe`)
				return evts(openRegistry(p, `HKEY_LOCAL_MACHINE\SAM`),
					with(createFile(p, `C:\Users\bob\sam.hive`), stack(ntdll("NtCreateFile"), kernelbase("RegSaveKeyExW"))))
			},
		},
	},
	{
		rule: "Suspicious security package DLL loaded",
		match: func() []*event.Event {
			return evts(with(testutil.MakeEvent(event.LoadModule, testutil.WithPS(proc(10, "lsass.exe", lsass)),
				testutil.WithParams(testutil.ModuleParams(`C:\Windows\System32\evilssp.dll`, false)...)),
				stack(ntdll("NtMapViewOfSection"), testutil.UserFrame(`C:\Windows\System32\sspisrv.dll`, "SspiSrvLoad"))))
		},
		benign: map[string]func() []*event.Event{
			"signed module": func() []*event.Event {
				return evts(with(testutil.MakeEvent(event.LoadModule, testutil.WithPS(proc(10, "lsass.exe", lsass)),
					testutil.WithParams(testutil.ModuleParams(`C:\Windows\System32\kerberos.dll`, true)...)),
					stack(ntdll("NtMapViewOfSection"), testutil.UserFrame(`C:\Windows\System32\sspisrv.dll`, "SspiSrvLoad"))))
			},
			"other process": func() []*event.Event {
				return evts(with(testutil.MakeEvent(event.LoadModule, testutil.WithPS(proc(10, "evil.exe", evilExe)),
					testutil.WithParams(testutil.ModuleParams(`C:\Windows\System32\evilssp.dll`, false)...)),
					stack(ntdll("NtMapViewOfSection"), testutil.UserFrame(`C:\Windows\System32\sspisrv.dll`, "SspiSrvLoad"))))
			},
		},
	},
	{
		rule: "Potential process injection via tainted memory section",
		match: func() []*event.Event {
			p := proc(10, "evil.exe", evilExe)
			return evts(mapView(p, 10, sys.SectionRW), mapView(p, 20, sys.SectionRX))
		},
		benign: map[string]func() []*event.Event{
			"both views are local": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(mapView(p, 10, sys.SectionRW), mapView(p, 10, sys.SectionRX))
			},
			"remote view is not executable": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(mapView(p, 10, sys.SectionRW), mapView(p, 20, sys.SectionRW))
			},
			"remote view of another process": func() []*event.Event {
				return evts(mapView(proc(10, "evil.exe", evilExe), 10, sys.SectionRW), mapView(proc(11, "other.exe", evilExe), 20, sys.SectionRX))
			},
		},
	},
	{
		rule: "Potential shellcode injection via Windows Debugging API",
		match: func() []*event.Event {
			p := proc(10, "evil.exe", evilExe)
			return evts(with(createThread(p, 20, allowExe), stack(ntdll("NtCreateThreadEx"), ntdll("DbgUiIssueRemoteBreakin"))),
				mapView(p, 20, sys.SectionRX))
		},
		benign: map[string]func() []*event.Event{
			"view of another process": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(with(createThread(p, 20, allowExe), stack(ntdll("NtCreateThreadEx"), ntdll("DbgUiIssueRemoteBreakin"))),
					mapView(p, 10, sys.SectionRX))
			},
		},
	},
	{
		rule: "Suspicious DLL loaded via memory section mapping",
		match: func() []*event.Event {
			return evts(mapView(proc(10, "evil.exe", evilExe), 20, sys.SectionRX), loadUnsignedDLL(proc(20, "agent.exe", allowExe)))
		},
		variants: map[string]func() []*event.Event{
			"local view": func() []*event.Event {
				p := proc(20, "agent.exe", allowExe)
				return evts(mapView(p, 20, sys.SectionRX), loadUnsignedDLL(p))
			},
		},
		benign: map[string]func() []*event.Event{
			"loaded by the process that maps the view": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(mapView(p, 20, sys.SectionRX), loadUnsignedDLL(p))
			},
		},
	},
	{
		rule: "Process execution from hollowed memory section",
		match: func() []*event.Event {
			p := proc(10, "evil.exe", evilExe)
			return evts(unmapImage(p, 20, allowExe, 0x7ff6b0a40000), loadExecutable(p, 20, evilExe, 0x7ff6b0a40000))
		},
		variants: map[string]func() []*event.Event{
			"image without a file": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(unmapImage(p, 20, "", 0x7ff6b0a40000), loadExecutable(p, 20, evilExe, 0x7ff6b0a40000))
			},
			"injector started by the scheduled task": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe, testutil.PSParent(proc(1, "svchost.exe", `C:\Windows\System32\svchost.exe`)))
				return evts(unmapImage(p, 20, allowExe, 0x7ff6b0a40000), loadExecutable(p, 20, evilExe, 0x7ff6b0a40000))
			},
		},
		benign: map[string]func() []*event.Event{
			"services host": func() []*event.Event {
				p := proc(10, "svchost.exe", `C:\Windows\System32\svchost.exe`)
				return evts(unmapImage(p, 20, allowExe, 0x7ff6b0a40000), loadExecutable(p, 20, allowExe, 0x7ff6b0a40000))
			},
			"unmapped by the process itself": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(unmapImage(p, 10, p.Exe, 0x7ff6b0a40000), loadExecutable(p, 10, p.Exe, 0x7ff6b0a40000))
			},
			"loaded into another process": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(unmapImage(p, 20, allowExe, 0x7ff6b0a40000), loadExecutable(p, 30, evilExe, 0x7ff6b0a40000))
			},
			"unmapped DLL": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(unmapImage(p, 20, `C:\Program Files\Vendor\plugin.dll`, 0x7ff6b0a40000), loadExecutable(p, 20, evilExe, 0x7ff6b0a40000))
			},
			"other base": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(unmapImage(p, 20, allowExe, 0x7ff6b0a40000), loadExecutable(p, 20, evilExe, 0x7ff6c0000000))
			},
		},
	},
	{
		rule: "DLL loaded via APC queue",
		match: func() []*event.Event {
			return evts(with(loadModule(proc(10, "evil.exe", evilExe), `C:\Windows\System32\winhttp.dll`),
				stack(ntdll("NtMapViewOfSection"), ntdll("KiUserApcDispatcher"), ntdll("ZwDelayExecution"), kernelbase("SleepEx"))))
		},
		benign: map[string]func() []*event.Event{
			"no sleep in the stack": func() []*event.Event {
				return evts(with(loadModule(proc(10, "evil.exe", evilExe), `C:\Windows\System32\winhttp.dll`),
					stack(ntdll("NtMapViewOfSection"), ntdll("KiUserApcDispatcher"))))
			},
			"other dll": func() []*event.Event {
				return evts(with(loadModule(proc(10, "evil.exe", evilExe), `C:\Windows\System32\user32.dll`),
					stack(ntdll("NtMapViewOfSection"), ntdll("KiUserApcDispatcher"), ntdll("ZwDelayExecution"), kernelbase("SleepEx"))))
			},
		},
	},
	{
		rule: "Hidden registry key creation",
		match: func() []*event.Event {
			return evts(with(setValue(proc(10, "evil.exe", evilExe), `HKEY_CURRENT_USER\SOFTWARE\Vendor\`),
				stack(ntdll("NtSetValueKey"))))
		},
		benign: map[string]func() []*event.Event{
			"win32 registry api": func() []*event.Event {
				return evts(with(setValue(proc(10, "evil.exe", evilExe), `HKEY_CURRENT_USER\SOFTWARE\Vendor\`),
					stack(ntdll("NtSetValueKey"), kernelbase("RegSetValueExW"))))
			},
			"key name without the trailing backslash": func() []*event.Event {
				return evts(with(setValue(proc(10, "evil.exe", evilExe), `HKEY_CURRENT_USER\SOFTWARE\Vendor`),
					stack(ntdll("NtSetValueKey"))))
			},
			"allowed process": func() []*event.Event {
				return evts(with(setValue(proc(10, "svchost.exe", `C:\Windows\System32\svchost.exe`), `HKEY_CURRENT_USER\SOFTWARE\Vendor\`),
					stack(ntdll("NtSetValueKey"))))
			},
		},
	},
	{
		rule: "Potential process creation via shellcode",
		match: func() []*event.Event {
			return evts(with(createProcess(proc(10, "calc.exe", `C:\Windows\System32\calc.exe`)),
				stack(ntdll("NtCreateUserProcess"), kernelbase("CreateProcessInternalW"), kernel32("WinExec"), testutil.UnbackedFrame())))
		},
		benign: map[string]func() []*event.Event{
			"backed caller": func() []*event.Event {
				return evts(with(createProcess(proc(10, "calc.exe", `C:\Windows\System32\calc.exe`)),
					stack(ntdll("NtCreateUserProcess"), kernelbase("CreateProcessInternalW"), kernel32("WinExec"),
						testutil.UserFrame(`C:\Program Files\Vendor\app.dll`, "Run"))))
			},
			"unbacked caller without WinExec": func() []*event.Event {
				return evts(with(createProcess(proc(10, "calc.exe", `C:\Windows\System32\calc.exe`)),
					stack(ntdll("NtCreateUserProcess"), kernelbase("CreateProcessInternalW"), testutil.UnbackedFrame())))
			},
		},
	},
	{
		rule: "Suspicious Windows Defender exclusions registry modification",
		match: func() []*event.Event {
			return evts(setValue(proc(10, "tool.exe", `C:\Tools\tool.exe`, testutil.PSSignature(false, false, "")),
				`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Temp`))
		},
		benign: map[string]func() []*event.Event{
			"trusted signed process": func() []*event.Event {
				return evts(setValue(proc(10, "tool.exe", `C:\Tools\tool.exe`, testutil.PSSignature(true, true, "Vendor Inc")),
					`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Temp`))
			},
			"defender itself": func() []*event.Event {
				return evts(setValue(proc(10, "MsMpEng.exe", `C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe`,
					testutil.PSSignature(false, false, "")),
					`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Temp`))
			},
		},
	},
	{
		rule: "Potential shellcode execution via ETW logger thread",
		match: func() []*event.Event {
			return evts(with(createThread(proc(10, "evil.exe", evilExe), 10, evilExe), stack(ntdll("EtwpCreateEtwThread"))))
		},
		benign: map[string]func() []*event.Event{
			"private logger request": func() []*event.Event {
				return evts(with(createThread(proc(10, "evil.exe", evilExe), 10, evilExe),
					stack(ntdll("EtwpCreateEtwThread"), ntdll("EtwProcessPrivateLoggerRequest"))))
			},
			"other thread": func() []*event.Event {
				return evts(with(createThread(proc(10, "evil.exe", evilExe), 10, evilExe), stack(ntdll("RtlUserThreadStart"))))
			},
		},
	},
	{
		rule: "Thread context set from unbacked memory",
		match: func() []*event.Event {
			return evts(with(setThreadContext(proc(10, "evil.exe", evilExe)),
				testutil.WithCallstack(ntdll("NtSetContextThread"), kernelbase("SetThreadContext"), testutil.UnbackedFrame())))
		},
		benign: map[string]func() []*event.Event{
			"backed caller": func() []*event.Event {
				return evts(with(setThreadContext(proc(10, "evil.exe", evilExe)),
					testutil.WithCallstack(ntdll("NtSetContextThread"), kernelbase("SetThreadContext"), testutil.UserFrame(`C:\Program Files\Vendor\app.dll`, "Run"))))
			},
			"allowed process": func() []*event.Event {
				return evts(with(setThreadContext(proc(10, "taskhostw.exe", `C:\Windows\System32\taskhostw.exe`)),
					testutil.WithCallstack(ntdll("NtSetContextThread"), kernelbase("SetThreadContext"), testutil.UnbackedFrame())))
			},
		},
	},
	{
		rule: "Process spawned via remote thread",
		match: func() []*event.Event {
			return evts(with(createProcess(proc(10, "calc.exe", `C:\Windows\System32\calc.exe`)),
				stack(ntdll("NtCreateThreadEx"))))
		},
		benign: map[string]func() []*event.Event{
			"regular process creation": func() []*event.Event {
				return evts(with(createProcess(proc(10, "calc.exe", `C:\Windows\System32\calc.exe`)),
					stack(ntdll("NtCreateThreadEx"), kernelbase("CreateProcessInternalW"))))
			},
		},
	},
	{
		rule: "Suspicious activity from a reflected process",
		match: func() []*event.Event {
			p := proc(10, "evil.exe", evilExe)
			return evts(with(createProcess(p), stack(ntdll("NtCreateUserProcess"), ntdll("RtlCreateProcessReflection"))),
				connect(p, "8.8.8.8", 443))
		},
		benign: map[string]func() []*event.Event{
			"private address": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(with(createProcess(p), stack(ntdll("NtCreateUserProcess"), ntdll("RtlCreateProcessReflection"))),
					connect(p, "192.168.1.5", 443))
			},
			"process was not reflected": func() []*event.Event {
				p := proc(10, "evil.exe", evilExe)
				return evts(with(createProcess(p), stack(ntdll("NtCreateUserProcess"))), connect(p, "8.8.8.8", 443))
			},
		},
	},
	{
		rule: "DLL Side-Loading via Microsoft Office dropped file",
		match: func() []*event.Event {
			const dll = `C:\Users\bob\AppData\Local\Temp\evil.dll`
			return evts(createFile(proc(10, "WINWORD.EXE", `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`), dll),
				with(testutil.MakeEvent(event.LoadModule,
					testutil.WithPS(proc(11, "updater.exe", `C:\Users\bob\AppData\Local\Temp\updater.exe`, testutil.PSSignature(true, true, "Vendor Inc"))),
					testutil.WithParams(testutil.ModuleParams(dll, false)...))))
		},
		benign: map[string]func() []*event.Event{
			"signed dll": func() []*event.Event {
				const dll = `C:\Users\bob\AppData\Local\Temp\evil.dll`
				return evts(createFile(proc(10, "WINWORD.EXE", `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`), dll),
					testutil.MakeEvent(event.LoadModule,
						testutil.WithPS(proc(11, "updater.exe", `C:\Users\bob\AppData\Local\Temp\updater.exe`, testutil.PSSignature(true, true, "Vendor Inc"))),
						testutil.WithParams(testutil.ModuleParams(dll, true)...)))
			},
			"untrusted host process": func() []*event.Event {
				const dll = `C:\Users\bob\AppData\Local\Temp\evil.dll`
				return evts(createFile(proc(10, "WINWORD.EXE", `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`), dll),
					testutil.MakeEvent(event.LoadModule,
						testutil.WithPS(proc(11, "updater.exe", `C:\Users\bob\AppData\Local\Temp\updater.exe`, testutil.PSSignature(false, false, ""))),
						testutil.WithParams(testutil.ModuleParams(dll, false)...)))
			},
			"other dll was loaded": func() []*event.Event {
				return evts(createFile(proc(10, "WINWORD.EXE", `C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE`), `C:\Users\bob\AppData\Local\Temp\evil.dll`),
					testutil.MakeEvent(event.LoadModule,
						testutil.WithPS(proc(11, "updater.exe", `C:\Users\bob\AppData\Local\Temp\updater.exe`, testutil.PSSignature(true, true, "Vendor Inc"))),
						testutil.WithParams(testutil.ModuleParams(`C:\Users\bob\AppData\Local\Temp\other.dll`, false)...)))
			},
		},
	},
}

// TestFinalUserModuleSignature makes sure the builders resolve the signature of the module
// that backs the final user frame. Otherwise, the scenarios that depend on it would
// pass for the wrong reason.
func TestFinalUserModuleSignature(t *testing.T) {
	p := &fakeProvider{policies: []*policy.Policy{behaviour("p",
		def("trusted", "evt.name = 'OpenProcess' and thread.callstack.final_user_module.signature.trusted = true"),
		def("exists", "evt.name = 'OpenProcess' and thread.callstack.final_user_module.signature.exists = true"),
		def("unsigned", "evt.name = 'OpenProcess' and thread.callstack.final_user_module.signature.exists = false"),
	)}}

	tests := []struct {
		name   string
		signed bool
		frame  bool
		want   []string
	}{
		{"signed module", true, true, []string{"trusted", "exists"}},
		{"unsigned module", false, true, []string{"unsigned"}},
		{"no module for the frame", false, false, []string{"unsigned"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fa := &fakeAlerts{}
			e := newTestEngine(t, true, p, nil, fa)
			startEngine(t, e)

			app := testutil.UserFrame(`C:\Users\bob\AppData\Local\Temp\final.dll`, "Run")
			var opts []testutil.PSOption
			if tt.frame {
				opts = append(opts, testutil.PSFrameModule(app, tt.signed))
			}
			evt := with(openProcess(proc(10, "evil.exe", evilExe, opts...), lsass, windows.PROCESS_VM_READ),
				stack(ntdll("NtOpenProcess"), kernelbase("OpenProcess"), app))
			require.NoError(t, e.HandleEvent(evt))

			var got []string
			for _, a := range fa.alerts {
				got = append(got, a.Title)
			}
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}
