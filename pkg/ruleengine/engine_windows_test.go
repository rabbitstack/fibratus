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
	"net"
	"os/exec"
	"sync"
	"testing"
	"time"

	semver "github.com/hashicorp/go-version"
	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/fs"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/ps"
	"github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/rabbitstack/fibratus/pkg/util/testutil"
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
		Type:     event.CreateProcess,
		PID:      859,
		Params:   event.Params{},
		Metadata: make(map[event.MetadataKey]any),
	}
	netevt := &event.Event{
		Type: event.Recv,
		PID:  859,
		Params: event.ParamsOf(
			event.NewParam(params.NetDport, params.Uint16, params.U16(uint16(443))),
		),
		Metadata: make(map[event.MetadataKey]any),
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
	e1 := testutil.MakeEvent(event.CreateProcess, testutil.WithSeq(1), testutil.WithPS(firefox),
		testutil.WithParams(
			event.NewParam(params.ProcessID, params.PID, params.U32(2243)),
			event.NewParam(params.ProcessName, params.String, params.Str("firefox.exe")),
		))
	e2 := testutil.MakeEvent(event.CreateFile, testutil.WithSeq(2), testutil.WithOffset(250*time.Millisecond), testutil.WithPS(firefox),
		testutil.WithParams(
			event.NewParam(params.FilePath, params.String, params.Str("C:\\Temp\\dropper.exe")),
			event.NewParam(params.FileOperation, params.Enum, params.U32(2), params.WithEnum(fs.FileCreateDispositions)),
		))
	e3 := testutil.MakeEvent(event.Connect, testutil.WithSeq(4), testutil.WithOffset(time.Second), testutil.WithPS(firefox),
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
	e1 := testutil.MakeEvent(event.CreateProcess, testutil.WithSeq(1), testutil.WithTimestamp(started), testutil.WithPID(pid), testutil.WithPS(ps),
		testutil.WithParams(
			event.NewParam(params.ProcessID, params.PID, params.U32(pid)),
			event.NewParam(params.ProcessName, params.String, params.Str("seqvictim.exe")),
		))
	e2 := testutil.MakeEvent(event.CreateFile, testutil.WithSeq(2), testutil.WithTimestamp(started.Add(100*time.Millisecond)), testutil.WithPID(pid), testutil.WithPS(ps),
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
		return testutil.MakeEvent(event.CreateProcess, testutil.WithSeq(seqNo), testutil.WithTimestamp(started), testutil.WithPID(pid),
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

	dropper := testutil.MakeEvent(event.CreateFile, testutil.WithSeq(3), testutil.WithTimestamp(seqStarted.Add(100*time.Millisecond)),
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
