//go:build linux

/*
 * Copyright 2026 by Mostafa Moradian
 * https://www.fibratus.io
 * All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 *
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
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

var linuxMacros = []string{filepath.Join("..", "..", "rules", "linux", "macros", "*.yml")}

func testSnapshotter() ps.Snapshotter { return ps.NewSnapshotter() }

// matches records the names of the matched rules.
type matches struct {
	mu    sync.Mutex
	names []string
}

func (m *matches) RuleMatch(rule *rules.Rule, _ []*event.Event) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.names = append(m.names, rule.Name)
	return true
}

func (m *matches) take() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.names
	m.names = nil
	return n
}

// startLinuxEngine starts the engine with the rules from the given paths and
// the Linux macros.
func startLinuxEngine(t *testing.T, paths ...string) (*RuleEngine, *matches) {
	t.Helper()
	m := &matches{}
	p := policy.NewDirProvider(paths, linuxMacros)
	// the probe would carry out the actions, so it is left out
	e := newTestEngine(t, true, p, nil, nil, WithRuleSetListeners(m))
	startEngine(t, e)
	return e, m
}

func testPS(name, exe string, pid uint32, start uint64) *pstypes.PS {
	return &pstypes.PS{
		PID:           pid,
		Ppid:          1,
		Name:          name,
		Cmdline:       exe,
		Exe:           exe,
		StartBootTime: start,
		Parent:        &pstypes.PS{PID: 1, Name: "systemd", StartBootTime: 1},
	}
}

// linuxEvent creates an event with the parameters of its schema, so the values are
// rendered like the ones that come from the probe.
func linuxEvent(typ event.Type, seq uint64, ps *pstypes.PS, values map[string]params.Value) *event.Event {
	evt := &event.Event{
		Num:       seq,
		Type:      typ,
		PID:       ps.PID,
		Timestamp: time.Now().Add(time.Duration(seq) * time.Millisecond).UnixNano(),
		PS:        ps,
		Params:    event.NewParams(typ),
		Tags:      make(map[string]string),
	}
	for name, v := range values {
		evt.Params.SetByName(name, v)
	}
	return evt
}

func TestRunLinuxDetectionRules(t *testing.T) {
	e, m := startLinuxEngine(t, filepath.Join("..", "..", "rules", "linux", "*.yml"))
	rs := e.GetRuleSet()
	require.Empty(t, rs.GetDiscarded())
	assert.True(t, rs.ContainsEventType(event.Execve))
	assert.True(t, rs.ContainsEventType(event.Ptrace))
	assert.True(t, rs.ContainsEventType(event.Kill))
	assert.True(t, rs.ContainsEventType(event.Connect))

	execTmp := linuxEvent(event.Execve, 1, testPS("dropper", "/tmp/dropper", 4242, 200), map[string]params.Value{
		params.Exe:    params.Str("/tmp/dropper"),
		params.Retval: params.I64(0),
	})
	require.NoError(t, e.HandleEvent(execTmp))
	assert.Len(t, m.take(), 1)

	ptrace := linuxEvent(event.Ptrace, 2, testPS("injector", "/usr/bin/injector", 4242, 200), map[string]params.Value{
		params.PtraceRequest:   params.I64(unix.PTRACE_ATTACH),
		params.TargetProcessID: params.I64(99),
	})
	require.NoError(t, e.HandleEvent(ptrace))
	assert.Len(t, m.take(), 1)

	sigkill := func(target int64) *event.Event {
		return linuxEvent(event.Kill, 3, testPS("killer", "/usr/bin/killer", 4242, 200), map[string]params.Value{
			params.Signal:          params.I64(int64(unix.SIGKILL)),
			params.TargetProcessID: params.I64(target),
		})
	}
	require.NoError(t, e.HandleEvent(sigkill(99)))
	assert.Len(t, m.take(), 1)
	// the process that kills itself
	require.NoError(t, e.HandleEvent(sigkill(4242)))
	assert.Empty(t, m.take())
}

func TestLinuxLifecycleSequence(t *testing.T) {
	e, m := startLinuxEngine(t, filepath.Join("..", "..", "rules", "linux", "command_and_control_interpreter_outbound_connection.yml"))
	require.Equal(t, 1, e.GetRuleSet().Len())

	ps := testPS("bash", "/bin/bash", 4242, 200)
	execve := linuxEvent(event.Execve, 1, ps, map[string]params.Value{
		params.Exe:    params.Str("/bin/bash"),
		params.Retval: params.I64(0),
	})
	connect := linuxEvent(event.Connect, 2, ps, map[string]params.Value{
		params.SockFamily: params.U16(unix.AF_INET),
		params.NetDIP:     params.IPAddr(net.IPv4(1, 2, 3, 4).To4()),
		params.NetDport:   params.U16(4444),
	})

	require.NoError(t, e.HandleEvent(execve))
	assert.Empty(t, m.take())
	require.NoError(t, e.HandleEvent(connect))
	assert.Len(t, m.take(), 1)
}

func TestCategoryOnlyRulesAreDiscarded(t *testing.T) {
	e, _ := startLinuxEngine(t, "_fixtures/shared/*.yml")
	rs := e.GetRuleSet()
	assert.Equal(t, 0, rs.Len())
	assert.Len(t, rs.GetDiscarded(), 2)
}

func TestLoadKillActionRule(t *testing.T) {
	e, _ := startLinuxEngine(t, "_fixtures/kill_action_linux.yml")
	assert.True(t, e.GetRuleSet().ContainsEventType(event.Execve))
}
