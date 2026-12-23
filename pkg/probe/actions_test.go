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
	"strings"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/policy"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/rulemodel"
	"github.com/rabbitstack/fibratus/pkg/rules"
	log "github.com/sirupsen/logrus"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// capture installs the hook that records the log entries, and sets the log level.
// Other goroutines may log concurrently, so only the match entries are returned.
func capture(t *testing.T, level log.Level) func() []*log.Entry {
	t.Helper()
	hook := test.NewGlobal()
	prev := log.GetLevel()
	log.SetLevel(level)
	t.Cleanup(func() {
		log.SetLevel(prev)
		log.StandardLogger().ReplaceHooks(make(log.LevelHooks))
	})
	return func() []*log.Entry {
		var entries []*log.Entry
		for _, e := range hook.AllEntries() {
			if strings.HasPrefix(e.Message, "rule fired=") || strings.HasPrefix(e.Message, "msg-") {
				entries = append(entries, e)
			}
		}
		return entries
	}
}

func TestHandleLogAction(t *testing.T) {
	var tests = []struct {
		name    string
		level   log.Level
		action  *policy.LogAction
		want    log.Level
		message string
		skipped bool
	}{
		{"default message and level", log.DebugLevel, &policy.LogAction{}, log.InfoLevel, "rule fired=[r] event(s)=", false},
		{"custom message", log.DebugLevel, &policy.LogAction{Message: "msg-custom"}, log.InfoLevel, "msg-custom", false},
		{"level is case insensitive", log.DebugLevel, &policy.LogAction{Level: "WARN", Message: "msg-custom"}, log.WarnLevel, "msg-custom", false},
		{"custom level keeps default message", log.DebugLevel, &policy.LogAction{Level: "error"}, log.ErrorLevel, "rule fired=[r]", false},
		{"debug level", log.DebugLevel, &policy.LogAction{Level: "debug", Message: "msg-debug"}, log.DebugLevel, "msg-debug", false},
		{"fatal falls back to info", log.DebugLevel, &policy.LogAction{Level: "fatal", Message: "msg-x"}, log.InfoLevel, "msg-x", false},
		{"panic falls back to info", log.DebugLevel, &policy.LogAction{Level: "panic", Message: "msg-x"}, log.InfoLevel, "msg-x", false},
		{"unknown falls back to info", log.DebugLevel, &policy.LogAction{Level: "nope", Message: "msg-x"}, log.InfoLevel, "msg-x", false},
		{"disabled level is skipped", log.ErrorLevel, &policy.LogAction{Level: "info", Message: "msg-x"}, 0, "", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entries := capture(t, tt.level)
			handleLogAction(testRule(), tt.action, []*event.Event{psEvent(100, "a")})
			got := entries()
			if tt.skipped {
				assert.Empty(t, got)
				return
			}
			require.Len(t, got, 1)
			assert.Equal(t, tt.want, got[0].Level)
			assert.Contains(t, got[0].Message, tt.message)
		})
	}

	t.Run("default message lists the events", func(t *testing.T) {
		entries := capture(t, log.InfoLevel)
		evts := []*event.Event{psEvent(100, "a"), psEvent(200, "b")}
		handleLogAction(testRule(), &policy.LogAction{}, evts)
		got := entries()
		require.Len(t, got, 1)
		for _, evt := range evts {
			assert.Contains(t, got[0].Message, evt.LogString())
		}
	})

	t.Run("default message leaves out the secrets", func(t *testing.T) {
		entries := capture(t, log.InfoLevel)
		evt := &event.Event{
			PID: 100,
			Params: event.ParamsOf(
				event.NewParam(params.ProcessName, params.String, params.Str("net.exe")),
				event.NewParam(params.Cmdline, params.String, params.Str("net use Z: /user:admin param-secret")),
			),
			PS: &pstypes.PS{
				PID: 100, Name: "powershell.exe", Exe: `C:\Windows\powershell.exe`,
				Cmdline: "powershell.exe -Password cmdline-secret",
				Args:    []string{"-Password", "args-secret"},
				Envs:    map[string]string{"AWS_SECRET_ACCESS_KEY": "env-secret"},
				Parent:  &pstypes.PS{PID: 1, Name: "cmd.exe", Cmdline: "cmd.exe /c set TOKEN=parent-secret"},
			},
		}
		handleLogAction(testRule(), &policy.LogAction{}, []*event.Event{evt})
		got := entries()
		require.Len(t, got, 1)
		assert.NotContains(t, got[0].Message, "secret")
		assert.NotContains(t, got[0].Message, "AWS_SECRET_ACCESS_KEY")
		for _, s := range []string{"net.exe", "powershell.exe", `C:\Windows\powershell.exe`, "cmd.exe (1)"} {
			assert.Contains(t, got[0].Message, s)
		}
		// the event is shared with the other actions and outputs
		assert.True(t, evt.Params.Contains(params.Cmdline))
	})
}

func TestHandleLogActionText(t *testing.T) {
	rule, err := rules.NewRule(&policy.RuleDef{
		ID: "t", Name: "t", Condition: "evt.name = 'CreateProcess'", Output: "process %ps.name started",
	}, nil, rulemodel.New())
	require.NoError(t, err)

	entries := capture(t, log.InfoLevel)
	handleLogAction(rule, &policy.LogAction{}, []*event.Event{psEvent(100, "a")})
	got := entries()
	require.Len(t, got, 1)
	assert.Contains(t, got[0].Message, "rule fired=[t] text=process a started event(s)=")
}

func TestHandleActionsLog(t *testing.T) {
	cfg := &config.Config{}
	cfg.Rules.Log = true
	p := &Probe{PlatformProbe: PlatformProbe{config: cfg}}
	evts := []*event.Event{psEvent(100, "a")}

	t.Run("log action", func(t *testing.T) {
		entries := capture(t, log.InfoLevel)
		p.HandleActions(testRule(policy.ActionDefinition{Log: &policy.LogAction{Level: "warn", Message: "msg-hit"}}), evts)
		got := entries()
		require.Len(t, got, 1)
		assert.Equal(t, log.WarnLevel, got[0].Level)
		assert.Equal(t, "msg-hit", got[0].Message)
	})

	t.Run("every log action is logged in order", func(t *testing.T) {
		entries := capture(t, log.InfoLevel)
		p.HandleActions(testRule(
			policy.ActionDefinition{Log: &policy.LogAction{Message: "msg-first"}},
			policy.ActionDefinition{Log: &policy.LogAction{Message: "msg-second"}},
		), evts)
		got := entries()
		require.Len(t, got, 2)
		assert.Equal(t, "msg-first", got[0].Message)
		assert.Equal(t, "msg-second", got[1].Message)
	})

	t.Run("flag disabled", func(t *testing.T) {
		off := &Probe{PlatformProbe: PlatformProbe{config: &config.Config{}}}
		entries := capture(t, log.InfoLevel)
		off.HandleActions(testRule(policy.ActionDefinition{Log: &policy.LogAction{Message: "msg-hit"}}), evts)
		assert.Empty(t, entries())
	})

	t.Run("log action does not stop the kill action", func(t *testing.T) {
		k, pkos, _ := newTestKiller()
		pk := &Probe{PlatformProbe: PlatformProbe{config: cfg, processKiller: k}}
		entries := capture(t, log.InfoLevel)
		pk.HandleActions(testRule(
			policy.ActionDefinition{Log: &policy.LogAction{Message: "msg-first"}},
			policy.ActionDefinition{Kill: &policy.KillAction{}},
		), evts)
		assert.Len(t, entries(), 1)
		assert.Equal(t, 1, pkos.numKilled())
	})
}
