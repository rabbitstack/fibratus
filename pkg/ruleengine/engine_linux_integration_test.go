//go:build linux && integration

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

package ruleengine

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/probe"
	"github.com/rabbitstack/fibratus/pkg/rulemodel"
	"github.com/rabbitstack/fibratus/pkg/symbolize"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// startSensor connects the engine with the probe and the alerts like the sensor does.
func startSensor(t *testing.T, p policy.Provider) (*RuleEngine, *fakeAlerts) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	cfg := &config.Config{}
	cfg.EventSource.EnableFileIOEvents = true
	cfg.EventSource.EnableNetEvents = true
	cfg.EventSource.StackEnrichment = true
	cfg.EventSource.Init()

	psnap := testSnapshotter()
	pr, err := probe.New(context.Background(), psnap, cfg, nil)
	require.NoError(t, err)
	alerts := &fakeAlerts{}
	e := newTestEngine(t, true, p, pr, alerts, WithModel(rulemodel.New(rulemodel.WithProcessSnapshotter(psnap))))
	startEngine(t, e)
	require.NoError(t, pr.Init())
	pr.AddEventHandler(symbolize.NewSymbolizer())
	pr.AddEventHandler(e)
	require.NoError(t, pr.Start())
	t.Cleanup(func() { assert.NoError(t, pr.Close()) })
	return e, alerts
}

func awaitAlert(t *testing.T, alerts *fakeAlerts, text string) {
	t.Helper()
	require.Eventuallyf(t, func() bool {
		alerts.mu.Lock()
		defer alerts.mu.Unlock()
		return slices.ContainsFunc(alerts.alerts, func(a alertsender.Alert) bool { return a.Text == text })
	}, 15*time.Second, 10*time.Millisecond, "there is no alert that says %q", text)
}

// TestDetections checks rules all the way from the kernel to the alert.
func TestDetections(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	server, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })
	port := server.Addr().(*net.TCPAddr).Port

	detections := []struct {
		name, condition, output string

		script     string
		cloneflags uintptr
		alert      string
	}{
		{
			name:      "connection",
			condition: fmt.Sprintf("evt.name = 'connect' and net.dip = 127.0.0.1 and net.dport = %d", port),
			output:    "%ps.name connected to %net.dip:%net.dport",
			script:    fmt.Sprintf("exec 3<>/dev/tcp/127.0.0.1/%d", port),
			alert:     fmt.Sprintf("bash connected to 127.0.0.1:%d", port),
		},
		{
			name: "descendant of a script",
			condition: fmt.Sprintf(`evt.name = 'execve' and ps.name = 'true' and
				foreach(ps._ancestors, $proc, $proc.name = 'bash' and $proc.cmdline contains '%s')`, dir),
			output: "%ps.name was started by %ps.parent.name",
			script: fmt.Sprintf("sh -c '/bin/true; :'; : # %s", dir),
			alert:  "true was started by sh",
		},
		{
			name: "shell on a socket",
			condition: fmt.Sprintf(`evt.name = 'execve' and ps.name in ('sh', 'bash') and ps.stdin.type = 'socket' and
				ps.stdin.ip = 127.0.0.1 and ps.stdin.port = %d and ps.cmdline contains '%s'`, port, dir),
			output: "%ps.name is controlled from %ps.stdin.ip:%ps.stdin.port",
			script: fmt.Sprintf("exec 3<>/dev/tcp/127.0.0.1/%d; sh -c ': %s' <&3", port, dir),
			alert:  fmt.Sprintf("sh is controlled from 127.0.0.1:%d", port),
		},
		{
			name: "execution of a new file",
			condition: fmt.Sprintf(`evt.name = 'execve' and ps.exe startswith '%s/' and ps.exe.age < 60 and
				ps.is_exe_writable`, dir),
			output: "%ps.exe is new: %ps.exe.age",
			script: fmt.Sprintf("cp /bin/true %[1]s/copy; %[1]s/copy", dir),
			alert:  dir + "/copy is new: 0",
		},
		{
			// it takes a moment until the symbols are there
			name: "caller of a function",
			condition: fmt.Sprintf(`evt.name = 'execve' and ps.name = 'true' and ps.cmdline contains 'called %s' and
				thread.callstack.symbols in ('libc.so.6!execve') and thread.callstack.final_user_module.name = 'bash'`, dir),
			output: "%ps.name was executed by %thread.callstack.final_user_module.name",
			script: fmt.Sprintf("while /bin/true called %s; do sleep 0.1; done", dir),
			alert:  "true was executed by bash",
		},
		{
			// the process stays the same, but it runs another program
			name: "execution of a dropped script",
			condition: fmt.Sprintf(`sequence
			maxspan 1m
			by ps.uuid
				|evt.name = 'openat' and file.path startswith '%s/' and file.flags in ('O_CREAT')|
				|evt.name = 'execve' and ps.name = 'dropped'|`, dir),
			output: "%1.ps.name ran %2.ps.cmdline",
			script: fmt.Sprintf("echo '#!/bin/sh' > %[1]s/dropped; chmod +x %[1]s/dropped; exec %[1]s/dropped", dir),
			alert:  fmt.Sprintf("bash ran /bin/sh %s/dropped", dir),
		},
		{
			// the processes refer to each other by the PIDs of the container
			name: "termination in a container",
			condition: fmt.Sprintf(`sequence
			maxspan 1m
				|evt.name = 'kill' and ps.signal = 'SIGTERM' and ps.cmdline contains '%s'| by ps.target.pid
				|evt.name = 'exit'| by ps.pid`, dir),
			output:     "%1.ps.name terminated a child of %2.ps.parent.name",
			script:     fmt.Sprintf("sleep 60 & kill $!; wait # %s", dir),
			cloneflags: syscall.CLONE_NEWPID,
			alert:      "bash terminated a child of bash",
		},
	}
	defs := make([]*policy.RuleDef, 0, len(detections))
	for _, d := range detections {
		rule := def(d.name, d.condition)
		rule.Output = d.output
		defs = append(defs, rule)
	}
	e, alerts := startSensor(t, &fakeProvider{policies: []*policy.Policy{behaviour("test", defs...)}})
	require.Equal(t, len(defs), e.GetRuleSet().Len())

	for _, d := range detections {
		t.Run(d.name, func(t *testing.T) {
			t.Parallel()
			cmd := exec.CommandContext(t.Context(), "bash", "-c", d.script)
			cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: d.cloneflags}
			require.NoError(t, cmd.Start())
			t.Cleanup(func() { _ = cmd.Wait() })
			awaitAlert(t, alerts, d.alert)
		})
	}
}

// TestReplaceRulesOfRunningProbe checks that new rules get the events nobody needed
// before, and that the former rules have no effect any more.
func TestReplaceRulesOfRunningProbe(t *testing.T) {
	p := &fakeProvider{}
	e, alerts := startSensor(t, p)
	replace := func(defs ...*policy.RuleDef) {
		former := e.GetRuleSet()
		p.update(nil, behaviour("test", defs...))
		waitFor(t, func() bool { return e.GetRuleSet() != former })
	}

	sh, err := os.ReadFile("/bin/sh")
	require.NoError(t, err)
	malware := filepath.Join(t.TempDir(), "malware")
	require.NoError(t, os.WriteFile(malware, sh, 0o700))
	dir := filepath.Join(t.TempDir(), "loot")

	kill := def("kill", fmt.Sprintf("evt.name = 'execve' and ps.exe = '%s'", malware))
	kill.Output = "killed %ps.exe"
	kill.Action = []policy.ActionDefinition{{Kill: &policy.KillAction{}}}
	replace(kill)
	err = exec.Command(malware, "-c", "sleep 60; :").Run()
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit)
	assert.Equal(t, syscall.SIGKILL, exit.Sys().(syscall.WaitStatus).Signal())
	awaitAlert(t, alerts, "killed "+malware)

	mkdir := def("mkdir", fmt.Sprintf("evt.name = 'mkdir' and file.path = '%s'", dir))
	mkdir.Output = "%ps.exe created %file.path"
	replace(mkdir)
	require.NoError(t, exec.Command(malware, "-c", `mkdir "$0"; sleep 1`, dir).Run())
	mkdirExe, err := exec.LookPath("mkdir")
	require.NoError(t, err)
	mkdirExe, err = filepath.EvalSymlinks(mkdirExe)
	require.NoError(t, err)
	awaitAlert(t, alerts, mkdirExe+" created "+dir)
}
