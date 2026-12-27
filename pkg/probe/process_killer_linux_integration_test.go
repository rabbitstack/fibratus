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

package probe

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/rabbitstack/fibratus/internal/ebpf/kernel"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// outsideFile is the variable that names the file which a process outside of the PID
// namespace of the test keeps opening.
const outsideFile = "FIBRATUS_TEST_OUTSIDE_FILE"

func TestKillAction(t *testing.T) {
	p, c := startProbe(t, testConfig())
	kill := func(evt *event.Event) *KillActionReport {
		return p.processKiller.KillAndReport(&rules.Rule{RuleDef: &policy.RuleDef{Name: "kill"}}, []*event.Event{evt})
	}

	const journald = "/usr/lib/systemd/systemd-journald"
	for name, tt := range map[string]struct {
		// exe is the path at which the process sees its executable
		exe        string
		cloneflags uintptr
		spared     bool
	}{
		"process": {exe: "/etc/passwd"},
		// Killing one of the core daemons harms the system, but anybody can run a program
		// of that path in a container.
		"core daemon":              {exe: journald, spared: true},
		"core daemon in container": {exe: journald, cloneflags: syscall.CLONE_NEWPID},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := os.Stat(tt.exe); err != nil {
				t.Skip(err)
			}
			marker := t.TempDir()
			cmd := exec.Command("sh", "-c", `mount --bind /bin/sh "$0" && exec "$0" -c 'read -r _' "$1"`, tt.exe, marker)
			cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS, Cloneflags: tt.cloneflags}
			in, err := cmd.StdinPipe()
			require.NoError(t, err)
			require.NoError(t, cmd.Start())
			t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
			execve := await(t, c, "execve", func(evt *event.Event) bool {
				return evt.Type == event.Execve && evt.PS.Exe == tt.exe && slices.Contains(evt.PS.Args, marker)
			})

			report := kill(execve)
			if tt.spared {
				assert.Nil(t, report)
				require.NoError(t, in.Close())
			} else {
				require.NotNil(t, report)
				assert.Equal(t, KillActionStatusPerformed, report.Status)
				assert.Equal(t, []uint32{execve.PID}, report.KilledPids)
				assert.Nil(t, kill(execve), "the process was killed before")
			}
			_ = cmd.Wait()
			assert.Equal(t, !tt.spared, cmd.ProcessState.Sys().(syscall.WaitStatus).Signal() == syscall.SIGKILL)
		})
	}

	// It is too late to kill the process. A sensor in a PID namespace can't tell whether
	// it is just out of reach.
	t.Run("exited process", func(t *testing.T) {
		t.Parallel()
		cmd := exec.Command("true")
		require.NoError(t, cmd.Run())
		report := kill(await(t, c, "exit", of(event.Exit, cmd.Process.Pid)))
		require.NotNil(t, report)
		assert.Equal(t, kernel.InInitialPIDNamespace(), report.Status == KillActionStatusPerformed)
	})

	t.Run("process outside of the namespace", func(t *testing.T) {
		t.Parallel()
		file := os.Getenv(outsideFile)
		if file == "" {
			t.Skip("runs in a PID namespace only")
		}
		evt := await(t, c, "openat", func(evt *event.Event) bool {
			return evt.Type == event.Openat && evt.GetParamAsString(params.FilePath) == file
		})
		report := kill(evt)
		require.NotNil(t, report)
		assert.Equal(t, KillActionStatusError, report.Status)
		assert.Equal(t, []uint32{evt.PID}, report.FailedPids)
	})
}

// A sensor in a container has to find out by which identifiers it knows the processes.
func TestKillActionInPIDNamespace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	file, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	file = filepath.Join(file, "outside")
	outside := exec.Command("sh", "-c", `while :; do : > "$0"; sleep 0.1; done`, file)
	require.NoError(t, outside.Start())
	t.Cleanup(func() { _ = outside.Process.Kill(); _ = outside.Wait() })

	cmd := exec.Command("sh", "-c", `mount -t proc proc /proc && exec "$0" "$@"`, os.Args[0], "-test.run=^TestKillAction$", "-test.v")
	cmd.Env = append(os.Environ(), outsideFile+"="+file)
	cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNS, Cloneflags: syscall.CLONE_NEWPID}
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, string(out))
	assert.Contains(t, string(out), "--- PASS: TestKillAction/process_outside_of_the_namespace")
	assert.NoError(t, outside.Process.Signal(syscall.Signal(0)))
}
