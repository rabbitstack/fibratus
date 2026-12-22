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
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/probehandlers"
	"github.com/rabbitstack/fibratus/pkg/ps"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// recorder is both an event handler and an event consumer.
type recorder struct {
	mu     sync.Mutex
	events []*event.Event
	types  []event.Type
	err    error
}

func (r *recorder) HandleEvent(evt *event.Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, evt.Clone())
	return r.err
}

func (r *recorder) ID() probehandlers.ID     { return probehandlers.Filter }
func (r *recorder) ChanSize() int            { return 4096 }
func (r *recorder) EventTypes() []event.Type { return r.types }

func (r *recorder) all() []*event.Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*event.Event(nil), r.events...)
}

func testConfig() *config.Config {
	cfg := &config.Config{}
	cfg.EventSource.EnableFileIOEvents = true
	cfg.EventSource.EnableNetEvents = true
	cfg.EventSource.EnableMemEvents = true
	cfg.EventSource.Init()
	return cfg
}

// startProbe starts a probe on top of the real eBPF source. The test has to run
// as root on a kernel offering BTF, ring buffers and task iterators.
func startProbe(t *testing.T) (*Probe, *recorder) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	p, err := New(context.Background(), ps.NewSnapshotter(), testConfig(), nil)
	require.NoError(t, err)
	h := &recorder{}
	p.AddEventHandler(h)
	require.NoError(t, p.Init())
	require.NoError(t, p.Start())
	t.Cleanup(func() { assert.NoError(t, p.Close()) })
	return p, h
}

// await polls until the matching event has been handled.
func await(t *testing.T, h *recorder, what string, match func(*event.Event) bool) *event.Event {
	t.Helper()
	var found *event.Event
	require.Eventuallyf(t, func() bool {
		for _, evt := range h.all() {
			if match(evt) {
				found = evt
				return true
			}
		}
		return false
	}, 15*time.Second, 50*time.Millisecond, "timed out waiting for %s", what)
	return found
}

func of(typ event.Type, pid int) func(*event.Event) bool {
	return func(evt *event.Event) bool { return evt.Type == typ && evt.PID == uint32(pid) }
}

// The processes running before the probe started have to be known, including
// the relationship with their parents.
func TestProbeCapturesRunningProcesses(t *testing.T) {
	sleeper := exec.Command("sleep", "60")
	require.NoError(t, sleeper.Start())
	t.Cleanup(func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() })

	p, _ := startProbe(t)

	proc, ok := p.psnap.Find(uint32(sleeper.Process.Pid))
	require.True(t, ok, "the running process is missing")
	assert.Equal(t, "sleep", proc.Name)
	assert.Equal(t, []string{"sleep", "60"}, proc.Args)
	assert.Equal(t, "sleep 60", proc.Cmdline)
	assert.True(t, strings.HasSuffix(proc.Exe, "/sleep"), proc.Exe)
	assert.WithinDuration(t, time.Now(), proc.StartTime, time.Hour)
	assert.Equal(t, uint32(os.Getpid()), proc.Ppid)
	require.NotNil(t, proc.Parent, "parent is not linked")
	assert.Equal(t, uint32(os.Getpid()), proc.Parent.PID)

	init, ok := p.psnap.Find(1)
	require.True(t, ok)
	assert.NotZero(t, init.StartBootTime)
}

func TestProbeProcessLifecycle(t *testing.T) {
	_, h := startProbe(t)

	cmd := exec.Command("sh", "-c", "exit 3")
	require.Error(t, cmd.Run())
	pid := cmd.Process.Pid

	clone := await(t, h, "clone", of(event.Clone, pid))
	execve := await(t, h, "execve", of(event.Execve, pid))
	exit := await(t, h, "exit", of(event.Exit, pid))

	assert.True(t, clone.IsCreateProcess())
	assert.Equal(t, uint32(os.Getpid()), clone.Params.GetUint32ByName(params.ProcessParentID))

	assert.Equal(t, "sh -c exit 3", execve.GetParamAsString(params.Cmdline))
	assert.True(t, strings.HasSuffix(execve.GetParamAsString(params.Exe), "sh"))
	require.NotNil(t, execve.PS)
	assert.Equal(t, []string{"sh", "-c", "exit 3"}, execve.PS.Args)
	require.NotNil(t, execve.PS.Parent)
	assert.Equal(t, uint32(os.Getpid()), execve.PS.Parent.PID)

	// the raw wait status of exit(3)
	assert.Equal(t, int64(3<<8), exit.Params.GetInt64ByName(params.ExitStatus))
	assert.Equal(t, "sh -c exit 3", exit.GetParamAsString(params.Cmdline))

	// events are timestamped with the wall clock and strictly ordered
	for _, evt := range []*event.Event{clone, execve, exit} {
		assert.WithinDuration(t, time.Now(), evt.Timestamp, 30*time.Second)
	}
	assert.Less(t, clone.Seq, execve.Seq)
	assert.Less(t, execve.Seq, exit.Seq)
	assert.False(t, execve.Timestamp.Before(clone.Timestamp))
}

// The process is gone from the state as soon as it exits.
func TestProbeForgetsExitedProcess(t *testing.T) {
	p, h := startProbe(t)

	cmd := exec.Command("true")
	require.NoError(t, cmd.Run())
	await(t, h, "exit", of(event.Exit, cmd.Process.Pid))

	_, ok := p.psnap.Find(uint32(cmd.Process.Pid))
	assert.False(t, ok)
}

func TestProbeFailedExecve(t *testing.T) {
	_, h := startProbe(t)

	// the shell forks to run the missing command, which fails to exec
	cmd := exec.Command("sh", "-c", "/nonexistent/binary; true")
	require.NoError(t, cmd.Run())

	evt := await(t, h, "failed execve", func(e *event.Event) bool {
		return e.Type == event.Execve && e.GetParamAsString(params.Exe) == "/nonexistent/binary"
	})
	assert.Negative(t, evt.Params.GetInt64ByName(params.Retval))
}

func TestProbeFileEvents(t *testing.T) {
	_, h := startProbe(t)

	dir := t.TempDir()
	path := filepath.Join(dir, "probe-"+strconv.Itoa(os.Getpid()))
	moved := path + ".moved"
	require.NoError(t, exec.Command("sh", "-c", "echo x > "+path+" && mv "+path+" "+moved+" && rm "+moved).Run())

	open := await(t, h, "openat", func(e *event.Event) bool {
		return e.Type == event.Openat && e.GetParamAsString(params.FilePath) == path
	})
	assert.GreaterOrEqual(t, open.Params.GetInt64ByName(params.FD), int64(0))
	require.NotNil(t, open.PS)
	assert.True(t, strings.HasSuffix(open.PS.Exe, "sh") || strings.HasSuffix(open.PS.Exe, "bash") || strings.HasSuffix(open.PS.Exe, "dash"), open.PS.Exe)

	rename := await(t, h, "rename", func(e *event.Event) bool {
		return e.Type == event.Rename && e.GetParamAsString(params.FileNewPath) == moved
	})
	assert.Equal(t, path, rename.GetParamAsString(params.FilePath))

	await(t, h, "unlink", func(e *event.Event) bool {
		return e.Type == event.Unlink && e.GetParamAsString(params.FilePath) == moved
	})
}

func TestProbeNetworkEvents(t *testing.T) {
	_, h := startProbe(t)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	// bash opens the connection through /dev/tcp, from a process of its own
	require.NoError(t, exec.Command("bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/"+strconv.Itoa(port)).Run())

	evt := await(t, h, "connect", func(e *event.Event) bool {
		return e.Type == event.Connect && e.Params.GetUint16ByName(params.NetDport) == uint16(port)
	})
	assert.Equal(t, "127.0.0.1", evt.GetParamAsString(params.NetDIP))
	assert.Equal(t, int64(0), evt.Params.GetInt64ByName(params.Retval))
}

func TestProbeKillAndPtrace(t *testing.T) {
	_, h := startProbe(t)

	victim := exec.Command("sleep", "60")
	require.NoError(t, victim.Start())
	t.Cleanup(func() { _ = victim.Process.Kill(); _ = victim.Wait() })

	require.NoError(t, exec.Command("kill", "-0", strconv.Itoa(victim.Process.Pid)).Run())
	evt := await(t, h, "kill", func(e *event.Event) bool {
		return e.Type == event.Kill && e.Params.GetInt64ByName(params.TargetProcessID) == int64(victim.Process.Pid)
	})
	assert.Equal(t, int32(0), evt.Params.GetInt32ByName(params.Signal))

	require.NoError(t, victim.Process.Signal(syscall.SIGTERM))
	_ = victim.Wait()
	exit := await(t, h, "exit by signal", of(event.Exit, victim.Process.Pid))
	assert.Equal(t, int64(syscall.SIGTERM), exit.Params.GetInt64ByName(params.ExitStatus)&0x7f)
}

// The probe must not produce events from its own activity, otherwise reading
// procfs would keep it busy forever.
func TestProbeDropsOwnEvents(t *testing.T) {
	_, h := startProbe(t)

	f, err := os.Open("/etc/hostname")
	require.NoError(t, err)
	f.Close()
	// a marker from another process, which proves the stream is flowing
	require.NoError(t, exec.Command("true").Run())
	time.Sleep(500 * time.Millisecond)

	for _, evt := range h.all() {
		assert.NotEqual(t, uint32(os.Getpid()), evt.PID, "%s", evt.Type)
	}
}

// Threads are tracked in the state of their process and don't replace it.
func TestProbeThreadsAndMainThreadExit(t *testing.T) {
	p, h := startProbe(t)

	script := `import threading, time, os
def work(): time.sleep(1.0)
ts = [threading.Thread(target=work) for _ in range(3)]
[x.start() for x in ts]
time.sleep(0.3)
print(os.getpid(), flush=True)
[x.join() for x in ts]
`
	cmd := exec.Command("python3", "-c", script)
	out, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	buf := make([]byte, 32)
	_, err = out.Read(buf)
	require.NoError(t, err)

	pid := uint32(cmd.Process.Pid)
	proc, ok := p.psnap.Find(pid)
	require.True(t, ok)
	assert.Equal(t, "python3", proc.Name)
	require.Eventually(t, func() bool { proc.RLock(); defer proc.RUnlock(); return len(proc.Threads) >= 3 },
		5*time.Second, 20*time.Millisecond)

	require.NoError(t, cmd.Wait())
	exit := await(t, h, "exit", of(event.Exit, int(pid)))
	assert.Equal(t, int64(0), exit.Params.GetInt64ByName(params.ExitStatus))
	_, ok = p.psnap.Find(pid)
	assert.False(t, ok)
}

// A restart must not leak state across instances of the same probe.
func TestProbeRestart(t *testing.T) {
	for range 3 {
		p, h := startProbe(t)
		require.NoError(t, exec.Command("true").Run())
		await(t, h, "execve", func(e *event.Event) bool { return e.Type == event.Execve })
		require.NoError(t, p.Close())
	}
}
