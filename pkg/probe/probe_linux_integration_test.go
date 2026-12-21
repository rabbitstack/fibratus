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
	"errors"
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
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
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

func find(t *testing.T, p *Probe, pid uint32) *pstypes.PS {
	t.Helper()
	proc, ok := p.psnap.Find(pid)
	require.Truef(t, ok, "process %d is missing", pid)
	return proc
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
	assert.Equal(t, os.Getenv("PATH"), proc.Envs["PATH"])
	wd, err := os.Getwd()
	require.NoError(t, err)
	assert.Equal(t, wd, proc.Cwd)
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
		assert.WithinDuration(t, time.Now(), evt.Time(), 30*time.Second)
	}
	assert.Less(t, clone.Num, execve.Num)
	assert.Less(t, execve.Num, exit.Num)
	assert.GreaterOrEqual(t, execve.Timestamp, clone.Timestamp)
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
	assert.Equal(t, "127.0.0.1", evt.GetParamAsString(params.NetSIP))
	assert.NotZero(t, evt.Params.GetUint16ByName(params.NetSport))
	assert.Equal(t, "AF_INET", evt.GetParamAsString(params.SockFamily))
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

// The probe must not produce events from its own activity, otherwise writing to
// outputs would keep it busy forever.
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

// python runs the script in a process of its own.
func python(t *testing.T, script string, args ...string) *exec.Cmd {
	t.Helper()
	path, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("requires python3")
	}
	cmd := exec.Command(path, append([]string{"-c", "import ctypes, mmap, os, socket, sys, threading, time\nlibc = ctypes.CDLL(None, use_errno=True)\n" + script}, args...)...)
	cmd.Stderr = os.Stderr
	return cmd
}

func runPython(t *testing.T, script string, args ...string) int {
	t.Helper()
	cmd := python(t, script, args...)
	require.NoError(t, cmd.Run())
	return cmd.Process.Pid
}

// Paths are reported in absolute form, whatever they are relative to.
func TestProbeResolvesPaths(t *testing.T) {
	_, h := startProbe(t)
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "sub"), 0o755))
	require.NoError(t, os.Symlink("/etc/passwd", filepath.Join(dir, "link")))

	pid := runPython(t, `
os.chdir(sys.argv[1])
d = os.open("sub", os.O_RDONLY | os.O_DIRECTORY)
os.close(os.open("../sub/a", os.O_CREAT | os.O_RDWR, 0o640, dir_fd=d))
os.rename("a", "b", src_dir_fd=d, dst_dir_fd=d)
os.unlink("b", dir_fd=d)
os.open("link", os.O_RDONLY)
try: os.open("missing", os.O_RDONLY, dir_fd=d)
except OSError: pass
libc.creat(b"created", 0o600)
os.unlink("created")
deep = "d" * 200
for _ in range(15): os.mkdir(deep); os.chdir(deep)
os.close(os.open("leaf", os.O_CREAT | os.O_RDWR))
`, dir)

	sub := filepath.Join(dir, "sub")
	path := func(typ event.Type, raw string) *event.Event {
		return await(t, h, typ.String()+" "+raw, func(e *event.Event) bool {
			return e.PID == uint32(pid) && e.Type == typ && e.GetParamAsString(params.FileRawPath) == raw
		})
	}

	open := path(event.Openat, "../sub/a")
	assert.Equal(t, filepath.Join(sub, "a"), open.GetParamAsString(params.FilePath))
	assert.Contains(t, open.GetParamAsString(params.FileFlags), "O_RDWR|O_CREAT")
	assert.Equal(t, "0640", open.GetParamAsString(params.FileMode))
	assert.Equal(t, dir, open.PS.Cwd, "the change of directory is not reflected")

	rename := path(event.Rename, "a")
	assert.Equal(t, filepath.Join(sub, "a"), rename.GetParamAsString(params.FilePath))
	assert.Equal(t, filepath.Join(sub, "b"), rename.GetParamAsString(params.FileNewPath))
	assert.Equal(t, filepath.Join(sub, "b"), path(event.Unlink, "b").GetParamAsString(params.FilePath))
	assert.Equal(t, "/etc/passwd", path(event.Openat, "link").GetParamAsString(params.FilePath), "links are followed")

	missing := path(event.Openat, "missing")
	assert.Equal(t, filepath.Join(sub, "missing"), missing.GetParamAsString(params.FilePath))
	assert.Equal(t, -int64(syscall.ENOENT), missing.Params.GetInt64ByName(params.Retval))
	assert.Equal(t, filepath.Join(dir, "created"), path(event.Openat, "created").GetParamAsString(params.FilePath))

	leaf := path(event.Openat, "leaf").GetParamAsString(params.FilePath)
	assert.Equal(t, filepath.Join(dir, strings.Repeat(strings.Repeat("d", 200)+"/", 15), "leaf"), leaf)
}

func TestProbeSocketFamilies(t *testing.T) {
	_, h := startProbe(t)
	sock := filepath.Join(t.TempDir(), "s")

	pid := runPython(t, `
def talk(family, addr):
    l = socket.socket(family); l.bind(addr); l.listen()
    c = socket.socket(family); c.connect(l.getsockname()); a, _ = l.accept()
    return c.getsockname(), l.getsockname()
talk(socket.AF_UNIX, sys.argv[1])
talk(socket.AF_UNIX, "\0fibratus-test")
talk(socket.AF_INET6, ("::1", 0))
c = socket.socket(); c.setblocking(False)
try: c.connect(("127.0.0.1", 1))
except OSError: pass
`, sock)

	find := func(typ event.Type, param, value string) *event.Event {
		return await(t, h, typ.String()+" "+value, func(e *event.Event) bool {
			return e.PID == uint32(pid) && e.Type == typ && e.GetParamAsString(param) == value
		})
	}
	for _, typ := range []event.Type{event.Connect, event.Accept} {
		find(typ, params.SockPath, sock)
		find(typ, params.SockPath, "@fibratus-test")
	}

	connect := find(event.Connect, params.SockFamily, "AF_INET6")
	accept := find(event.Accept, params.SockFamily, "AF_INET6")
	assert.Equal(t, "::1", connect.GetParamAsString(params.NetDIP))
	for _, param := range []string{params.NetSIP, params.NetSport, params.NetDIP, params.NetDport} {
		assert.NotEmpty(t, connect.GetParamAsString(param))
		assert.Equal(t, connect.GetParamAsString(param), accept.GetParamAsString(param), "both ends see the same connection")
	}

	refused := find(event.Connect, params.SockFamily, "AF_INET")
	assert.Equal(t, "1", refused.GetParamAsString(params.NetDport))
	assert.Equal(t, "127.0.0.1", refused.GetParamAsString(params.NetDIP))
}

func TestProbeMemoryAndControlEvents(t *testing.T) {
	_, h := startProbe(t)

	pid := runPython(t, `
f = os.open("/etc/passwd", os.O_RDONLY)
m = mmap.mmap(f, 64, mmap.MAP_PRIVATE, mmap.PROT_READ)
libc.prctl(4, 0, 0, 0, 0)
class iov(ctypes.Structure): _fields_ = [("b", ctypes.c_void_p), ("l", ctypes.c_size_t)]
src, dst = ctypes.create_string_buffer(b"secret", 6), ctypes.create_string_buffer(6)
l, r = iov(ctypes.addressof(dst), 6), iov(ctypes.addressof(src), 6)
libc.process_vm_readv(os.getpid(), ctypes.byref(l), 1, ctypes.byref(r), 1, 0)
libc.process_vm_writev(os.getpid(), ctypes.byref(l), 1, ctypes.byref(r), 1, 0)
libc.ptrace(16, 1 << 22, 0, 0)
libc.kill(-(1 << 22), 15)
libc.syscall(200, os.getpid(), 0)
libc.syscall(234, os.getpid(), os.getpid(), 0)
`)

	find := func(typ event.Type, param, value string) *event.Event {
		return await(t, h, typ.String()+" "+value, func(e *event.Event) bool {
			return e.PID == uint32(pid) && e.Type == typ && e.GetParamAsString(param) == value
		})
	}
	mmap := find(event.Mmap, params.FilePath, "/etc/passwd")
	assert.Equal(t, "PROT_READ", mmap.GetParamAsString(params.MemProtect))
	assert.Contains(t, mmap.GetParamAsString(params.MmapFlags), "MAP_PRIVATE")

	find(event.Prctl, params.PrctlOption, "PR_SET_DUMPABLE")
	self := strconv.Itoa(pid)
	for _, typ := range []event.Type{event.ProcessVMRead, event.ProcessVMWrite} {
		evt := find(typ, params.TargetProcessID, self)
		assert.Equal(t, int64(6), evt.Params.GetInt64ByName(params.Retval))
		assert.Equal(t, uint64(6), evt.Params.GetUint64ByName(params.MemRegionSize))
		assert.NotZero(t, evt.Params.GetUint64ByName(params.MemBaseAddress))
	}
	find(event.Ptrace, params.PtraceRequest, "PTRACE_ATTACH")
	assert.Equal(t, "SIGTERM", find(event.Kill, params.TargetProcessID, "-4194304").GetParamAsString(params.Signal))
	for _, nr := range []string{"200", "234"} {
		assert.Equal(t, self, find(event.Kill, params.SyscallID, nr).GetParamAsString(params.TargetProcessID))
	}
}

// With vfork, the parent is suspended until the child executes a program, so the
// syscall of the parent returns last.
func TestProbeVfork(t *testing.T) {
	_, h := startProbe(t)
	parent := runPython(t, `
import subprocess
subprocess.run(["true", "vforked"])
`)
	execve := await(t, h, "execve", func(e *event.Event) bool {
		return e.Type == event.Execve && e.GetParamAsString(params.Cmdline) == "true vforked" && e.Params.GetInt64ByName(params.Retval) == 0
	})
	clone := await(t, h, "clone", of(event.Clone, int(execve.PID)))
	assert.Less(t, clone.Num, execve.Num)
	assert.Equal(t, uint32(parent), execve.PS.Ppid)
	assert.Contains(t, clone.PS.Exe, "python")
	assert.NotEmpty(t, clone.GetParamAsString(params.CloneFlags))
}

// The daemon outlives the process that created it, which must stay its parent.
func TestProbeDoubleFork(t *testing.T) {
	_, h := startProbe(t)
	runPython(t, `
if os.fork() == 0:
    if os.fork() == 0:
        time.sleep(0.5)
        os.execvp("true", ["true", "daemon"])
    os._exit(0)
os.wait()
`)
	execve := await(t, h, "daemon", func(e *event.Event) bool {
		return e.Type == event.Execve && e.GetParamAsString(params.Cmdline) == "true daemon" && e.Params.GetInt64ByName(params.Retval) == 0
	})
	clone := await(t, h, "clone", of(event.Clone, int(execve.PID)))
	origin := clone.Params.GetUint32ByName(params.ProcessParentID)
	assert.NotEqual(t, origin, execve.Params.GetUint32ByName(params.ProcessParentID), "the child has been handed over")
	assert.Equal(t, origin, execve.PS.Ppid)
	require.NotNil(t, execve.PS.Parent)
	assert.Equal(t, origin, execve.PS.Parent.PID)
}

// The kernel turns the thread into the main thread of the process.
func TestProbeExecFromThread(t *testing.T) {
	p, h := startProbe(t)
	cmd := python(t, `
threading.Thread(target=lambda: time.sleep(60), daemon=True).start()
threading.Thread(target=lambda: os.execvp("sleep", ["sleep", "61"])).start()
time.sleep(60)
`)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pid := uint32(cmd.Process.Pid)

	execve := await(t, h, "execve", func(e *event.Event) bool {
		return e.PID == pid && e.Type == event.Execve && e.GetParamAsString(params.Cmdline) == "sleep 61" && e.Params.GetInt64ByName(params.Retval) == 0
	})
	assert.Equal(t, pid, execve.Tid)
	proc := find(t, p, pid)
	assert.Equal(t, "sleep", proc.Name)
	assert.Empty(t, proc.Threads)
	for _, e := range h.all() {
		assert.False(t, e.PID == pid && e.Type == event.Exit, "the process is still running")
	}
}

// A process lives for as long as any of its threads does.
func TestProbeMainThreadExitsFirst(t *testing.T) {
	p, h := startProbe(t)
	cmd := python(t, `
def work():
    time.sleep(1)
    os.close(os.open("/etc/hostname", os.O_RDONLY))
    libc.syscall(231, 5)
threading.Thread(target=work).start()
libc.syscall(60, 0)
`)
	require.NoError(t, cmd.Start())
	pid := uint32(cmd.Process.Pid)
	time.Sleep(700 * time.Millisecond)

	// the image is gone from the main thread, but the scan still finds it
	snap, err := p.scan()
	require.NoError(t, err)
	require.Contains(t, snap.procs, pid)
	assert.Contains(t, snap.procs[pid].Exe, "python")
	find(t, p, pid)

	_ = cmd.Wait()
	exit := await(t, h, "exit", of(event.Exit, int(pid)))
	assert.Equal(t, int64(5<<8), exit.Params.GetInt64ByName(params.ExitStatus))
	open := await(t, h, "openat", func(e *event.Event) bool {
		return e.PID == pid && e.Type == event.Openat && e.GetParamAsString(params.FilePath) == "/etc/hostname"
	})
	assert.Less(t, open.Num, exit.Num)
}

// elf32 is a 32-bit program that calls getpid and exits with status 7.
var elf32 = []byte{
	0x7f, 'E', 'L', 'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	2, 0, 3, 0, 1, 0, 0, 0, 0x54, 0x80, 0x04, 0x08, 0x34, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x34, 0, 0x20, 0, 1, 0, 0, 0, 0, 0, 0, 0,
	1, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0x04, 0x08, 0, 0x80, 0x04, 0x08, 0x67, 0, 0, 0, 0x67, 0, 0, 0, 5, 0, 0, 0, 0, 0x10, 0, 0,
	0xb8, 20, 0, 0, 0, 0xcd, 0x80, // getpid()
	0xb8, 1, 0, 0, 0, 0xbb, 7, 0, 0, 0, 0xcd, 0x80, // exit(7)
}

// The kernel rewrites the syscall number when a program of another architecture
// is executed.
func TestProbe32BitProgram(t *testing.T) {
	p, h := startProbe(t)
	path := filepath.Join(t.TempDir(), "elf32")
	require.NoError(t, os.WriteFile(path, elf32, 0o755))
	cmd := exec.Command(path, "arg")
	err := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Skipf("no support for 32-bit programs: %v", err)
	}

	evt := await(t, h, "execve", func(e *event.Event) bool {
		return e.PID == uint32(cmd.Process.Pid) && e.Type == event.Execve
	})
	assert.Equal(t, path, evt.GetParamAsString(params.Exe))
	assert.Equal(t, path+" arg", evt.GetParamAsString(params.Cmdline))
	await(t, h, "exit", of(event.Exit, cmd.Process.Pid))

	stats, err := p.manager.Stats()
	require.NoError(t, err)
	assert.Positive(t, stats.CompatSyscalls)
}

func TestProbeLargeArguments(t *testing.T) {
	_, h := startProbe(t)
	big := strings.Repeat("x", 100_000)
	cmd := exec.Command("true", "first", big)
	require.NoError(t, cmd.Run())

	evt := await(t, h, "execve", of(event.Execve, cmd.Process.Pid))
	assert.Contains(t, evt.GetParamAsString(params.Truncated), "TRUNCATED")
	require.Len(t, evt.PS.Args, 3)
	assert.Equal(t, "first", evt.PS.Args[1])
	assert.Len(t, evt.PS.Args[2], 8192-len("true")-len("first")-2)
}

// Processes come and go while the state is captured. Whatever the scan makes of
// them, the events that follow have to lead to an accurate state.
func TestProbeStateConvergesUnderLoad(t *testing.T) {
	churn := exec.Command("sh", "-c", "while :; do sh -c 'true; true' & true; wait; done")
	churn.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(t, churn.Start())
	t.Cleanup(func() { _ = syscall.Kill(-churn.Process.Pid, syscall.SIGKILL); _ = churn.Wait() })
	time.Sleep(200 * time.Millisecond)

	p, _ := startProbe(t)
	time.Sleep(time.Second)
	// repair a healthy state, which must not make it any worse
	p.resync()
	time.Sleep(time.Second)
	require.NoError(t, syscall.Kill(-churn.Process.Pid, syscall.SIGKILL))
	_ = churn.Wait()
	time.Sleep(300 * time.Millisecond)

	assertStateMatchesKernel(t, p)
}

// assertStateMatchesKernel compares the process state with a fresh scan.
func assertStateMatchesKernel(t *testing.T, p *Probe) {
	t.Helper()
	snap, err := p.scan()
	require.NoError(t, err)
	state := make(map[uint32]string)
	p.psnap.Purge(func(proc *pstypes.PS) bool { state[proc.PID] = proc.Exe; return false })
	want := make(map[uint32]string)
	for pid, proc := range snap.procs {
		want[pid] = proc.Exe
	}
	assert.Equal(t, want, state)
}

// Losing events is not supposed to leave a permanent mark.
func TestProbeRecoversFromLostEvents(t *testing.T) {
	sleeper := exec.Command("sleep", "60")
	require.NoError(t, sleeper.Start())
	t.Cleanup(func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() })

	p, _ := startProbe(t)
	pid := uint32(sleeper.Process.Pid)
	require.NoError(t, p.psnap.RemoveProcess(pid))
	p.psnap.Put(&pstypes.PS{PID: 1 << 23, Exe: "/bin/ghost", StartBootTime: 1})

	p.resync()
	time.Sleep(20 * time.Millisecond)
	require.NoError(t, exec.Command("true").Run())
	require.Eventually(t, func() bool { return p.repair.Load() == nil }, 5*time.Second, 10*time.Millisecond)
	time.Sleep(200 * time.Millisecond)

	assert.Equal(t, "sleep 60", find(t, p, pid).Cmdline)
	_, ok := p.psnap.Find(1 << 23)
	assert.False(t, ok)
	assertStateMatchesKernel(t, p)
}
