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
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/kernel"
	"github.com/rabbitstack/fibratus/internal/ebpf/probes"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/probehandlers"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const eventTimeout = 15 * time.Second

// eventCollector is the event handler that keeps a copy of every event.
type eventCollector struct {
	mu     sync.Mutex
	events []*event.Event
	next   func()
}

// HandleEvent keeps the event copy.
func (c *eventCollector) HandleEvent(evt *event.Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, evt.Clone())
	if evt.IsCreateProcess() {
		localPIDs.Store(evt.PID, int(evt.Params.GetInt64ByName(params.Retval)))
	}
	if c.next != nil {
		c.next()
		c.next = nil
	}
	return nil
}

func (*eventCollector) ID() probehandlers.ID { return probehandlers.RuleEngine }

// all returns the events collected so far. The caller must not change them.
func (c *eventCollector) all() []*event.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clip(c.events)
}

// block keeps the goroutine that owns the process state busy until the returned
// function is called.
func (c *eventCollector) block(t *testing.T) (release func()) {
	t.Helper()
	entered, resume := make(chan struct{}), make(chan struct{})
	release = sync.OnceFunc(func() { close(resume) })
	t.Cleanup(release)
	c.mu.Lock()
	c.next = func() { close(entered); <-resume }
	c.mu.Unlock()
	require.NoError(t, exec.Command("true").Run())
	select {
	case <-entered:
	case <-time.After(eventTimeout):
		t.Fatal("there are no events")
	}
	return release
}

// scenario describes an activity and checks the events it leads to.
type scenario struct {
	name string
	run  func(t *testing.T, p *Probe, c *eventCollector)
}

// runScenarios runs all scenarios at the same time against a single probe, because
// loading the programs takes longer than any of them. They have to tell their events
// from the ones of the others.
func runScenarios(t *testing.T, p *Probe, c *eventCollector, scenarios []scenario) {
	t.Helper()
	for _, s := range scenarios {
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			s.run(t, p, c)
		})
	}
}

// writeProgram creates an executable. Nobody may fork while the file is open, because the
// kernel refuses to run it as long as a child of another scenario has it open too.
func writeProgram(t *testing.T, path string, code []byte) {
	t.Helper()
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	require.NoError(t, os.WriteFile(path, code, 0o755))
}

func testConfig() *config.Config {
	cfg := &config.Config{}
	cfg.EventSource.EnableFileIOEvents = true
	cfg.EventSource.EnableNetEvents = true
	cfg.EventSource.EnableMemEvents = true
	cfg.EventSource.EnableDNSEvents = true
	cfg.EventSource.Init()
	return cfg
}

// newRuleSet builds the rule set from the rule conditions.
func newRuleSet(t *testing.T, conditions ...string) *rules.RuleSet {
	t.Helper()
	rs := rules.NewRuleSet(nil)
	for i, cond := range conditions {
		id := fmt.Sprintf("r%d", i)
		require.NoError(t, rs.AddRule(&policy.RuleDef{ID: policy.RuleID(id), Name: id, Condition: cond}, nil))
	}
	return rs
}

// applyRules applies the rule set built from the rule conditions to the probe.
func applyRules(t *testing.T, p *Probe, conditions ...string) {
	t.Helper()
	require.NoError(t, p.ApplyRuleSet(newRuleSet(t, conditions...)))
}

func newFilter(t *testing.T, expr string) filter.Filter {
	t.Helper()
	f, err := filter.New(expr)
	require.NoError(t, err)
	return f
}

// startProbe loads the programs into the kernel and starts the probe, which delivers
// the events to the collector. Without rules, it does so with all events, and the process
// state includes the memory mappings.
func startProbe(t *testing.T, cfg *config.Config, rules ...string) (*Probe, *eventCollector) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	p, err := New(context.Background(), ps.NewSnapshotter(), cfg, nil)
	require.NoError(t, err)
	p.resyncInterval = time.Second
	collector := &eventCollector{}
	p.AddEventHandler(collector)
	if rules != nil {
		applyRules(t, p, rules...)
	}
	require.NoError(t, p.Init())
	if rules == nil {
		require.NoError(t, p.SetFilter(newFilter(t, "evt.name != '' or foreach(ps._mmaps, $m, $m.size > 0)")))
	}
	require.NoError(t, p.Start())
	t.Cleanup(func() { assert.NoError(t, p.Close()) })
	return p, collector
}

// localPIDs holds the identifiers by which the tests know the processes. The events carry
// the ones of the initial PID namespace, but the tests may run in another one.
var localPIDs sync.Map

// pidOf returns the identifier by which the test knows the process of the event. It is
// zero unless the creation of the process was observed.
func pidOf(evt *event.Event) int {
	pid, _ := localPIDs.Load(evt.PID)
	local, _ := pid.(int)
	return local
}

// scan returns the running processes the way the kernel sees them.
func scan(t *testing.T, p *Probe) map[uint32]*pstypes.PS {
	t.Helper()
	scan, err := p.scan()
	require.NoError(t, err)
	psnap := ps.NewSnapshotter()
	psnap.Merge(scan)
	return known(psnap)
}

// scanFor returns the running process the test knows by the given identifier.
func scanFor(t *testing.T, p *Probe, pid int) (proc *pstypes.PS) {
	t.Helper()
	require.NoError(t, p.manager.RunIterator(t.Context(), probes.TaskIterator, func(rec *ebpf.EventRecord) (err error) {
		if rec.Header.Type == ebpf.RecordProcess && rec.Header.Ret == int64(pid) {
			proc, err = p.mapper.Proc(rec)
		}
		return err
	}))
	require.NotNilf(t, proc, "process %d isn't running", pid)
	return proc
}

// find returns the state of the running process.
func find(t *testing.T, p *Probe, pid int) *pstypes.PS {
	t.Helper()
	proc, ok := p.psnap.Find(scanFor(t, p, pid).PID)
	require.Truef(t, ok, "process %d is missing", pid)
	return proc
}

// known returns the state of all processes. There are not that many PIDs, so it simply
// tries them all.
func known(psnap ps.Snapshotter) map[uint32]*pstypes.PS {
	const maxPID = 1 << 22
	procs := make(map[uint32]*pstypes.PS)
	for pid := range uint32(maxPID) {
		if proc, ok := psnap.Find(pid); ok {
			procs[pid] = proc
		}
	}
	return procs
}

// await returns the first event that satisfies the predicate.
func await(t *testing.T, c *eventCollector, what string, match func(*event.Event) bool) *event.Event {
	t.Helper()
	deadline := time.Now().Add(eventTimeout)
	for seen := 0; ; time.Sleep(20 * time.Millisecond) {
		events := c.all()
		if i := slices.IndexFunc(events[seen:], match); i >= 0 {
			return events[seen+i]
		}
		seen = len(events)
		require.Truef(t, time.Now().Before(deadline), "timed out waiting for %s", what)
	}
}

func of(typ event.Type, pid int) func(*event.Event) bool {
	return func(evt *event.Event) bool { return evt.Type == typ && pidOf(evt) == pid }
}

// executed matches the execution of the command, but not the attempts to find it that
// precede the execution.
func executed(cmdline string) func(*event.Event) bool {
	return func(evt *event.Event) bool {
		return evt.Type == event.Execve && evt.GetParamAsString(params.Cmdline) == cmdline &&
			evt.Params.GetInt64ByName(params.Retval) == 0
	}
}

// eventsOf waits for the process to exit and returns its events of the given types, or
// all of them if there are none.
func eventsOf(t *testing.T, c *eventCollector, pid int, types ...event.Type) []*event.Event {
	t.Helper()
	await(t, c, "exit", of(event.Exit, pid))
	var events []*event.Event
	for _, evt := range c.all() {
		if pidOf(evt) == pid && (len(types) == 0 || slices.Contains(types, evt.Type)) {
			events = append(events, evt)
		}
	}
	return events
}

// describe renders the given parameters, leaving out the absent ones.
func describe(evt *event.Event, names ...string) string {
	s := evt.Type.String()
	for _, name := range names {
		if v := evt.GetParamAsString(name); v != "" {
			s += " " + v
		}
	}
	return s
}

const pythonPrelude = `
import ctypes, mmap, os, socket, sys, threading, time
libc = ctypes.CDLL(None, use_errno=True)
def fails(fn, *args, **kwargs):
    try: fn(*args, **kwargs)
    except OSError: return
    raise AssertionError("the call is supposed to fail")
def syscall(nr, *args):
    return libc.syscall(nr, *(ctypes.c_long(a) if isinstance(a, int) else a for a in args))
def query(sock, name, server):
    labels = b"".join(bytes([len(l)]) + l.encode() for l in name.split("."))
    sock.sendto(b"\x35\x59\1\0\0\1\0\0\0\0\0\0" + labels + b"\0\0\x1c\0\1", (server, 53))
`

// python returns the command that runs the script in a process of its own.
func python(t *testing.T, script string, args ...string) *exec.Cmd {
	t.Helper()
	path, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("requires python3")
	}
	cmd := exec.Command(path, append([]string{"-c", pythonPrelude + script}, args...)...)
	cmd.Stderr = os.Stderr
	return cmd
}

// startPython runs the script until the returned function is called. The script waits for
// that with a read from the standard input.
func startPython(t *testing.T, script string, args ...string) (cmd *exec.Cmd, resume func()) {
	t.Helper()
	cmd = python(t, script, args...)
	in, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd, func() { _ = in.Close() }
}

// awaitMainThreadExit waits for the main thread to exit while others keep running.
func awaitMainThreadExit(t *testing.T, pid int) {
	t.Helper()
	require.Eventually(t, func() bool {
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		return err == nil && strings.Contains(string(stat), ") Z ")
	}, eventTimeout, 10*time.Millisecond)
}

func runPython(t *testing.T, script string, args ...string) int {
	t.Helper()
	cmd := python(t, script, args...)
	require.NoError(t, cmd.Run())
	return cmd.Process.Pid
}

// The test runs itself with fewer privileges.
func TestVerifyEnvironment(t *testing.T) {
	const child = "FIBRATUS_TEST_ENVIRONMENT"
	if os.Getenv(child) != "" {
		fmt.Printf("result: %v\n", verifyEnvironment())
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	require.NoError(t, verifyEnvironment())

	nobody := func(caps ...uintptr) *syscall.SysProcAttr {
		return &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}, AmbientCaps: caps}
	}
	for _, tt := range []struct {
		name string
		attr *syscall.SysProcAttr
		want string
	}{
		{"no capabilities", nobody(), "the sensor lacks the capabilities CAP_PERFMON|CAP_BPF"},
		{"some capabilities", nobody(unix.CAP_BPF, unix.CAP_KILL), "the sensor lacks the capabilities CAP_PERFMON"},
		{"required capabilities", nobody(unix.CAP_BPF, unix.CAP_PERFMON), "result: <nil>"},
		{"capability that includes them", nobody(unix.CAP_SYS_ADMIN), "result: <nil>"},
		{"user namespace", &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWUSER}, "the initial user namespace"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command("/proc/self/exe", "-test.run=^TestVerifyEnvironment$")
			cmd.Env = append(os.Environ(), child+"=1")
			cmd.SysProcAttr = tt.attr
			out, err := cmd.CombinedOutput()
			require.NoError(t, err, string(out))
			assert.Contains(t, string(out), tt.want+"\n")
		})
	}
}

func TestProbeAllEvents(t *testing.T) {
	sleeper := exec.Command("sleep", "60")
	require.NoError(t, sleeper.Start())
	t.Cleanup(func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() })

	p, c := startProbe(t, testConfig())

	runScenarios(t, p, c, []scenario{
		{"process that was already running", func(t *testing.T, p *Probe, _ *eventCollector) {
			testRunningProcess(t, p, sleeper.Process.Pid)
		}},
		{"process lifecycle", testProcessLifecycle},
		{"process is forgotten after the exit", testForgetsExitedProcess},
		{"failed execution", testFailedExecve},
		{"large arguments", testLargeArguments},
		{"vfork", testVfork},
		{"double fork", testDoubleFork},
		{"parent hidden by the clone flags", testCloneParent},
		{"reused pid", testReusedPID},
		{"threads", testThreads},
		{"execution from a thread", testExecFromThread},
		{"execution after the main thread has exited", testExecAfterMainThreadExit},
		{"main thread exits first", testMainThreadExitsFirst},
		{"io_uring worker exits last", testWorkerExitsLast},
		{"working directory of a thread", testWorkingDirectoryOfThread},
		{"working directory in another mount namespace", testWorkingDirectoryInMountNamespace},
		{"credentials of a thread", testCredentialsOfThread},
		{"files", testFileEvents},
		{"path resolution", testResolvesPaths},
		{"directories and links", testDirectoriesAndLinks},
		{"permissions and owners", testPermissionsAndOwners},
		{"duplicated descriptors", testDuplicatedDescriptors},
		{"pipes", testPipes},
		{"mounts", testMounts},
		{"connections", testNetworkEvents},
		{"socket families", testSocketFamilies},
		{"bound sockets", testBoundSockets},
		{"lookups", testLookups},
		{"memory and process control", testMemoryAndControlEvents},
		{"memory protection", testMemoryProtection},
		{"executable files in memory", testMmaps},
		{"executable file that isn't cached", testMmapsOfUncachedFile},
		{"files of an overlay", testOverlay},
		{"users and groups", testUsersAndGroups},
		{"process groups and sessions", testSessions},
		{"terminals and logins", testLogin},
		{"executable files", testExecutable},
		{"standard streams", testStandardStreams},
		{"identifiers of a user namespace", testUserNamespace},
		{"users of a container", testUsersOfContainer},
		{"capabilities", testCapabilities},
		{"seccomp and keyctl", testSeccompAndKeyctl},
		{"eBPF objects", testBPFObjects},
		{"signals", testSignals},
		{"targets", testTargets(0, "4194303")},
		{"targets in a PID namespace", testTargets(syscall.CLONE_NEWPID, "4194303", "9")},
		{"rejected kernel modules", testRejectedKernelModules},
		{"loaded kernel module", testLoadedKernelModule},
		{"32-bit program", test32BitProgram},
		{"32-bit syscalls of a 64-bit program", test32BitSyscallsOf64BitProgram},
		{"own events", testDropsOwnEvents},
		{"filtered process", testFilteredProcess},
	})
}

// The processes running before the probe started have to be known, including
// the relationship with their parents.
func testRunningProcess(t *testing.T, p *Probe, pid int) {
	proc := find(t, p, pid)
	assert.Equal(t, "sleep", proc.Name)
	assert.Equal(t, []string{"sleep", "60"}, proc.Args)
	assert.Equal(t, "sleep 60", proc.Cmdline)
	assert.Equal(t, os.Getenv("PATH"), proc.Envs["PATH"])
	wd, err := os.Getwd()
	require.NoError(t, err)
	assert.Equal(t, wd, proc.Cwd)
	assert.True(t, strings.HasSuffix(proc.Exe, "/sleep"), proc.Exe)
	exe := inodeOf(t, proc.Exe)
	exe.Dev = proc.ExeInode.Dev // stat makes up another one for the files of an overlay
	assert.Equal(t, exe, proc.ExeInode)
	assert.Zero(t, proc.ExecTime)
	for _, stream := range []pstypes.StreamInfo{proc.Stdin, proc.Stdout, proc.Stderr} {
		assert.Equal(t, "chardev", stream.Type())
		assert.Equal(t, os.DevNull, stream.Path)
	}
	assert.Equal(t, "root", proc.Username)
	assert.Equal(t, executableFilesOf(t, pid, pid), mapsOf(proc))
	assert.WithinDuration(t, time.Now(), proc.StartTime, time.Hour)
	require.NotNil(t, proc.Parent, "parent is not linked")
	assert.Equal(t, kernel.SensorPID(), proc.Parent.PID)
	assert.Equal(t, proc.Ppid, proc.Parent.PID)
	assert.NotZero(t, find(t, p, 1).StartBootTime)
}

func testProcessLifecycle(t *testing.T, _ *Probe, c *eventCollector) {
	cmd := exec.Command("sh", "-c", "exit 3")
	require.Error(t, cmd.Run())
	pid := cmd.Process.Pid

	clone := await(t, c, "clone", of(event.Clone, pid))
	execve := await(t, c, "execve", of(event.Execve, pid))
	exit := await(t, c, "exit", of(event.Exit, pid))

	assert.True(t, clone.IsCreateProcess())
	assert.Equal(t, clone.PS.Ppid, clone.Params.GetUint32ByName(params.ProcessParentID))

	assert.Equal(t, "sh -c exit 3", execve.GetParamAsString(params.Cmdline))
	assert.True(t, strings.HasSuffix(execve.GetParamAsString(params.Exe), "sh"))
	require.NotNil(t, execve.PS)
	assert.Equal(t, []string{"sh", "-c", "exit 3"}, execve.PS.Args)
	require.NotNil(t, execve.PS.Parent)
	assert.Equal(t, kernel.SensorPID(), execve.PS.Parent.PID)

	// the raw wait status of exit(3)
	assert.Equal(t, int64(3<<8), exit.Params.GetInt64ByName(params.ExitStatus))
	assert.Equal(t, "sh -c exit 3", exit.GetParamAsString(params.Cmdline))

	// events are timestamped with the wall clock, which may be set at any time, and
	// strictly ordered nevertheless
	for _, evt := range []*event.Event{clone, execve, exit} {
		assert.WithinDuration(t, time.Now(), evt.Time(), 30*time.Second)
	}
	assert.Less(t, clone.Num, execve.Num)
	assert.Less(t, execve.Num, exit.Num)
}

// The process is gone from the state as soon as it exits.
func testForgetsExitedProcess(t *testing.T, p *Probe, c *eventCollector) {
	cmd := exec.Command("true")
	require.NoError(t, cmd.Run())
	exit := await(t, c, "exit", of(event.Exit, cmd.Process.Pid))

	_, ok := p.psnap.Find(exit.PID)
	assert.False(t, ok)
}

func testFailedExecve(t *testing.T, _ *Probe, c *eventCollector) {
	// the shell forks to run the missing command, which fails to exec
	cmd := exec.Command("sh", "-c", "/nonexistent/binary; true")
	require.NoError(t, cmd.Run())

	evt := await(t, c, "failed execve", func(e *event.Event) bool {
		return e.Type == event.Execve && e.GetParamAsString(params.Exe) == "/nonexistent/binary"
	})
	assert.Negative(t, evt.Params.GetInt64ByName(params.Retval))
}

func testFileEvents(t *testing.T, _ *Probe, c *eventCollector) {
	dir := t.TempDir()
	path := filepath.Join(dir, "probe-"+strconv.Itoa(os.Getpid()))
	moved := path + ".moved"
	require.NoError(t, exec.Command("sh", "-c", "echo x > "+path+" && mv "+path+" "+moved+" && rm "+moved).Run())

	open := await(t, c, "openat", func(e *event.Event) bool {
		return e.Type == event.Openat && e.GetParamAsString(params.FilePath) == path
	})
	assert.GreaterOrEqual(t, open.Params.GetInt64ByName(params.FD), int64(0))
	require.NotNil(t, open.PS)
	assert.True(t, strings.HasSuffix(open.PS.Exe, "sh") || strings.HasSuffix(open.PS.Exe, "bash") || strings.HasSuffix(open.PS.Exe, "dash"), open.PS.Exe)

	rename := await(t, c, "rename", func(e *event.Event) bool {
		return e.Type == event.Rename && e.GetParamAsString(params.FileNewPath) == moved
	})
	assert.Equal(t, path, rename.GetParamAsString(params.FilePath))

	await(t, c, "unlink", func(e *event.Event) bool {
		return e.Type == event.Unlink && e.GetParamAsString(params.FilePath) == moved
	})
}

func testNetworkEvents(t *testing.T, _ *Probe, c *eventCollector) {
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

	evt := await(t, c, "connect", func(e *event.Event) bool {
		return e.Type == event.Connect && e.Params.GetUint16ByName(params.NetDport) == uint16(port)
	})
	assert.Equal(t, "127.0.0.1", evt.GetParamAsString(params.NetDIP))
	assert.Equal(t, "127.0.0.1", evt.GetParamAsString(params.NetSIP))
	assert.NotZero(t, evt.Params.GetUint16ByName(params.NetSport))
	assert.Equal(t, "AF_INET", evt.GetParamAsString(params.SockFamily))
	assert.Equal(t, int64(0), evt.Params.GetInt64ByName(params.Retval))
}

func testSignals(t *testing.T, _ *Probe, c *eventCollector) {
	victim := exec.Command("sleep", "60")
	require.NoError(t, victim.Start())
	t.Cleanup(func() { _ = victim.Process.Kill(); _ = victim.Wait() })

	require.NoError(t, exec.Command("kill", "-0", strconv.Itoa(victim.Process.Pid)).Run())
	pid := await(t, c, "clone", of(event.Clone, victim.Process.Pid)).PID
	evt := await(t, c, "kill", func(e *event.Event) bool {
		return e.Type == event.Kill && e.Params.GetInt64ByName(params.TargetProcessID) == int64(pid)
	})
	assert.Equal(t, int32(0), evt.Params.GetInt32ByName(params.Signal))

	require.NoError(t, victim.Process.Signal(syscall.SIGTERM))
	_ = victim.Wait()
	exit := await(t, c, "exit by signal", of(event.Exit, victim.Process.Pid))
	assert.Equal(t, int64(syscall.SIGTERM), exit.Params.GetInt64ByName(params.ExitStatus)&0x7f)
}

// The events have to name the process that a syscall aims at, although the caller may
// refer to any of its threads. A process in a container also knows the others by the PIDs
// of the container instead of the ones of the host. The size of the number determines how
// deep the program has to search for it. A number that nobody has stays as it is.
func testTargets(cloneflags uintptr, nobody ...string) func(*testing.T, *Probe, *eventCollector) {
	return func(t *testing.T, _ *Probe, c *eventCollector) {
		cmd := python(t, `
for last in 10, 100, 5000, 300000:
    if os.getpid() == 1:
        try:
            with open("/proc/sys/kernel/ns_last_pid", "w") as f: f.write(str(last))
        except OSError: break                            # the limit of the kernel is lower
    if os.fork() == 0:
        os.setpgid(0, 0)
        self, done = os.getpid(), threading.Event()
        thread = threading.Thread(target=done.wait)
        thread.start()
        for target in self, thread.native_id:
            libc.kill(target, 0)
            libc.syscall(200, target, 0)                 # tkill
            libc.syscall(234, self, target, 0)           # tgkill
            libc.ptrace(0x4206, target, 0, 0)            # PTRACE_SEIZE
            libc.process_vm_readv(target, 0, 0, 0, 0, 0)
        for target in -self, 0, -1, *map(int, sys.argv[1:]): libc.kill(target, 0)
        done.set()
        thread.join()
        os._exit(0)
    os.wait()
`, nobody...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: cloneflags}
		require.NoError(t, cmd.Run())

		parent := await(t, c, "exit", of(event.Exit, cmd.Process.Pid)).PID
		targets := make(map[uint32][]string)
		for _, evt := range c.all() {
			if evt.PS.Ppid == parent && evt.Params.Contains(params.TargetProcessID) {
				targets[evt.PID] = append(targets[evt.PID], describe(evt, params.TargetProcessID))
			}
		}
		require.GreaterOrEqual(t, len(targets), 3)
		for pid, got := range targets {
			self := strconv.Itoa(int(pid))
			process := []string{"kill " + self, "kill " + self, "kill " + self, "ptrace " + self, "process_vm_read " + self}
			want := slices.Concat(process, process, []string{"kill -" + self, "kill 0", "kill -1"})
			for _, number := range nobody {
				want = append(want, "kill "+number)
			}
			assert.Equal(t, want, got)
		}
	}
}

// The probe must not produce events from its own activity, otherwise writing to
// outputs would keep it busy forever.
func testDropsOwnEvents(t *testing.T, _ *Probe, c *eventCollector) {
	f, err := os.Open("/etc/hostname")
	require.NoError(t, err)
	f.Close()
	// a marker from another process, which proves the stream is flowing
	require.NoError(t, exec.Command("true").Run())
	time.Sleep(500 * time.Millisecond)

	for _, evt := range c.all() {
		assert.NotEqual(t, kernel.SensorPID(), evt.PID, "%s", evt.Type)
	}
}

// The kernel ignores what a filtered process does, apart from what its state depends on.
// The filter ends when the process executes another program.
func testFilteredProcess(t *testing.T, p *Probe, c *eventCollector) {
	for _, filtered := range []bool{false, true} {
		dir, err := filepath.EvalSymlinks(t.TempDir())
		require.NoError(t, err)
		cmd, resume := startPython(t, `
os.close(os.open("/etc/hostname", os.O_RDONLY))
os.read(0, 1)
os.chdir(sys.argv[1])
os.close(os.open("a", os.O_CREAT))
os.rename("a", "b")
os.symlink("b", "c")
os.unlink("b")
os.mkdir("d")
os.rmdir("d")
libc.dup(0)
libc.fcntl(0, 0, 50)                                 # F_DUPFD
mmap.mmap(-1, 4096)
libc.memfd_create(b"x", 0)
libc.process_vm_readv(os.getpid(), None, 0, None, 0, 0)
libc.process_vm_writev(os.getpid(), None, 0, None, 0, 0)
libc.ptrace(16, 1 << 22, 0, 0)
libc.prctl(3)
syscall(90, b"missing", 0)                           # chmod
syscall(92, b"missing", 0, 0)                        # chown
syscall(161, b"missing")                             # chroot
os.pipe()
syscall(11, 1, 1)                                    # munmap
syscall(10, 1, 1, 0)                                 # mprotect
syscall(105, 0)                                      # setuid
syscall(106, 0)                                      # setgid
syscall(112)                                         # setsid
syscall(126, 0, 0)                                   # capset
syscall(176, b"missing", 0)                          # delete_module
syscall(250, 0, 0)                                   # keyctl
syscall(317, 0, 1, 0)                                # seccomp
syscall(321, 0, 0, 0)                                # bpf
os.kill(os.getpid(), 0)
l = socket.socket(); l.bind(("127.0.0.1", 0)); l.listen()
s = socket.create_connection(l.getsockname()); l.accept()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(2): query(s, "example.org", "127.0.53.82")
assert libc.mount(b"x", b"missing", b"x", 0, None) < 0
assert libc.syscall(175, b"x", 1, b"") < 0           # init_module
assert libc.syscall(56, 0x10000, 0, 0, 0, 0) < 0     # clone with nothing but CLONE_THREAD
fails(os.execv, "missing", ["missing"])
os.execvp("sh", ["sh", "-c", "exec 3<."])
`, dir)
		ready := await(t, c, "openat", func(e *event.Event) bool {
			return pidOf(e) == cmd.Process.Pid && e.Type == event.Openat && e.GetParamAsString(params.FilePath) == "/etc/hostname"
		})
		if filtered {
			require.NoError(t, probes.FilterPID(p.manager, ready.PID))
		}
		resume()
		require.NoError(t, cmd.Wait())

		var before, after []event.Type
		for _, e := range eventsOf(t, c, cmd.Process.Pid) {
			switch {
			case e.Num <= ready.Num:
			case strings.Contains(e.PS.Exe, "python"):
				before = append(before, e.Type)
			default:
				after = append(after, e.Type)
				assert.Equal(t, dir, e.PS.Cwd)
			}
		}
		if filtered {
			assert.Empty(t, before)
		} else {
			for _, typ := range event.AllTypes() {
				assert.True(t, typ.OnlyState() || typ == event.Exit || slices.Contains(before, typ), typ)
			}
		}
		assert.Subset(t, after, []event.Type{event.Execve, event.Openat, event.Exit})
	}
}

// Threads are tracked in the state of their process and don't replace it.
func testThreads(t *testing.T, _ *Probe, c *eventCollector) {
	out := filepath.Join(t.TempDir(), "threads")
	cmd, resume := startPython(t, `
done = threading.Event()
threads = [threading.Thread(target=done.wait) for _ in range(3)]
for t in threads: t.start()
print(*(t.native_id for t in threads), file=open(sys.argv[1], "w"))
sys.stdin.read()
done.set()
`, out)
	execve := await(t, c, "execve", of(event.Execve, cmd.Process.Pid))
	threads := execve.PS.Threads
	require.Eventually(t, func() bool { return threads.Len() == 3 }, eventTimeout, 20*time.Millisecond)

	resume()
	require.NoError(t, cmd.Wait())
	exit := await(t, c, "exit", of(event.Exit, cmd.Process.Pid))
	assert.Equal(t, int64(0), exit.Params.GetInt64ByName(params.ExitStatus))
	assert.Equal(t, execve.PS.Args, exit.PS.Args)
	assert.Zero(t, threads.Len())

	var created []string
	for _, e := range eventsOf(t, c, cmd.Process.Pid, event.Clone) {
		if e.IsCreateThread() {
			created = append(created, e.GetParamAsString(params.Retval))
		}
	}
	tids, err := os.ReadFile(out)
	require.NoError(t, err)
	assert.Equal(t, strings.Fields(string(tids)), created)
}

// Paths are reported in absolute form, whatever they are relative to. The links
// that lead to a file are followed, unless the syscall fails to find it.
func testResolvesPaths(t *testing.T, _ *Probe, c *eventCollector) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(filepath.Join(dir, "sub"), 0o755))
	require.NoError(t, os.Symlink("/etc/passwd", filepath.Join(dir, "link")))
	require.NoError(t, os.Symlink("sub", filepath.Join(dir, "alias")))

	pid := runPython(t, `
os.chdir(sys.argv[1])
d = os.open("sub", os.O_RDONLY | os.O_DIRECTORY)
os.close(os.open("../sub/a", os.O_CREAT | os.O_RDWR, 0o640, dir_fd=d))
os.rename("a", "b", src_dir_fd=d, dst_dir_fd=d)
os.rename("alias/b", "alias/c")
os.unlink("./alias//c")
os.close(os.open("link", os.O_RDONLY))
fails(os.open, "../sub/missing", os.O_RDONLY, dir_fd=d)
fails(os.unlink, "alias/missing")
fails(os.rename, "alias/missing", "alias/other")
fails(os.open, "relative", os.O_RDONLY, dir_fd=1000)
libc.creat(b"created", 0o600)
os.unlink("created")
r, w = os.pipe()
os.close(os.open("/proc/self/fd/%d" % r, os.O_RDONLY))
deep = "d" * 200
for _ in range(15): os.mkdir(deep); os.chdir(deep)
os.close(os.open("leaf", os.O_CREAT | os.O_RDWR))
for _ in range(10): os.mkdir(deep); os.chdir(deep)
os.close(os.open("too deep", os.O_CREAT | os.O_RDWR))
`, dir)

	deep := strings.Repeat("/"+strings.Repeat("d", 200), 15) + "/leaf"
	var events []*event.Event
	for _, evt := range eventsOf(t, c, pid, event.Openat, event.Unlink, event.Rename) {
		path := evt.GetParamAsString(params.FilePath)
		if strings.HasPrefix(path, dir) || path == "/etc/passwd" || path == "relative" || strings.HasPrefix(path, "pipe:") {
			events = append(events, evt)
		}
	}

	var got []string
	for _, evt := range events {
		path := strings.ReplaceAll(evt.GetParamAsString(params.FilePath), dir, "")
		if evt.Type == event.Rename {
			path += " " + strings.ReplaceAll(evt.GetParamAsString(params.FileNewPath), dir, "")
		}
		got = append(got, fmt.Sprintf("%s %s %d", evt.Type, path, min(0, evt.Params.GetInt64ByName(params.Retval))))
	}
	require.Len(t, got, 14)
	assert.Regexp(t, `^openat pipe:\[\d+\] 0$`, got[12])
	got[12] = "pipe"
	assert.Equal(t, []string{
		"openat /sub 0",
		"openat /sub/a 0",
		"rename /sub/a /sub/b 0",
		"rename /sub/b /sub/c 0",
		"unlink /sub/c 0",
		"openat /etc/passwd 0",
		"openat /sub/missing -2",
		"unlink /alias/missing -2",
		"rename /alias/missing /alias/other -2",
		"openat relative -9",
		"openat /created 0",
		"unlink /created 0",
		"pipe",
		"openat " + deep + " 0",
	}, got)

	assert.Contains(t, events[1].GetParamAsString(params.FileFlags), "O_RDWR|O_CREAT")
	assert.Equal(t, "0640", events[1].GetParamAsString(params.FileMode))
	assert.Equal(t, dir, events[1].PS.Cwd, "the change of directory is not reflected")
	assert.Equal(t, "O_WRONLY|O_CREAT|O_TRUNC", events[10].GetParamAsString(params.FileFlags))
	assert.Equal(t, "85", events[10].GetParamAsString(params.SyscallID))

	// the end of the path is what matters, so the directories at the top are left out
	last := eventsOf(t, c, pid, event.Openat)
	tooDeep := last[len(last)-1]
	assert.Equal(t, strings.Repeat("/"+strings.Repeat("d", 200), 20)+"/too deep", tooDeep.GetParamAsString(params.FilePath))
	assert.Equal(t, "TRUNCATED", tooDeep.GetParamAsString(params.Truncated))
	assert.Empty(t, events[13].GetParamAsString(params.Truncated))
}

func testDirectoriesAndLinks(t *testing.T, _ *Probe, c *eventCollector) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	pid := runPython(t, `
os.chdir(sys.argv[1])
d = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
os.mkdir("a", 0o750)
os.mkdir("a/../b", 0o1700, dir_fd=d)
os.symlink("a", "alias")
os.symlink("../b/file", "alias/link", dir_fd=d)
os.mkdir("alias/inner")
os.rmdir("alias/inner")
os.rmdir("b", dir_fd=d)
fails(os.mkdir, "alias/missing/c")
fails(os.mkdir, "a")
fails(os.rmdir, "a")
fails(os.rmdir, "missing", dir_fd=d)
fails(os.symlink, "/etc/passwd", "a")
`, dir)

	var got []string
	for _, evt := range eventsOf(t, c, pid, event.Mkdir, event.Rmdir, event.Symlink, event.Unlink) {
		s := describe(evt, params.FilePath, params.LinkTarget, params.FileMode, params.Retval, params.SyscallID)
		got = append(got, strings.ReplaceAll(s, dir, ""))
	}
	assert.Equal(t, []string{
		"mkdir /a 0750 0 83",
		"mkdir /b 01700 0 258",
		"symlink /alias /a 0 88",
		"symlink /a/link /b/file 0 266",
		"mkdir /a/inner 0777 0 83",
		"rmdir /a/inner 0 84",
		"rmdir /b 0 263",
		"mkdir /alias/missing/c 0777 -2 83",
		"mkdir /a 0777 -17 83",
		"rmdir /a -39 84",
		"rmdir /missing -2 263",
		"symlink /a /etc/passwd -17 88",
	}, got)
}

// The event names the file, no matter whether the syscall takes a path or a descriptor.
// A link is only followed if the syscall does so.
func testPermissionsAndOwners(t *testing.T, _ *Probe, c *eventCollector) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	pid := runPython(t, `
os.chdir(sys.argv[1])
d = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
f = os.open("f", os.O_CREAT | os.O_RDWR, 0o600)
os.symlink("f", "l")
syscall(90, b"l", 0o4755)                # chmod
syscall(91, f, 0o100640)                 # fchmod
syscall(268, d, b".//f", 0o1777)         # fchmodat
syscall(452, d, b"f", 0o700, 0)          # fchmodat2
syscall(90, b"missing", 0o600)
syscall(91, 1000, 0o600)
syscall(92, b"l", 1, 2)                  # chown
syscall(94, b"l", 3, -1)                 # lchown
syscall(93, f, -1, 4)                    # fchown
syscall(260, d, b"l", 5, 6, 0x100)       # fchownat with AT_SYMLINK_NOFOLLOW
syscall(260, f, b"", 7, 8, 0x1000)       # and with AT_EMPTY_PATH
syscall(92, b"missing", 1, 2)
os.mkdir("r")
syscall(161, b"missing")                 # chroot
syscall(161, b"r/")
`, dir)

	want := []string{
		"chmod /f 04755 0 90",
		"chmod /f 0640 0 91",
		"chmod /f 01777 0 268",
		"chmod /f 0700 0 452",
		"chmod /missing 0600 -2 90",
		"chmod 0600 -9 91",
		"chown /f 1 2 0 92",
		"chown /l 3 -1 0 94",
		"chown /f -1 4 0 93",
		"chown /l 5 6 0 260",
		"chown /f 7 8 0 260",
		"chown /missing 1 2 -2 92",
		"chroot /missing -2 161",
		"chroot /r 0 161",
	}
	if kernel.Host().Version.Compare(kernel.Version{Major: 6, Minor: 6}) < 0 {
		want[3] = "chmod /f 0700 -38 452" // the syscall doesn't exist yet
	}
	var got []string
	for _, evt := range eventsOf(t, c, pid, event.Chmod, event.Chown, event.Chroot) {
		s := describe(evt, params.FilePath, params.FileMode, params.FileUID, params.FileGID, params.Retval, params.SyscallID)
		got = append(got, strings.ReplaceAll(s, dir, ""))
	}
	assert.Equal(t, want, got)
}

// Both ends of a pipe go by the same name, which leads to whoever they are handed to.
func testPipes(t *testing.T, _ *Probe, c *eventCollector) {
	pid := runPython(t, `
ends = (ctypes.c_int * 2)()
syscall(22, ends)                        # pipe
os.dup2(ends[0], 500)
os.dup2(ends[1], 501)
syscall(293, ends, os.O_CLOEXEC | os.O_NONBLOCK) # pipe2
syscall(293, ends, 1)
syscall(22, 0)
`)
	pipes, dups := eventsOf(t, c, pid, event.Pipe), eventsOf(t, c, pid, event.Dup)
	require.Len(t, pipes, 4)
	dups = dups[len(dups)-2:] // the interpreter makes some of its own

	assert.Regexp(t, `^pipe:\[\d+\]$`, pipes[0].GetParamAsString(params.FilePath))
	for i, end := range []string{params.ReadFD, params.WriteFD} {
		assert.Equal(t, pipes[0].GetParamAsString(params.FilePath), dups[i].GetParamAsString(params.FilePath))
		assert.Equal(t, pipes[0].GetParamAsString(end), dups[i].GetParamAsString(params.FD))
	}
	assert.NotEqual(t, pipes[0].GetParamAsString(params.FilePath), pipes[1].GetParamAsString(params.FilePath))

	var got []string
	for _, evt := range pipes {
		got = append(got, describe(evt, params.FileFlags, params.Retval, params.SyscallID))
	}
	assert.Equal(t, []string{"pipe 0 22", "pipe O_NONBLOCK|O_CLOEXEC 0 293", "pipe 0x1 -22 293", "pipe -14 22"}, got)
	for _, evt := range pipes[2:] {
		assert.Empty(t, describe(evt, params.FilePath, params.ReadFD, params.WriteFD)[len("pipe"):])
	}
}

// Nothing in userspace keeps track of the descriptors, so the event has to tell
// what they refer to.
func testDuplicatedDescriptors(t *testing.T, _ *Probe, c *eventCollector) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = l.Close() }()
	_, port, err := net.SplitHostPort(l.Addr().String())
	require.NoError(t, err)

	pid := runPython(t, `
f = os.open("/etc/passwd", os.O_RDONLY)
libc.dup2(f, 100)
libc.dup(100)
libc.dup3(100, 101, os.O_CLOEXEC)
libc.fcntl(100, 0, 102)    # F_DUPFD
libc.fcntl(100, 1030, 103) # F_DUPFD_CLOEXEC
libc.fcntl(100, 1)         # F_GETFD
libc.dup2(9999, 104)
r, w = os.pipe()
libc.dup2(r, 105)
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
libc.dup2(s.fileno(), 0)
`, port)

	events := eventsOf(t, c, pid, event.Dup)
	first := slices.IndexFunc(events, func(e *event.Event) bool {
		return e.GetParamAsString(params.FilePath) == "/etc/passwd"
	})
	require.GreaterOrEqual(t, first, 0)
	events = events[first:]
	require.Len(t, events, 8)

	var got []string
	for _, evt := range events[:6] {
		got = append(got, describe(evt, params.FilePath, params.NewFD, params.FileFlags, params.Retval, params.SyscallID))
	}
	assert.Regexp(t, `^dup /etc/passwd (\d+) \d+ 32$`, got[1])
	got[1] = "dup"
	assert.Equal(t, []string{
		"dup /etc/passwd 100 100 33",
		"dup",
		"dup /etc/passwd 101 O_CLOEXEC 101 292",
		"dup /etc/passwd 102 102 72",
		"dup /etc/passwd 103 O_CLOEXEC 103 72",
		"dup -9 33",
	}, got)
	assert.Equal(t, "9999", events[5].GetParamAsString(params.FD))
	assert.Regexp(t, `^pipe:\[\d+\]$`, events[6].GetParamAsString(params.FilePath))

	sock := events[7]
	assert.Regexp(t, `^socket:\[\d+\]$`, sock.GetParamAsString(params.FilePath))
	assert.Equal(t, "dup 0 AF_INET 127.0.0.1 "+port+" 127.0.0.1",
		describe(sock, params.NewFD, params.SockFamily, params.NetDIP, params.NetDport, params.NetSIP))
	assert.NotEmpty(t, sock.GetParamAsString(params.NetSport))
}

// The mounts live in a namespace of their own, which ends with the process.
func testMounts(t *testing.T, _ *Probe, c *eventCollector) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	pid := runPython(t, `
def mount(source, target, type, flags):
    return libc.mount(source, target, type, ctypes.c_ulong(flags), None)
assert libc.unshare(0x20000) == 0                       # CLONE_NEWNS
os.chdir(sys.argv[1])
for d in "abcdefg": os.mkdir(d)
os.symlink("b", "alias")
assert mount(b"none", b"/", None, 0x44000) == 0         # MS_REC | MS_PRIVATE
assert mount(b"//host/x", b"./a", b"tmpfs", 0xc0ed0006) == 0
os.mkdir("a/sub")
assert mount(b"a/sub", b"alias", b"ignored", 0x1000) == 0 # MS_BIND
assert mount(b"ignored", b"b", None, 0x1021) == 0       # MS_REMOUNT | MS_BIND | MS_RDONLY
assert mount(b"b", b"c", None, 0x2000) == 0             # MS_MOVE
assert mount(b"src", b"missing", b"tmpfs", 1) < 0
assert mount(b"missing", b"d", None, 0x1000) < 0

fs = libc.syscall(430, b"tmpfs", 1)                     # fsopen
assert libc.syscall(431, fs, 1, b"source", b"src", 0) == 0 # fsconfig(FSCONFIG_SET_STRING)
assert libc.syscall(431, fs, 6, None, None, 0) == 0     # fsconfig(FSCONFIG_CMD_CREATE)
mnt = libc.syscall(432, fs, 1, 0xa)                     # fsmount
assert libc.syscall(429, mnt, b"", -100, b"d", 4) == 0
os.mkdir("d/sub")
assert mount(None, b"d", None, 0x100000) == 0           # MS_SHARED
tree = libc.syscall(428, -100, b"d", 1)                 # open_tree(OPEN_TREE_CLONE)
assert libc.syscall(429, tree, b"", -100, b"e", 4) == 0
tree = libc.syscall(428, -100, b"d/sub", 1)
assert libc.syscall(429, tree, b"", -100, b"f", 4) == 0
assert libc.syscall(429, -100, b"f", -100, b"g", 0) == 0
assert libc.syscall(429, -100, b"a/nope", -100, b"g", 0) < 0
`, dir)

	var got []string
	for _, evt := range eventsOf(t, c, pid, event.Mount) {
		s := describe(evt, params.MountSource, params.MountTarget, params.MountType, params.MountFlags, params.Retval, params.SyscallID)
		got = append(got, strings.ReplaceAll(s, dir, ""))
	}
	assert.Equal(t, []string{
		"mount / MS_REC|MS_PRIVATE 0 165",
		"mount //host/x /a tmpfs MS_NOSUID|MS_NODEV 0 165",
		"mount /a/sub /b MS_BIND 0 165",
		"mount /b MS_RDONLY|MS_REMOUNT|MS_BIND 0 165",
		"mount /b /c MS_MOVE 0 165",
		"mount src /missing tmpfs MS_RDONLY -2 165",
		"mount /missing /d MS_BIND -2 165",
		"mount src /d tmpfs MS_NOSUID|MS_NOEXEC 0 429",
		"mount /d MS_SHARED 0 165",
		"mount /d /e MS_NOSUID|MS_NOEXEC|MS_BIND 0 429",
		"mount /d/sub /f MS_NOSUID|MS_NOEXEC|MS_BIND 0 429",
		"mount /f /g MS_NOSUID|MS_NOEXEC|MS_MOVE 0 429",
		"mount /a/nope /g 0 -2 429",
	}, got)
}

func testSocketFamilies(t *testing.T, _ *Probe, c *eventCollector) {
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
		return await(t, c, typ.String()+" "+value, func(e *event.Event) bool {
			return pidOf(e) == pid && e.Type == typ && e.GetParamAsString(param) == value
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

// The kernel picks the address if it is asked to. If the socket can't be bound, the event
// has the one that was asked for.
func testBoundSockets(t *testing.T, _ *Probe, c *eventCollector) {
	dir := t.TempDir()
	out := filepath.Join(dir, "ports")
	pid := runPython(t, `
def bind(family, kind, address):
    s = socket.socket(family, kind); s.bind(address)
    return s
four = bind(socket.AF_INET, socket.SOCK_DGRAM, ("0.0.0.0", 0))
six = bind(socket.AF_INET6, socket.SOCK_STREAM, ("::1", 0))
bind(socket.AF_UNIX, socket.SOCK_STREAM, sys.argv[1] + "/s")
bind(socket.AF_UNIX, socket.SOCK_STREAM, "")
bind(socket.AF_NETLINK, socket.SOCK_RAW, (0, 0))
fails(bind, socket.AF_INET, socket.SOCK_STREAM, ("192.0.2.1", 8080))
fails(bind, socket.AF_UNIX, socket.SOCK_STREAM, sys.argv[1] + "/missing/s")
syscall(49, 1000, 0, 0)
print(four.getsockname()[1], six.getsockname()[1], file=open(sys.argv[1] + "/ports", "w"))
`, dir)
	b, err := os.ReadFile(out)
	require.NoError(t, err)
	ports := strings.Fields(string(b))
	require.Len(t, ports, 2)

	var got []string
	for _, evt := range eventsOf(t, c, pid, event.Bind) {
		got = append(got, describe(evt, params.SockFamily, params.NetSIP, params.NetSport, params.SockPath, params.Retval, params.SyscallID))
	}
	require.Len(t, got, 8)
	assert.Regexp(t, `^bind AF_UNIX @[0-9a-f]{5} 0 49$`, got[3])
	got[3] = "bind to a name that the kernel has picked"
	assert.Equal(t, []string{
		"bind AF_INET 0.0.0.0 " + ports[0] + " 0 49",
		"bind AF_INET6 ::1 " + ports[1] + " 0 49",
		"bind AF_UNIX " + dir + "/s 0 49",
		"bind to a name that the kernel has picked",
		"bind AF_NETLINK 0 49",
		"bind AF_INET 192.0.2.1 8080 -99 49",
		"bind AF_UNIX " + dir + "/missing/s -2 49",
		"bind AF_UNSPEC -9 49",
	}, got)
}

// A lookup is reported when it is over. By then, the process may be running another
// program, or none at all.
func testLookups(t *testing.T, _ *Probe, c *eventCollector) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 53, 80), Port: 53})
	require.NoError(t, err)
	defer server.Close()
	require.NoError(t, server.SetDeadline(time.Now().Add(eventTimeout)))

	cmd := python(t, `
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
query(s, "answered.example.org", "127.0.53.80")
s.recv(512)
query(s, "ignored.example.org", "127.0.53.80")
os.execlp("true", "true", "after the lookup")
`)
	require.NoError(t, cmd.Start())
	buf := make([]byte, 512)
	n, client, err := server.ReadFromUDPAddrPort(buf)
	require.NoError(t, err)
	reply := append(buf[:n:n], "\xc0\x0c\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10"+string(net.IPv6loopback)...)
	reply = append(reply, "\xc0\x0c\x00\x10\x00\x01\x00\x00\x00\x3c\x00\x05\x04text"...)
	copy(reply[2:], "\x81\x80\x00\x01\x00\x02")
	_, err = server.WriteToUDPAddrPort(reply, client)
	require.NoError(t, err)
	require.NoError(t, cmd.Wait())

	exit := await(t, c, "exit", of(event.Exit, cmd.Process.Pid))
	assert.Equal(t, "true after the lookup", exit.PS.Cmdline)
	for name, outcome := range map[string]string{"answered.example.org": " NOERROR ::1,text", "ignored.example.org": ""} {
		evt := await(t, c, "lookup of "+name, func(e *event.Event) bool {
			return e.Type == event.DNSLookup && e.GetParamAsString(params.DNSName) == name
		})
		assert.Equal(t, fmt.Sprintf("dns %s AAAA AF_INET 127.0.53.80 53 %s %d%s", name, client.Addr(), client.Port(), outcome),
			describe(evt, params.DNSName, params.DNSRR, params.SockFamily, params.NetDIP, params.NetDport,
				params.NetSIP, params.NetSport, params.DNSRcode, params.DNSAnswers))
		assert.Equal(t, cmd.Process.Pid, pidOf(evt))
		assert.Contains(t, evt.PS.Exe, "python")
		assert.Contains(t, evt.PS.Cmdline, name)
		assert.Equal(t, kernel.SensorPID(), evt.PS.Parent.PID)
		assert.False(t, evt.Params.Contains(params.Retval))
		assert.False(t, evt.Params.Contains(params.SyscallID))
	}
}

func testMemoryAndControlEvents(t *testing.T, _ *Probe, c *eventCollector) {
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
libc.memfd_create(b"payload", 3)
libc.memfd_create(b"payload", 0x100)
`)

	find := func(typ event.Type, param, value string) *event.Event {
		return await(t, c, typ.String()+" "+value, func(e *event.Event) bool {
			return pidOf(e) == pid && e.Type == typ && e.GetParamAsString(param) == value
		})
	}
	mmap := find(event.Mmap, params.FilePath, "/etc/passwd")
	assert.Equal(t, "PROT_READ", mmap.GetParamAsString(params.MemProtect))
	assert.Contains(t, mmap.GetParamAsString(params.MmapFlags), "MAP_PRIVATE")

	self := strconv.Itoa(int(find(event.Prctl, params.PrctlOption, "PR_SET_DUMPABLE").PID))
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

	memfds := eventsOf(t, c, pid, event.MemfdCreate)
	require.Len(t, memfds, 2)
	assert.Equal(t, "memfd_create payload MFD_CLOEXEC|MFD_ALLOW_SEALING", describe(memfds[0], params.MemfdName, params.MemfdFlags))
	assert.Equal(t, memfds[0].GetParamAsString(params.Retval), memfds[0].GetParamAsString(params.FD))
	assert.Equal(t, "memfd_create payload 0x100 -22", describe(memfds[1], params.MemfdName, params.MemfdFlags, params.FD, params.Retval))
}

// The region may span several mappings, all of which are affected.
func testMemoryProtection(t *testing.T, _ *Probe, c *eventCollector) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	path := filepath.Join(dir, "mapped")
	require.NoError(t, os.WriteFile(path, make([]byte, 8192), 0o600))

	const first, second = 1 << 40, 2 << 40
	pid := runPython(t, `
libc.mmap.restype = ctypes.c_void_p
def map_at(address, length, prot, flags, fd):
    fixed = flags | 0x100000                         # MAP_FIXED_NOREPLACE
    assert libc.mmap(ctypes.c_void_p(address), length, prot, fixed, fd, 0) == address
file, memory = 1 << 40, 2 << 40
map_at(file, 8192, 1, 2, os.open(sys.argv[1], os.O_RDONLY))
map_at(memory, 4096, 0, 0x22, -1)
syscall(10, file, 4096, 5)                           # mprotect
syscall(329, file, 8192, 3, -1)                      # pkey_mprotect
syscall(10, memory, 1, 1)
syscall(10, memory - 4096, 8192, 1)
syscall(10, 1, 4096, 1)
syscall(11, memory, 4096)                            # munmap
syscall(11, file, 4097)
syscall(11, 1, 4096)
`, path)

	var got []string
	for _, evt := range eventsOf(t, c, pid, event.Mprotect, event.Munmap) {
		// the interpreter manages memory of its own
		if addr := evt.Params.GetUint64ByName(params.MemBaseAddress); addr != 1 && (addr < first-4096 || addr > second) {
			continue
		}
		s := describe(evt, params.FilePath, params.MemBaseAddress, params.MemRegionSize, params.MemProtect, params.OldProtect,
			params.Retval, params.SyscallID)
		got = append(got, strings.ReplaceAll(s, dir, ""))
	}
	assert.Equal(t, []string{
		"mprotect /mapped 10000000000 4096 PROT_READ|PROT_EXEC PROT_READ 0 10",
		"mprotect /mapped 10000000000 8192 PROT_READ|PROT_WRITE PROT_READ|PROT_EXEC 0 329",
		"mprotect 20000000000 1 PROT_READ PROT_NONE 0 10",
		"mprotect 1fffffff000 8192 PROT_READ -12 10",
		"mprotect 1 4096 PROT_READ -22 10",
		"munmap 20000000000 4096 0 11",
		"munmap 10000000000 4097 0 11",
		"munmap 1 4096 -22 11",
	}, got)
}

// executableFiles returns the lines of /proc/<pid>/maps that belong to an executable file,
// without the columns that the process state doesn't keep.
func executableFiles(maps string) []string {
	files := []string{}
	for line := range strings.Lines(maps) {
		// address, protection, offset, device, inode, path
		if col := strings.Fields(line); len(col) > 5 && col[1][2] == 'x' && col[5][0] == '/' {
			files = append(files, col[0]+" "+col[1]+" "+strings.TrimPrefix(col[5], "/"))
		}
	}
	return files
}

// executableFilesOf does the same for the process that has a thread with the identifier.
func executableFilesOf(t *testing.T, pid, tid int) []string {
	t.Helper()
	maps, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/maps", pid, tid))
	require.NoError(t, err)
	files := executableFiles(string(maps))
	require.NotEmpty(t, files)
	return files
}

// mapsOf renders the mappings of the process state in the same way.
func mapsOf(proc *pstypes.PS) []string {
	mmaps := slices.Clone(proc.Mmaps)
	slices.SortFunc(mmaps, func(a, b pstypes.Mmap) int { return cmp.Compare(a.BaseAddress, b.BaseAddress) })
	files := []string{}
	for _, m := range mmaps {
		protection := []byte("rwxs")
		for i, bit := range []uint32{unix.PROT_READ, unix.PROT_WRITE, unix.PROT_EXEC} {
			if m.Protection&bit == 0 {
				protection[i] = '-'
			}
		}
		if m.Type == "PRIVATE" {
			protection[3] = 'p'
		}
		start := m.BaseAddress.Uint64()
		files = append(files, fmt.Sprintf("%08x-%08x %s %s", start, start+m.Size, protection, strings.TrimPrefix(m.File, "/")))
	}
	return files
}

// Whatever a process does with its memory, the state agrees with the kernel afterwards. The
// script saves what the kernel tells ahead of every kill event.
func testMmaps(t *testing.T, _ *Probe, c *eventCollector) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	one, two, out := filepath.Join(dir, "one"), filepath.Join(dir, "two"), filepath.Join(dir, "out")
	for _, path := range []string{one, two} {
		require.NoError(t, os.WriteFile(path, make([]byte, 16*4096), 0o700))
	}

	runPython(t, `
for fn in (libc.mmap, libc.mremap, libc.shmat): fn.restype = ctypes.c_void_p
page, base = 4096, 1 << 40
R, W, X, SHARED, PRIVATE = 1, 2, 4, 1, 2
one, two = (os.open(path, os.O_RDWR) for path in sys.argv[1:3])

def check(what):
    with open(sys.argv[3], "a") as out:
        print("#", os.getpid(), what, file=out)
        out.write(open("/proc/self/maps").read())
    os.kill(os.getpid(), 0)
def at(n): return ctypes.c_void_p(base + n * page)
def size(n): return ctypes.c_size_t(n * page)
def map(first, count, prot, flags, fd, offset=0):
    addr = libc.mmap(at(first), size(count), prot, flags | 0x10, fd, size(offset)) # MAP_FIXED
    assert addr == at(first).value
def remap(first, count, new_count, flags, new_first):
    addr = libc.mremap(at(first), size(count), size(new_count), flags, at(new_first))
    assert addr == at(new_first).value

check("libraries")
map(0, 8, R | X, PRIVATE, one); check("private")
map(16, 4, R | X, SHARED, two); check("shared")
map(2, 2, R | X, PRIVATE, two); check("replaced by a file")
map(5, 1, R | W, PRIVATE | 0x20, -1); check("replaced by memory")
assert libc.munmap(at(0), size(1)) == libc.munmap(at(7), 1) == 0; check("both ends unmapped")
assert libc.munmap(at(8), size(4)) == 0; check("nothing unmapped")
assert libc.mprotect(at(1), size(1), R | W) == 0; check("not executable anymore")
assert libc.mprotect(at(1), size(1), R | X) == 0; check("executable again")
assert libc.mprotect(at(2), size(3), R | W | X) == 0; check("writable")
libc.mprotect(at(4), size(4), R); check("failed halfway") # 6.3.0 reports success
assert libc.mprotect(at(16), 1, 0x7fffffff) == -1; check("invalid protection")
remap(16, 4, 2, 0, 16); check("shrunk")
remap(16, 2, 4, 0, 16); check("grown")
remap(16, 4, 4, 3, 32); check("moved")                 # MREMAP_MAYMOVE | MREMAP_FIXED
remap(32, 4, 2, 3, 2); check("moved onto another one")
remap(2, 2, 2, 7, 48); check("moved and kept")         # MREMAP_DONTUNMAP
assert libc.madvise(at(48), size(2), 4) == 0; check("content dropped")
map(112, 2, R | X, PRIVATE, one); map(116, 2, R | X, PRIVATE, one, 4); check("two parts of a file")
map(114, 2, R | X, PRIVATE, one, 2); check("merged by mmap")
assert libc.mprotect(at(114), size(2), R) == 0; check("split by mprotect")
assert libc.mprotect(at(114), size(2), R | X) == 0; check("merged by mprotect")
map(120, 2, R | X, PRIVATE, one, 6); map(122, 2, R | X, PRIVATE, one, 2)
remap(122, 2, 2, 3, 114); check("merged by mremap")
assert libc.madvise(at(115), size(1), 16) == 0; check("split by madvise") # MADV_DONTDUMP
os.ftruncate(two, 0); check("file truncated")
code = os.memfd_create("code")
os.ftruncate(code, page)
map(64, 1, R | X, PRIVATE, code); check("file in memory")
segment = libc.shmget(0, size(1), 0o1700)
assert libc.shmat(segment, at(80), 0o100000) == at(80).value; check("shared memory")
assert libc.shmat(segment, at(64), 0o40000) == at(64).value; check("replaced by shared memory") # SHM_REMAP
assert libc.shmctl(segment, 0, None) == libc.shmdt(at(80)) == 0; check("shared memory detached")
worker = threading.Thread(target=map, args=(96, 1, R | X, PRIVATE, one))
worker.start(); worker.join(); check("mapped by a thread")

child = os.fork()
if child == 0:
    check("inherited")
    assert libc.munmap(at(0), size(200)) == 0; check("child on its own")
    os._exit(0)
os.waitpid(child, 0); check("forked")
os.waitpid(os.posix_spawnp("true", ["true"], os.environ), 0); check("spawned")
os.execvp("sh", ["sh", "-c", 'echo "# $$ executed" >> "$1"; cat /proc/$$/maps >> "$1"; kill -0 $$; exit', "sh", sys.argv[3]])
`, one, two, out)

	saved, err := os.ReadFile(out)
	require.NoError(t, err)
	events := make(map[int][]*event.Event)
	checks := 0
	for _, check := range strings.Split(string(saved), "# ")[1:] {
		title, maps, _ := strings.Cut(check, "\n")
		pid, what, _ := strings.Cut(title, " ")
		id, err := strconv.Atoi(pid)
		require.NoError(t, err)
		if events[id] == nil {
			events[id] = eventsOf(t, c, id, event.Kill)
		}
		require.NotEmpty(t, events[id], what)
		want := executableFiles(maps)
		assert.NotEmpty(t, want)
		assert.Equal(t, want, mapsOf(events[id][0].PS), what)
		events[id] = events[id][1:]
		checks++
	}
	assert.Equal(t, 35, checks)
}

// Some file systems drop the content of a file from all mappings when it is mapped once
// more. The mappings themselves are still there. One such file system is FUSE, as long as
// it doesn't cache. The one below only consists of its root, which is a file.
func testMmapsOfUncachedFile(t *testing.T, _ *Probe, c *eventCollector) {
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skip("requires FUSE")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	path := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(path, nil, 0o600))

	pid := runPython(t, `
import struct
def mount(type, target, flags, data):
    return libc.mount(b"none", target, type, ctypes.c_ulong(flags), data)
assert libc.unshare(0x20000) == 0                          # CLONE_NEWNS
assert mount(None, b"/", 0x44000, None) == 0               # MS_REC | MS_PRIVATE
device = os.open("/dev/fuse", os.O_RDWR)
assert mount(b"fuse", sys.argv[1].encode(), 0, b"fd=%d,rootmode=100000,user_id=0,group_id=0" % device) == 0

replies = {
    3: struct.pack("<16x2Q44x2I20x", 1, 4096, 0o100700, 1), # FUSE_GETATTR
    14: struct.pack("<8xI4x", 1),                           # FUSE_OPEN with FOPEN_DIRECT_IO
    15: bytes(4096),                                        # FUSE_READ
    26: struct.pack("<2I12xI40x", 7, 31, 4096),             # FUSE_INIT
}
if os.fork() == 0:
    libc.prctl(1, 9)                                       # PR_SET_PDEATHSIG
    while True:
        opcode, request = struct.unpack_from("<IQ", os.read(device, 8192), 4)
        reply, error = replies.get(opcode, b""), 0 if opcode in replies else -38
        os.write(device, struct.pack("<IiQ", 16 + len(reply), error, request) + reply)
os.close(device)

file = os.open(sys.argv[1], os.O_RDONLY)
assert os.fstat(file).st_size == 4096
libc.mmap.restype = ctypes.c_void_p
def map(address, prot, flags):
    address = libc.mmap(ctypes.c_void_p(address), ctypes.c_size_t(4096), prot, flags, file, ctypes.c_size_t(0))
    assert ctypes.string_at(address, 4096) == bytes(4096)
    os.kill(os.getpid(), 0)
map(1 << 40, 5, 0x12)                                      # MAP_PRIVATE | MAP_FIXED
map((1 << 40) + 4096, 1, 0x12)
map(1 << 40, 1, 2)                                         # the kernel picks another address
`, path)

	kills := eventsOf(t, c, pid, event.Kill)
	assert.Len(t, kills, 3)
	for _, evt := range kills {
		assert.Contains(t, mapsOf(evt.PS), "10000000000-10000001000 r-xp "+strings.TrimPrefix(path, "/"))
	}
}

// The files of a container usually belong to an overlay. The kernel may map the ones of the
// layers instead, but nobody knows them by their path in there.
func testOverlay(t *testing.T, _ *Probe, c *eventCollector) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	pid := runPython(t, `
os.chdir(sys.argv[1])
for d in ("upper", "lower", "root"): os.mkdir(d)
os.close(os.open("lower/mapped", os.O_CREAT))
os.truncate("lower/mapped", 4096)
with open("/proc/self/exe", "rb") as src, open("lower/program", "wb") as dst: dst.write(src.read())
os.chmod("lower/program", 0o700)
assert libc.unshare(0x20000) == 0                       # CLONE_NEWNS
def mount(type, target, flags, data):
    return libc.mount(b"none", target, type, ctypes.c_ulong(flags), data)
assert mount(None, b"/", 0x44000, None) == 0            # MS_REC | MS_PRIVATE
assert mount(b"overlay", b"root", 0, b"lowerdir=upper:lower") == 0
libc.mmap.restype = ctypes.c_void_p
addr = libc.mmap(None, 4096, 1, 2, os.open("root/mapped", os.O_RDONLY), 0)
assert syscall(10, addr, 4096, 5) == 0                  # mprotect
os.execv("root/program", ["program", "-c", ""])
`, dir)

	var got []string
	for _, evt := range eventsOf(t, c, pid, event.Mmap, event.Mprotect) {
		if path := evt.GetParamAsString(params.FilePath); strings.HasSuffix(path, "/mapped") {
			got = append(got, evt.Type.String()+strings.TrimPrefix(path, dir))
		}
	}
	assert.Equal(t, []string{"mmap/root/mapped", "mprotect/root/mapped"}, got)

	executions := eventsOf(t, c, pid, event.Execve)
	proc := executions[len(executions)-1].PS
	assert.Equal(t, dir+"/root/program", proc.Exe)
	assert.Equal(t, "overlay", proc.ExeInode.FSType)
	assert.Equal(t, "none", proc.ExeInode.Device)
}

// The arguments don't tell what the process ends up with. The process state belongs to
// the user who asks for the change.
func testUsersAndGroups(t *testing.T, _ *Probe, c *eventCollector) {
	pid := runPython(t, `
syscall(119, 1, 2, 3)                    # setresgid
syscall(114, -1, 4)                      # setregid
syscall(106, 5)                          # setgid
syscall(117, 1000, 1001, 0)              # setresuid
syscall(113, -1, 0)                      # setreuid
syscall(105, 1002)                       # setuid
syscall(105, 0)
syscall(113, 0, -1)
syscall(112)                             # setsid
syscall(112)
`)
	var got []string
	for _, evt := range eventsOf(t, c, pid, event.Setuid, event.Setgid, event.Setsid) {
		creds := evt.PS.Credentials
		got = append(got, fmt.Sprintf("%d/%d/%d:%d/%d/%d %s", creds.RealUID, creds.EffectiveUID, creds.SavedUID,
			creds.RealGID, creds.EffectiveGID, creds.SavedGID, describe(evt, params.NewUID, params.NewEUID, params.NewSUID,
				params.NewGID, params.NewEGID, params.NewSGID, params.Retval, params.SyscallID)))
	}
	assert.Equal(t, []string{
		"0/0/0:0/0/0 setgid 1 2 3 0 119",
		"0/0/0:1/2/3 setgid 1 4 4 0 114",
		"0/0/0:1/4/4 setgid 5 5 5 0 106",
		"0/0/0:5/5/5 setuid 1000 1001 0 0 117",
		"1000/1001/0:5/5/5 setuid 1000 0 0 0 113",
		"1000/0/0:5/5/5 setuid 1002 1002 1002 0 105",
		"1002/1002/1002:5/5/5 setuid 0 0 0 -1 105",
		"1002/1002/1002:5/5/5 setuid 0 -1 -1 -1 113",
		"1002/1002/1002:5/5/5 setsid " + strconv.Itoa(pid) + " 112",
		"1002/1002/1002:5/5/5 setsid -1 112",
	}, got)
}

// Nothing reports that a process changes its group, yet the next event tells.
func testSessions(t *testing.T, p *Probe, c *eventCollector) {
	pid := runPython(t, `
def mark(): os.close(os.open("/etc/hostname", os.O_RDONLY))
mark()
child = os.fork()
if child == 0:
    mark()
    os.setpgid(0, 0)
    mark()
    os._exit(0)
os.waitpid(child, 0)
syscall(112)                             # setsid
mark()
`)
	self := scanFor(t, p, os.Getpid())
	where := func(proc *pstypes.PS) string {
		name := func(id uint32) string {
			switch id {
			case proc.PID:
				return "own"
			case self.PGID, self.SessionID:
				return "inherited"
			}
			return strconv.Itoa(int(id))
		}
		return fmt.Sprintf("group=%s session=%s", name(proc.PGID), name(proc.SessionID))
	}
	parent := await(t, c, "exit", of(event.Exit, pid)).PID
	var got []string
	for _, evt := range c.all() {
		isMark := evt.GetParamAsString(params.FilePath) == "/etc/hostname"
		switch {
		case evt.PID == parent && (isMark || evt.Type == event.Setsid):
			got = append(got, fmt.Sprintf("parent %s %s", evt.Type, where(evt.PS)))
			assert.Equal(t, isMark, evt.PS.SessionID == evt.Params.GetUint32ByName(params.SID))
		case evt.PS.Ppid == parent && (isMark || evt.Type == event.Clone):
			got = append(got, fmt.Sprintf("child %s %s", evt.Type, where(evt.PS)))
			assert.Equal(t, evt.PS.PGID, evt.Params.GetUint32ByName(params.PGID))
		}
	}
	assert.Equal(t, []string{
		"parent openat group=inherited session=inherited",
		"child clone group=inherited session=inherited",
		"child openat group=inherited session=inherited",
		"child openat group=own session=inherited",
		"parent setsid group=inherited session=inherited",
		"parent openat group=own session=own",
	}, got)
}

// The script does what a login does. It gets a terminal, records who has logged in and
// starts a shell.
func testLogin(t *testing.T, p *Probe, c *eventCollector) {
	marker := "/login-" + strconv.Itoa(os.Getpid())
	runPython(t, `
import pty
child, terminal = pty.fork()
if child == 0:
    if os.path.exists("/proc/self/loginuid"):
        with open("/proc/self/loginuid", "w") as f: f.write("1000")
    name = os.ttyname(0)
    os.execlp("sh", "sh", "-c", "test -e %s%s; setsid test -e /detached%s" % (sys.argv[1], name, sys.argv[1]), name)
while True:
    try: os.read(terminal, 100)
    except OSError: break
assert os.waitpid(child, 0)[1] >> 8 == 1
`, marker)

	started := func(cmdline string) *pstypes.PS {
		return await(t, c, cmdline, func(evt *event.Event) bool {
			return evt.Type == event.Execve && evt.Params.GetInt64ByName(params.Retval) == 0 &&
				strings.HasPrefix(evt.GetParamAsString(params.Cmdline), cmdline)
		}).PS
	}
	shell := started("sh -c test -e " + marker)
	terminal := strings.TrimPrefix(shell.Args[3], "/dev/")
	assert.Contains(t, terminal, "pts/")
	assert.Equal(t, terminal, shell.TTY)
	assert.Equal(t, shell.PID, shell.SessionID)
	assert.Equal(t, shell.PID, shell.PGID)

	// the tests may have been started by a shell themselves
	loginShellID := find(t, p, os.Getpid()).LoginShellID
	if loginShellID == 0 {
		loginShellID = shell.PID
	}
	assert.Equal(t, loginShellID, shell.LoginShellID)

	loginUID := uint32(1000)
	if _, err := os.Stat("/proc/self/loginuid"); err != nil {
		loginUID = pstypes.NoLoginUID
	}
	assert.Equal(t, loginUID, shell.LoginUID)

	child := started("setsid test -e /detached" + marker)
	assert.Equal(t, shell.PID, child.Ppid)
	assert.Equal(t, terminal, child.TTY)
	assert.Equal(t, shell.PID, child.SessionID)
	assert.Equal(t, shell.PID, child.PGID, "there is no job control without a user")

	detached := started("test -e /detached" + marker)
	assert.Empty(t, detached.TTY)
	assert.Equal(t, detached.PID, detached.SessionID)
	assert.Equal(t, loginUID, detached.LoginUID)
	assert.Equal(t, loginShellID, detached.LoginShellID)
}

func inodeOf(t *testing.T, path string) pstypes.Inode {
	t.Helper()
	var st unix.Statx_t
	require.NoError(t, unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_BASIC_STATS|unix.STATX_MNT_ID, &st))
	inode := pstypes.Inode{
		Ino: st.Ino, Dev: uint32(unix.Mkdev(st.Dev_major, st.Dev_minor)),
		Ctime: time.Unix(st.Ctime.Sec, int64(st.Ctime.Nsec)), Mtime: time.Unix(st.Mtime.Sec, int64(st.Mtime.Nsec)),
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	require.NoError(t, err)
	for line := range strings.Lines(string(mounts)) {
		if col := strings.Fields(line); col[0] == strconv.FormatUint(st.Mnt_id, 10) {
			// the type and the device follow the separator
			i := slices.Index(col, "-")
			inode.FSType, inode.Device = col[i+1], col[i+2]
		}
	}
	require.NotEmpty(t, inode.FSType)
	return inode
}

// The state tells about the file as it was when the program was executed. The children run
// the same program, and there is no other source for the processes a scan has found.
func testExecutable(t *testing.T, p *Probe, c *eventCollector) {
	sh, err := exec.LookPath("sh")
	require.NoError(t, err)
	code, err := os.ReadFile(sh)
	require.NoError(t, err)
	program := filepath.Join(t.TempDir(), "program")
	writeProgram(t, program, code)
	executed, before := inodeOf(t, program), time.Now()

	// the subshell is created after the file has changed
	cmd := exec.Command(program, "-c", `chmod 700 "$0"; (exit 0); read line`, program)
	in, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	defer func() { _ = in.Close(); _ = cmd.Wait() }()

	parent := await(t, c, "execution", of(event.Execve, cmd.Process.Pid)).PS
	assert.Equal(t, program, parent.Exe)
	assert.Equal(t, executed, parent.ExeInode)
	assert.True(t, parent.IsExeWritable)
	assert.False(t, parent.IsExeMemfd)
	assert.WithinDuration(t, before, parent.ExecTime, 5*time.Second)

	child := await(t, c, "subshell", func(evt *event.Event) bool {
		return evt.Type == event.Exit && evt.PS.Ppid == parent.PID && evt.PS.ExecID == parent.ExecID
	}).PS
	assert.Equal(t, executed, child.ExeInode)
	assert.Equal(t, parent.ExecTime, child.ExecTime)
	assert.True(t, child.IsExeWritable)

	running := scanFor(t, p, cmd.Process.Pid)
	assert.Equal(t, inodeOf(t, program), running.ExeInode)
	assert.NotEqual(t, executed, running.ExeInode)
	assert.True(t, running.IsExeWritable)
	assert.Zero(t, running.ExecTime)

	pid := runPython(t, `
fd = os.memfd_create("payload")
with open("/proc/self/exe", "rb") as f: os.write(fd, f.read())
os.chmod(fd, 0o500)
os.execve(fd, ["payload", "-c", ""], {})
`)
	events := eventsOf(t, c, pid, event.Execve)
	proc := events[len(events)-1].PS
	assert.Equal(t, "/memfd:payload", proc.Exe)
	assert.True(t, proc.IsExeMemfd)
	assert.True(t, proc.IsExeWritable, "the owner is free to change the permissions")
}

// A reverse shell gets a connection in place of the terminal. The streams of a process are
// those it was started with, no matter where it has redirected them since.
func testStandardStreams(t *testing.T, p *Probe, c *eventCollector) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	cmd, _ := startPython(t, `
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
for fd in range(3): os.dup2(s.fileno(), fd)
os.execlp("sh", "sh", "-c", "(exit 0); exec >/dev/null; echo ready >&2; read line")
`, strconv.Itoa(l.Addr().(*net.TCPAddr).Port))
	conn, err := l.Accept()
	require.NoError(t, err)
	defer conn.Close()
	ready := make([]byte, 5)
	_, err = io.ReadFull(conn, ready)
	require.NoError(t, err)
	assert.Equal(t, "ready", string(ready))

	want := &pstypes.SocketInfo{
		Family: unix.AF_INET, Protocol: unix.IPPROTO_TCP,
		Local: conn.RemoteAddr().(*net.TCPAddr).AddrPort(), Remote: conn.LocalAddr().(*net.TCPAddr).AddrPort(),
	}
	shell := await(t, c, "shell", func(evt *event.Event) bool {
		return of(event.Execve, cmd.Process.Pid)(evt) && evt.PS.Name == "sh"
	}).PS
	for _, stream := range []pstypes.StreamInfo{shell.Stdin, shell.Stdout, shell.Stderr} {
		assert.Equal(t, "socket", stream.Type())
		assert.Equal(t, fmt.Sprintf("socket:[%d]", stream.Ino), stream.Path)
		assert.Equal(t, uint32(unix.O_RDWR), stream.Flags&unix.O_ACCMODE)
		assert.Equal(t, want, stream.Socket)
	}
	child := await(t, c, "subshell", func(evt *event.Event) bool {
		return evt.Type == event.Exit && evt.PS.Ppid == shell.PID && evt.PS.ExecID == shell.ExecID
	}).PS
	assert.Equal(t, shell.Stdin, child.Stdin)

	assert.Equal(t, shell.Stdout, find(t, p, cmd.Process.Pid).Stdout)
	running := scanFor(t, p, cmd.Process.Pid)
	assert.Equal(t, shell.Stdin, running.Stdin)
	assert.Equal(t, os.DevNull, running.Stdout.Path)

	pid := runPython(t, `
os.set_inheritable(0, False)
os.execl(sys.executable, "python", "-c", "")
`)
	events := eventsOf(t, c, pid, event.Execve)
	proc := events[len(events)-1].PS
	assert.Zero(t, proc.Stdin, "the kernel has closed it")
	assert.Equal(t, os.DevNull, proc.Stdout.Path)
}

// Root in a container is somebody else on the host. If the kernel can't translate an
// identifier, the event has the one that the container knows.
func testUserNamespace(t *testing.T, _ *Probe, c *eventCollector) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	require.NoError(t, os.Chown(path, 1000, 2000))

	parent := runPython(t, `
os.chdir(sys.argv[1])
ready, writer = os.pipe()
mapped, mapper = os.pipe()
child = os.fork()
if child == 0:
    assert libc.unshare(0x10000000) == 0             # CLONE_NEWUSER
    os.write(writer, b"x"); os.read(mapped, 1)
    syscall(92, b"f", 3, 4)                          # chown
    syscall(92, b"f", 20, 4)
    syscall(106, 0)                                  # setgid
    syscall(105, 5)                                  # setuid
    syscall(105, 20)
    os._exit(0)
os.read(ready, 1)
for name, first in ("uid_map", 1000), ("gid_map", 2000):
    with open("/proc/%d/%s" % (child, name), "w") as f: f.write("0 %d 10" % first)
os.write(mapper, b"x")
assert os.waitpid(child, 0)[1] == 0
`, dir)

	exit := await(t, c, "exit", of(event.Exit, parent))
	var got []string
	for _, evt := range c.all() {
		if evt.PS.Ppid == exit.PID && slices.Contains([]event.Type{event.Chown, event.Setuid, event.Setgid}, evt.Type) {
			got = append(got, describe(evt, params.FileUID, params.FileGID, params.NewUID, params.NewEUID, params.NewSUID,
				params.NewGID, params.NewEGID, params.NewSGID, params.Retval))
		}
	}
	assert.Equal(t, []string{
		"chown 1003 2004 0", "chown 20 4 -22", "setgid 2000 2000 2000 0", "setuid 1005 1005 1005 0", "setuid 20 20 20 -22",
	}, got)
}

// A container has a PID namespace and a root file system of its own. The accounts of the
// host don't apply to it, unless its users are the ones of a user namespace.
func testUsersOfContainer(t *testing.T, _ *Probe, c *eventCollector) {
	daemon, err := user.LookupId("1")
	require.NoError(t, err)

	const newUser, newPID = syscall.CLONE_NEWUSER, syscall.CLONE_NEWPID
	tests := []struct {
		name      string
		flags     int
		otherRoot bool
		uid       int
		want      string
	}{
		{"service", 0, false, 1, daemon.Username},
		{"service with another root directory", 0, true, 1, daemon.Username},
		{"service that can't see the others", newPID, false, 1, daemon.Username},
		{"container", newPID, true, 1, ""},
		{"root of a container", newPID, true, 0, "root"},
		{"container with a user namespace", newPID | newUser, true, 1, daemon.Username},
	}
	dir := t.TempDir()
	args := []string{dir}
	for _, tt := range tests {
		args = append(args, fmt.Sprintf("%d %t %d", tt.flags, tt.otherRoot, tt.uid))
	}

	// the innermost process of each test exits with a status of its own
	runPython(t, `
root = sys.argv[1]
assert libc.unshare(0x20000) == 0                       # CLONE_NEWNS
assert libc.mount(b"none", b"/", None, ctypes.c_ulong(0x44000), None) == 0 # MS_REC | MS_PRIVATE
assert libc.mount(b"none", root.encode(), b"tmpfs", ctypes.c_ulong(0), None) == 0
def in_child(fn):
    child = os.fork()
    if child == 0:
        fn()
        os._exit(0)
    os.waitpid(child, 0)
def map_users(pid, uid):
    ns = "/proc/%d/ns/user"
    while os.readlink(ns % pid) == os.readlink(ns % os.getpid()): time.sleep(0.001)
    with open("/proc/%d/uid_map" % pid, "w") as f: f.write("0 %d 1" % uid)
def start(flags, other_root, uid, status):
    if flags & 0x10000000:                              # CLONE_NEWUSER
        self, mapper = os.getpid(), os.fork()
        if mapper == 0:
            map_users(self, uid)
            os._exit(0)
        assert libc.unshare(0x10000000) == 0
        os.waitpid(mapper, 0)
        uid = 0
    assert libc.unshare(flags & 0x20000000) == 0        # CLONE_NEWPID
    def init():
        if other_root: os.chroot(root)
        os.setuid(uid)
        in_child(lambda: os._exit(status))
    in_child(init)
for i, arg in enumerate(sys.argv[2:]):
    flags, other_root, uid = arg.split()
    in_child(lambda: start(int(flags), other_root == "true", int(uid), 100 + i))
`, args...)

	for i, tt := range tests {
		exit := await(t, c, tt.name, func(evt *event.Event) bool {
			return evt.Type == event.Exit && slices.Contains(evt.PS.Args, dir) &&
				evt.Params.GetInt64ByName(params.ExitStatus) == int64(100+i)<<8
		})
		if tt.name == "service that can't see the others" && !kernel.InInitialPIDNamespace() {
			continue // the root directory of the test is not the one of the host
		}
		assert.Equal(t, uint32(tt.uid), exit.PS.Credentials.RealUID, tt.name)
		assert.Equal(t, tt.want, exit.PS.Username, tt.name)
	}
}

// The process state has the capabilities from before the change.
func testCapabilities(t *testing.T, _ *Probe, c *eventCollector) {
	pid := runPython(t, `
import struct
def capset(effective, permitted, inheritable, version=0x20080522):
    sets = effective, permitted, inheritable
    halves = [s & 0xffffffff for s in sets] + [s >> 32 for s in sets]
    return libc.syscall(126, struct.pack("Ii", version, 0), struct.pack("6I", *halves))
CHOWN, NET_RAW, BPF = 1, 1 << 13, 1 << 39
assert capset(NET_RAW, NET_RAW | BPF, BPF) == 0
assert capset(BPF, BPF | CHOWN, 0) < 0               # it has been given up
assert capset(CHOWN | BPF, CHOWN | BPF, 0, 0x19980330) < 0 # half as many in this version
`)
	var got []string
	for i, evt := range eventsOf(t, c, pid, event.Capset) {
		got = append(got, describe(evt, params.CapEffective, params.CapPermitted, params.CapInheritable, params.Retval, params.SyscallID, params.Caps))
		if former := evt.PS.Credentials.CapEffective; i == 0 {
			assert.NotZero(t, former&(1<<unix.CAP_CHOWN), former)
		} else {
			assert.Equal(t, pstypes.CapSet(1<<unix.CAP_NET_RAW), former)
		}
	}
	assert.Equal(t, []string{
		"capset CAP_NET_RAW CAP_NET_RAW|CAP_BPF CAP_BPF 0 126 0x2000",
		"capset CAP_BPF CAP_CHOWN|CAP_BPF 0 -1 126 0x2000",
		"capset CAP_CHOWN CAP_CHOWN 0 -1 126 0x2000",
	}, got)
}

func testSeccompAndKeyctl(t *testing.T, _ *Probe, c *eventCollector) {
	pid := runPython(t, `
import struct
ALLOW = 0x7fff0000
syscall(317, 2, 0, struct.pack("I", ALLOW))          # SECCOMP_GET_ACTION_AVAIL
syscall(317, 1, 2, 0)                                # SECCOMP_SET_MODE_FILTER
program = ctypes.create_string_buffer(struct.pack("HBBI", 6, 0, 0, ALLOW))
syscall(317, 1, 2, struct.pack("HxxxxxxQ", 1, ctypes.addressof(program)))
syscall(250, 5, 1, 2, 3, 4)                          # keyctl(KEYCTL_SETPERM)
syscall(250, 1000)
`)
	var got []string
	for _, evt := range eventsOf(t, c, pid, event.Seccomp) {
		got = append(got, describe(evt, params.SeccompOperation, params.SeccompFlags, params.Retval, params.SyscallID))
	}
	assert.Equal(t, []string{
		"seccomp SECCOMP_GET_ACTION_AVAIL 0 317",
		"seccomp SECCOMP_SET_MODE_FILTER SECCOMP_FILTER_FLAG_LOG -14 317",
		"seccomp SECCOMP_SET_MODE_FILTER SECCOMP_FILTER_FLAG_LOG 0 317",
	}, got)

	// the kernel may be built without the keys
	keyctl := eventsOf(t, c, pid, event.Keyctl)
	require.Len(t, keyctl, 2)
	assert.Equal(t, "keyctl KEYCTL_SETPERM 1 2 3 4 250", describe(keyctl[0], params.KeyctlOperation,
		params.KeyctlArg2, params.KeyctlArg3, params.KeyctlArg4, params.KeyctlArg5, params.SyscallID))
	assert.Equal(t, "keyctl 1000", describe(keyctl[1], params.KeyctlOperation))
}

// The descriptors mean nothing to anybody else, so the event tells what is behind them.
func testBPFObjects(t *testing.T, _ *Probe, c *eventCollector) {
	pid := runPython(t, `
import struct
def bpf(cmd, format, *values):
    attr = struct.pack(format, *values)
    return syscall(321, cmd, attr, len(attr), 0, 0)
def load(name, code):
    code, license = ctypes.create_string_buffer(code), ctypes.create_string_buffer(b"GPL")
    return bpf(5, "IIQQIIQII16s", 17, 2, ctypes.addressof(code), ctypes.addressof(license), 0, 0, 0, 0, 0, name)
buf = ctypes.create_string_buffer(b"task_newtask", 256)
address = ctypes.addressof(buf)
leave, zero = bytes.fromhex("9500000000000000"), bytes.fromhex("b700000000000000")

array = bpf(0, "7I16s", 2, 4, 4, 1, 0, 0, 0, b"test_map") # BPF_MAP_CREATE
bpf(0, "7I16s", 2, 4, 4, 0, 0, 0, 0, b"no_entries")
program = load(b"test_prog", zero + leave)           # BPF_PROG_LOAD
load(b"no_result", leave + leave)
link = bpf(17, "QIxxxx", address, program)           # BPF_RAW_TRACEPOINT_OPEN
bpf(35, "III", program, array, 0)                    # BPF_PROG_BIND_MAP
bpf(34, "I", link)                                   # BPF_LINK_DETACH
bpf(2, "IxxxxQQQ", array, address + 64, address, 0)  # BPF_MAP_UPDATE_ELEM
bpf(1, "IxxxxQQQ", 1000, address, address, 0)        # BPF_MAP_LOOKUP_ELEM
bpf(1, "IxxxxQQQ", 0, address, address, 0)
bpf(15, "IIQ", array, 80, address)                   # BPF_OBJ_GET_INFO_BY_FD
bpf(0x10000 | 6, "QII", address, array, 0)           # BPF_OBJ_PIN with BPF_COMMON_ATTRS
bpf(11, "III", 0, 0, 0)                              # BPF_PROG_GET_NEXT_ID
bpf(-1, "I", 0)
`)
	var got []string
	for _, evt := range eventsOf(t, c, pid, event.BPF) {
		s := describe(evt, params.BPFCmd, params.BPFProgType, params.BPFProgName, params.BPFMapType, params.BPFMapName)
		if evt.Params.GetInt64ByName(params.Retval) < 0 {
			s += " failed"
		}
		got = append(got, s)
	}
	assert.Equal(t, []string{
		"bpf BPF_MAP_CREATE BPF_MAP_TYPE_ARRAY test_map",
		"bpf BPF_MAP_CREATE BPF_MAP_TYPE_ARRAY no_entries failed",
		"bpf BPF_PROG_LOAD BPF_PROG_TYPE_RAW_TRACEPOINT test_prog",
		"bpf BPF_PROG_LOAD BPF_PROG_TYPE_RAW_TRACEPOINT no_result failed",
		"bpf BPF_RAW_TRACEPOINT_OPEN BPF_PROG_TYPE_RAW_TRACEPOINT test_prog",
		"bpf BPF_PROG_BIND_MAP BPF_PROG_TYPE_RAW_TRACEPOINT test_prog BPF_MAP_TYPE_ARRAY test_map",
		"bpf BPF_LINK_DETACH BPF_PROG_TYPE_RAW_TRACEPOINT test_prog failed",
		"bpf BPF_MAP_UPDATE_ELEM BPF_MAP_TYPE_ARRAY test_map",
		"bpf BPF_MAP_LOOKUP_ELEM failed",
		"bpf BPF_MAP_LOOKUP_ELEM failed",
		"bpf BPF_OBJ_GET_INFO_BY_FD BPF_MAP_TYPE_ARRAY test_map",
		"bpf BPF_OBJ_PIN BPF_MAP_TYPE_ARRAY test_map failed",
		"bpf BPF_PROG_GET_NEXT_ID",
		"bpf 4294901759 failed",
	}, got)
}

var moduleParams = []string{
	params.ModuleName, params.ModuleParams, params.FilePath, params.ModuleFlags, params.Retval, params.SyscallID,
}

func testRejectedKernelModules(t *testing.T, _ *Probe, c *eventCollector) {
	path := filepath.Join(t.TempDir(), "bogus.ko")
	require.NoError(t, os.WriteFile(path, []byte("bogus"), 0o600))
	pid := runPython(t, `
f = os.open(sys.argv[1], os.O_RDONLY)
libc.syscall(313, f, b"a=1", 2)
libc.syscall(175, b"bogus", 5, b"b=2")
libc.syscall(313, 9999, b"", 0)
libc.syscall(176, b"bogus", os.O_NONBLOCK | os.O_TRUNC)
`, path)
	events := eventsOf(t, c, pid, event.InitModule)
	require.Len(t, events, 3)
	// the error depends on the privileges
	assert.Regexp(t, `^init_module a=1 `+path+` MODULE_INIT_IGNORE_VERMAGIC -\d+ 313$`, describe(events[0], moduleParams...))
	assert.Regexp(t, `^init_module b=2 -\d+ 175$`, describe(events[1], moduleParams...))
	assert.Regexp(t, `^init_module -\d+ 313$`, describe(events[2], moduleParams...))

	removals := eventsOf(t, c, pid, event.DeleteModule)
	require.Len(t, removals, 1)
	assert.Regexp(t, `^delete_module bogus O_TRUNC\|O_NONBLOCK -\d+ 176$`, describe(removals[0], moduleParams...))
}

// The module creates no network interfaces unless it is told to.
func testLoadedKernelModule(t *testing.T, _ *Probe, c *eventCollector) {
	path := "/lib/modules/" + kernel.Host().Release + "/kernel/drivers/net/dummy.ko"
	if _, err := os.Stat(path); err != nil {
		t.Skip("requires the dummy module")
	}
	if _, err := os.Stat("/sys/module/dummy"); err == nil {
		t.Skip("the dummy module is in use")
	}
	path, err := filepath.EvalSymlinks(path)
	require.NoError(t, err)

	pid := runPython(t, `
f = os.open(sys.argv[1], os.O_RDONLY)
assert libc.syscall(313, f, b"numdummies=0", 0) == 0
assert libc.syscall(176, b"dummy", os.O_NONBLOCK) == 0
image = open(sys.argv[1], "rb").read()
assert libc.syscall(175, image, ctypes.c_ulong(len(image)), b"numdummies=0") == 0
assert libc.syscall(176, b"dummy", os.O_NONBLOCK) == 0
`, path)
	events := eventsOf(t, c, pid, event.InitModule)
	require.Len(t, events, 2)
	assert.Equal(t, "init_module dummy numdummies=0 "+path+" 0 313", describe(events[0], moduleParams...))
	assert.Equal(t, "init_module dummy numdummies=0 0 175", describe(events[1], moduleParams...))

	removals := eventsOf(t, c, pid, event.DeleteModule)
	require.Len(t, removals, 2)
	for _, evt := range removals {
		assert.Equal(t, "delete_module dummy O_NONBLOCK 0 176", describe(evt, moduleParams...))
	}
}

// With vfork, the parent is suspended until the child executes a program, so the
// syscall of the parent returns last.
func testVfork(t *testing.T, _ *Probe, c *eventCollector) {
	parent := runPython(t, `
import subprocess
subprocess.run(["true", "vforked"])
`)
	execve := await(t, c, "execve", executed("true vforked"))
	clone := await(t, c, "clone", of(event.Clone, pidOf(execve)))
	assert.Less(t, clone.Num, execve.Num)
	require.NotNil(t, execve.PS.Parent)
	assert.Equal(t, await(t, c, "exit of the parent", of(event.Exit, parent)).PID, execve.PS.Parent.PID)
	assert.Contains(t, clone.PS.Exe, "python")
	assert.NotEmpty(t, clone.GetParamAsString(params.CloneFlags))
}

// The daemon outlives the process that created it, which must stay its parent.
func testDoubleFork(t *testing.T, _ *Probe, c *eventCollector) {
	runPython(t, `
if os.fork() == 0:
    if os.fork() == 0:
        time.sleep(0.5)
        os.execvp("true", ["true", "daemon"])
    os._exit(0)
os.wait()
`)
	execve := await(t, c, "daemon", executed("true daemon"))
	clone := await(t, c, "clone", of(event.Clone, pidOf(execve)))
	origin := clone.Params.GetUint32ByName(params.ProcessParentID)
	assert.NotEqual(t, origin, execve.Params.GetUint32ByName(params.ProcessParentID), "the child has been handed over")
	assert.Equal(t, origin, execve.PS.Ppid)
	require.NotNil(t, execve.PS.Parent)
	assert.Equal(t, origin, execve.PS.Parent.PID)
}

// The kernel turns the thread into the main thread of the process.
func testExecFromThread(t *testing.T, p *Probe, c *eventCollector) {
	cmd := python(t, `
threading.Thread(target=lambda: time.sleep(60), daemon=True).start()
threading.Thread(target=lambda: os.execvp("sleep", ["sleep", "61"])).start()
time.sleep(60)
`)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pid := cmd.Process.Pid

	execve := await(t, c, "execve", executed("sleep 61"))
	assert.Equal(t, pid, pidOf(execve))
	assert.Equal(t, execve.PID, execve.Tid)
	proc := find(t, p, pid)
	assert.Equal(t, "sleep", proc.Name)
	assert.Zero(t, proc.Threads.Len())
	for _, e := range c.all() {
		assert.False(t, pidOf(e) == pid && e.Type == event.Exit, "the process is still running")
	}
}

// The thread brings its process back to a single main thread that had already exited.
func testExecAfterMainThreadExit(t *testing.T, p *Probe, c *eventCollector) {
	cmd, resume := startPython(t, `
def work():
    sys.stdin.read()
    os.execvp("sleep", ["sleep", "62"])
threading.Thread(target=work).start()
libc.syscall(60, 0)
`)
	pid := cmd.Process.Pid
	awaitMainThreadExit(t, pid)
	resume()

	clone := await(t, c, "clone", of(event.Clone, pid))
	execve := await(t, c, "execve", executed("sleep 62"))
	assert.Equal(t, pid, pidOf(execve))
	assert.Equal(t, clone.PS.StartBootTime, execve.PS.StartBootTime)
	assert.Equal(t, clone.PS.Ppid, execve.PS.Ppid)
	require.NotNil(t, execve.PS.Parent)
	proc := find(t, p, pid)
	assert.Equal(t, execve.PS.ExecID, proc.ExecID)
	assert.Zero(t, proc.Threads.Len())
	for _, e := range c.all() {
		assert.False(t, pidOf(e) == pid && e.Type == event.Exit, "the process is still running")
	}
}

// A process can have the kernel make its child a sibling. The child looks like it was
// created by somebody else, which must not deceive the probe.
func testCloneParent(t *testing.T, _ *Probe, c *eventCollector) {
	cmd := exec.Command("true", "sibling")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_PARENT}
	require.NoError(t, cmd.Start())
	_ = cmd.Wait() // it isn't our child

	execve := await(t, c, "execve", executed("true sibling"))
	clone := await(t, c, "clone", of(event.Clone, pidOf(execve)))
	assert.Contains(t, clone.GetParamAsString(params.CloneFlags), "CLONE_PARENT")
	require.NotNil(t, execve.PS.Parent)
	assert.Equal(t, kernel.SensorPID(), execve.PS.Parent.PID)
	assert.Equal(t, execve.PS.Parent.PID, execve.PS.Ppid)
	assert.NotEqual(t, execve.PS.Ppid, execve.Params.GetPpid(), "the kernel is of another opinion")
}

// The kernel lets privileged processes pick the PID, which makes it easy to reuse one.
func testReusedPID(t *testing.T, p *Probe, c *eventCollector) {
	var out strings.Builder
	cmd := python(t, `
def clone_into(pid):
    tid = (ctypes.c_int * 1)(pid)
    SIGCHLD = 17
    args = (ctypes.c_uint64 * 10)(0, 0, 0, 0, SIGCHLD, 0, 0, 0, ctypes.addressof(tid), 1)
    return libc.syscall(435, args, ctypes.sizeof(args))
pid = os.fork()
if pid == 0: os._exit(9)
os.waitpid(pid, 0)
for n in range(1, 4):
    child = clone_into(pid)
    if child == 0: os.execvp("sh", ["sh", "-c", "exit %d" % n])
    assert child == pid, ctypes.get_errno()
    os.waitpid(pid, 0)
print(pid)
`)
	cmd.Stdout = &out
	require.NoError(t, cmd.Run())
	pid, err := strconv.Atoi(strings.TrimSpace(out.String()))
	require.NoError(t, err)

	last := await(t, c, "the last exit", func(e *event.Event) bool {
		return pidOf(e) == pid && e.Type == event.Exit && e.PS.Cmdline == "sh -c exit 3"
	})
	starts := make(map[uint64]struct{})
	var exits []string
	for _, e := range c.all() {
		if pidOf(e) == pid && e.Type == event.Exit {
			starts[e.PS.StartBootTime] = struct{}{}
			exits = append(exits, fmt.Sprintf("%d %s", e.Params.GetInt64ByName(params.Retval)>>8, e.PS.Cmdline))
		}
	}
	assert.Len(t, starts, 4)
	require.Len(t, exits, 4)
	assert.Contains(t, exits[0], "9 ")
	assert.Equal(t, []string{"1 sh -c exit 1", "2 sh -c exit 2", "3 sh -c exit 3"}, exits[1:])
	_, ok := p.psnap.Find(last.PID)
	assert.False(t, ok)
}

// Threads share the working directory, unless they ask for one of their own.
func testWorkingDirectoryOfThread(t *testing.T, _ *Probe, c *eventCollector) {
	pid := runPython(t, `
CLONE_FS = 0x200
def shared():
    os.chdir("/tmp")
def unshared():
    assert libc.unshare(CLONE_FS) == 0
    os.chdir("/proc")
for work in (shared, unshared):
    t = threading.Thread(target=work); t.start(); t.join()
    os.close(os.open("/etc/hostname", os.O_RDONLY))
os.chdir("/etc")
os.close(os.open("/etc/hostname", os.O_RDONLY))
`)
	var cwds []string
	for _, e := range eventsOf(t, c, pid, event.Openat) {
		if e.GetParamAsString(params.FilePath) == "/etc/hostname" {
			cwds = append(cwds, e.PS.Cwd)
		}
	}
	assert.Equal(t, []string{"/tmp", "/tmp", "/etc"}, cwds)
}

// The working directory can change without anybody asking for another one.
func testWorkingDirectoryInMountNamespace(t *testing.T, _ *Probe, c *eventCollector) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	pid := runPython(t, `
def unshare():
    assert libc.unshare(0x20000) == 0                                          # CLONE_NEWNS
    assert libc.mount(None, b"/", None, ctypes.c_ulong(0x44000), None) == 0    # MS_REC | MS_PRIVATE
def check(want):
    assert os.getcwd() == want, os.getcwd()
    os.kill(os.getpid(), 0)

namespace = os.open("/proc/self/ns/mnt", os.O_RDONLY)
os.chdir("/etc")
unshare(); check("/etc")
assert syscall(308, namespace, 0) == 0; check("/")                             # setns

unshare()
assert libc.mount(b"none", sys.argv[1].encode(), b"tmpfs", ctypes.c_ulong(0), None) == 0
os.chdir(sys.argv[1])
os.mkdir("old"); os.mkdir("dir")
os.chdir("dir"); check(sys.argv[1] + "/dir")
assert syscall(155, b"..", b"../old") == 0; check("/dir")                      # pivot_root
`, dir)

	var cwds []string
	for _, e := range eventsOf(t, c, pid, event.Kill) {
		cwds = append(cwds, e.PS.Cwd)
	}
	assert.Equal(t, []string{"/etc", "/", dir + "/dir", "/dir"}, cwds)
}

// A server may have a thread act on behalf of a client, which leaves the other threads
// alone. It takes the C library to change them all.
func testCredentialsOfThread(t *testing.T, p *Probe, c *eventCollector) {
	daemon, err := user.LookupId("1")
	require.NoError(t, err)
	cmd, resume := startPython(t, `
def mark(): os.close(os.open("/etc/hostname", os.O_RDONLY))
def impersonate():
    syscall(117, 1, 1, 0)                # setresuid
    mark(); done.set(); back.wait()
    syscall(117, 0, 0, 0)
    mark()
done, back = threading.Event(), threading.Event()
worker = threading.Thread(target=impersonate); worker.start()
done.wait(); mark()
sys.stdin.read()
back.set(); worker.join()

changed = threading.Event()
worker = threading.Thread(target=lambda: (changed.wait(), mark())); worker.start()
os.setuid(1)
mark()
changed.set(); worker.join()
`)
	pid := cmd.Process.Pid
	setuid := await(t, c, "setuid", of(event.Setuid, pid))
	running, err := p.scan()
	require.NoError(t, err)
	scanned := ps.NewSnapshotter()
	scanned.Merge(running)
	for _, psnap := range []ps.Snapshotter{p.psnap, scanned} {
		proc, ok := psnap.Find(setuid.PID)
		require.True(t, ok)
		assert.Zero(t, proc.Credentials.EffectiveUID)
		assert.Equal(t, uint32(1), proc.ThreadCredentials(setuid.Tid).EffectiveUID)
	}

	resume()
	require.NoError(t, cmd.Wait())
	var got []string
	for _, evt := range eventsOf(t, c, pid, event.Setuid, event.Openat) {
		if evt.Type == event.Openat && evt.GetParamAsString(params.FilePath) != "/etc/hostname" {
			continue
		}
		thread := "worker"
		if evt.Tid == evt.PID {
			thread = "main"
		}
		creds := evt.PS.Credentials
		got = append(got, fmt.Sprintf("%s %s %s:%d privileged=%t", thread, evt.Type, evt.PS.Username, creds.EffectiveUID, creds.CapEffective != 0))
	}
	assert.Equal(t, []string{
		"worker setuid root:0 privileged=true",
		"worker openat " + daemon.Username + ":1 privileged=false",
		"main openat root:0 privileged=true",
		"worker setuid " + daemon.Username + ":1 privileged=false",
		"worker openat root:0 privileged=true",
		"worker setuid root:0 privileged=true",
		"main setuid root:0 privileged=true",
		"main openat " + daemon.Username + ":1 privileged=false",
		"worker openat " + daemon.Username + ":1 privileged=false",
	}, got)
}

// A process lives for as long as any of its threads does.
func testMainThreadExitsFirst(t *testing.T, p *Probe, c *eventCollector) {
	cmd, resume := startPython(t, `
def work():
    sys.stdin.read()
    os.close(os.open("/etc/hostname", os.O_RDONLY))
    libc.syscall(231, 5)
threading.Thread(target=time.sleep, args=(60,)).start()
threading.Thread(target=work).start()
libc.syscall(60, 0)
`)
	pid := cmd.Process.Pid
	await(t, c, "execution", of(event.Execve, pid))
	awaitMainThreadExit(t, pid)

	// the program is gone from the main thread, but the scan still finds it
	proc := scanFor(t, p, pid)
	assert.Contains(t, proc.Exe, "python")
	assert.Contains(t, find(t, p, pid).Exe, "python")
	threads, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	require.NoError(t, err)
	tid, err := strconv.Atoi(threads[len(threads)-1].Name())
	require.NoError(t, err)
	assert.Equal(t, executableFilesOf(t, pid, tid), mapsOf(scan(t, p)[proc.PID]))

	resume()
	_ = cmd.Wait()
	exit := await(t, c, "exit", of(event.Exit, pid))
	assert.Equal(t, int64(5<<8), exit.Params.GetInt64ByName(params.ExitStatus))
	open := await(t, c, "openat", func(e *event.Event) bool {
		return pidOf(e) == pid && e.Type == event.Openat && e.GetParamAsString(params.FilePath) == "/etc/hostname"
	})
	assert.Less(t, open.Num, exit.Num)
}

// The workers of io_uring never run code of the process, but they belong to its threads
// and may be the last to go.
func testWorkerExitsLast(t *testing.T, _ *Probe, c *eventCollector) {
	if v, _ := os.ReadFile("/proc/sys/kernel/io_uring_disabled"); strings.TrimSpace(string(v)) == "2" {
		t.Skip("requires io_uring")
	}
	cmd, _ := startPython(t, `
params = (ctypes.c_uint * 30)(0, 0, 2)  # struct io_uring_params with IORING_SETUP_SQPOLL
assert syscall(425, 8, params) >= 0
libc.syscall(60, 0)
`)
	pid := cmd.Process.Pid
	awaitMainThreadExit(t, pid)
	threads, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	require.NoError(t, err)
	require.Len(t, threads, 2, "the worker is supposed to outlive the main thread")

	require.NoError(t, cmd.Process.Kill())
	_ = cmd.Wait()
	exits := eventsOf(t, c, pid, event.Exit)
	require.Len(t, exits, 1)
	assert.Equal(t, int64(unix.SIGKILL), exits[0].Params.GetInt64ByName(params.ExitStatus))
}

// program32 assembles a static 32-bit program that makes one syscall after the
// other. It spares the tests a compiler with support for 32-bit programs.
type program32 struct {
	code, data []byte
}

const (
	base32     = 0x08048000
	codeOff32  = 52 + 2*32 // ELF header and the program headers
	dataOff32  = 0x800
	imageLen32 = 0x1000
)

// bytes places the data in the image and returns its address.
func (p *program32) bytes(b []byte) uint32 {
	addr := base32 + dataOff32 + uint32(len(p.data))
	p.data = append(p.data, b...)
	return addr
}

func (p *program32) str(s string) uint32 { return p.bytes(append([]byte(s), 0)) }

func (p *program32) words(words ...uint32) uint32 {
	var b []byte
	for _, w := range words {
		b = binary.LittleEndian.AppendUint32(b, w)
	}
	return p.bytes(b)
}

func (p *program32) syscall(nr uint32, args ...uint32) {
	// mov eax, ebx, ecx, edx, esi, edi and ebp
	for i, v := range append([]uint32{nr}, args...) {
		p.code = append(p.code, []byte{0xb8, 0xbb, 0xb9, 0xba, 0xbe, 0xbf, 0xbd}[i])
		p.code = binary.LittleEndian.AppendUint32(p.code, v)
	}
	p.code = append(p.code, 0xcd, 0x80) // int 0x80
}

func (p *program32) elf() []byte {
	le := binary.LittleEndian
	b := append([]byte{0x7f, 'E', 'L', 'F', 1, 1, 1}, make([]byte, 9)...)
	b = le.AppendUint16(b, 2) // ET_EXEC
	b = le.AppendUint16(b, 3) // EM_386
	for _, v := range []uint32{1, base32 + codeOff32, 52, 0, 0} {
		b = le.AppendUint32(b, v)
	}
	for _, v := range []uint16{52, 32, 2, 0, 0, 0} {
		b = le.AppendUint16(b, v)
	}
	// PT_LOAD of the whole file with all permissions, and again without the one to write
	for i, flags := range []uint32{7, 5} {
		addr := base32 + 0x10000*uint32(i)
		for _, v := range []uint32{1, 0, addr, addr, imageLen32, imageLen32, flags, 0x1000} {
			b = le.AppendUint32(b, v)
		}
	}
	b = append(b, make([]byte, imageLen32-len(b))...)
	copy(b[codeOff32:dataOff32], p.code)
	copy(b[dataOff32:], p.data)
	return b
}

// The 32-bit syscalls have numbers, registers and structures of their own.
func test32BitProgram(t *testing.T, _ *Probe, c *eventCollector) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	const (
		atFDCWD  = 0xffffff9c
		loopback = 0x0100007f
	)
	type (
		args = []uint32
		want = map[string]string
	)
	var p program32
	addr := p.words(syscall.AF_INET|1<<24, loopback, 0, 0) // port 1

	// The program makes the calls one after the other. The events refer to them by
	// the numbers of the 64-bit table.
	calls := []struct {
		nr   uint32
		args args
		typ  event.Type // unset if there is no event
		id   string
		want want
	}{
		// open
		{5, args{p.str("/etc/passwd"), 0}, event.Openat, "2", want{params.FilePath: "/etc/passwd", params.FD: "3"}},
		// openat, rename and unlink
		{295, args{atFDCWD, p.str("a"), 0o101, 0o600}, event.Openat, "257", want{params.FilePath: dir + "/a", params.FileFlags: "O_WRONLY|O_CREAT", params.FileMode: "0600"}},
		{38, args{p.str("a"), p.str("b")}, event.Rename, "82", want{params.FilePath: dir + "/a", params.FileNewPath: dir + "/b", params.Retval: "0"}},
		{10, args{p.str("b")}, event.Unlink, "87", want{params.FilePath: dir + "/b", params.Retval: "0"}},
		// mkdir, symlink, symlinkat, rmdir, mkdirat and unlinkat
		{39, args{p.str("d"), 0o700}, event.Mkdir, "83", want{params.FilePath: dir + "/d", params.FileMode: "0700", params.Retval: "0"}},
		{83, args{p.str("d"), p.str("l")}, event.Symlink, "88", want{params.FilePath: dir + "/l", params.LinkTarget: dir + "/d", params.Retval: "0"}},
		{304, args{p.str("/x"), atFDCWD, p.str("l")}, event.Symlink, "266", want{params.FilePath: dir + "/l", params.LinkTarget: "/x", params.Retval: "-17"}},
		{40, args{p.str("d")}, event.Rmdir, "84", want{params.FilePath: dir + "/d", params.Retval: "0"}},
		{296, args{atFDCWD, p.str("d"), 0o711}, event.Mkdir, "258", want{params.FilePath: dir + "/d", params.FileMode: "0711", params.Retval: "0"}},
		{301, args{atFDCWD, p.str("d"), 0x200}, event.Rmdir, "263", want{params.FilePath: dir + "/d", params.Retval: "0"}},
		// mmap, and mmap2 whose offset is a page number
		{90, args{p.words(0, 4096, 1, 2, 3, 0)}, event.Mmap, "9", want{params.FilePath: "/etc/passwd", params.MemRegionSize: "4096", params.MmapOffset: "0"}},
		{192, args{0, 4096, 1, 2, 3, 1}, event.Mmap, "9", want{params.FilePath: "/etc/passwd", params.MemProtect: "PROT_READ", params.MmapFlags: "MAP_PRIVATE", params.MmapOffset: "4096"}},
		// mmap2, mremap and munmap of executable memory
		{192, args{0x10000000, 8192, 5, 0x12, 3, 0}, event.Mmap, "9", want{params.FilePath: "/etc/passwd", params.MemProtect: "PROT_READ|PROT_EXEC", params.MemBaseAddress: "10000000"}},
		{163, args{0x10000000, 8192, 8192, 3, 0x20000000}, 0, "", nil},
		{91, args{0x20001000, 4096}, event.Munmap, "11", want{params.MemBaseAddress: "20001000", params.Retval: "0"}},
		// socketcall with SYS_SOCKET and SYS_CONNECT, and connect
		{102, args{1, p.words(syscall.AF_INET, 1, 0)}, 0, "", nil},
		{102, args{3, p.words(5, addr, 16)}, event.Connect, "42", want{params.NetDIP: "127.0.0.1", params.NetDport: "1", params.FD: "5", params.Retval: "-111"}},
		{362, args{5, addr, 16}, event.Connect, "42", want{params.NetDIP: "127.0.0.1", params.NetDport: "1", params.FD: "5", params.Retval: "-111"}},
		// dup, dup2, dup3, fcntl and fcntl64
		{41, args{3}, event.Dup, "32", want{params.FilePath: "/etc/passwd", params.FD: "3", params.NewFD: "6"}},
		{63, args{3, 20}, event.Dup, "33", want{params.FilePath: "/etc/passwd", params.NewFD: "20"}},
		{330, args{3, 21, 0x80000}, event.Dup, "292", want{params.FilePath: "/etc/passwd", params.NewFD: "21", params.FileFlags: "O_CLOEXEC"}},
		{55, args{3, 0, 22}, event.Dup, "72", want{params.FilePath: "/etc/passwd", params.NewFD: "22"}},
		{221, args{3, 1030, 23}, event.Dup, "72", want{params.FilePath: "/etc/passwd", params.NewFD: "23", params.FileFlags: "O_CLOEXEC"}},
		// memfd_create
		{356, args{p.str("m"), 1}, event.MemfdCreate, "319", want{params.MemfdName: "m", params.MemfdFlags: "MFD_CLOEXEC"}},
		// mount and move_mount
		{21, args{p.str("src"), p.str("nope"), p.str("tmpfs"), 1, 0}, event.Mount, "165", want{params.MountSource: "src", params.MountTarget: dir + "/nope", params.MountType: "tmpfs", params.MountFlags: "MS_RDONLY", params.Retval: "-2"}},
		{429, args{atFDCWD, p.str("nope"), atFDCWD, p.str("l"), 0}, event.Mount, "429", want{params.MountSource: dir + "/nope", params.MountTarget: dir + "/l", params.Retval: "-2"}},
		// init_module and finit_module
		{128, args{p.str("bogus"), 5, p.str("a=1")}, event.InitModule, "175", want{params.ModuleParams: "a=1", params.FilePath: ""}},
		{350, args{3, p.str("a=1"), 2}, event.InitModule, "313", want{params.ModuleParams: "a=1", params.FilePath: "/etc/passwd", params.ModuleFlags: "MODULE_INIT_IGNORE_VERMAGIC"}},
		// prctl, kill, execve, process_vm_readv and ptrace
		{172, args{4, 1}, event.Prctl, "157", want{params.PrctlOption: "PR_SET_DUMPABLE", params.PrctlArg2: "1"}},
		{37, args{0xffc00000, 15}, event.Kill, "62", want{params.TargetProcessID: "-4194304", params.Signal: "SIGTERM", params.Retval: "-3"}},
		{11, args{p.str("/nope"), p.words(p.str("nope"), p.str("-x"), 0), 0}, event.Execve, "59", want{params.Exe: "/nope", params.Cmdline: "nope -x", params.Retval: "-2"}},
		{347, args{0x400000, 0, 0, p.words(0x1234, 5), 1}, event.ProcessVMRead, "310", want{params.TargetProcessID: "4194304", params.MemBaseAddress: "1234", params.MemRegionSize: "5"}},
		{26, args{16, 0x400000}, event.Ptrace, "101", want{params.PtraceRequest: "PTRACE_ATTACH", params.TargetProcessID: "4194304", params.Retval: "-3"}},
		// mkdir, chmod, fchmod, fchmodat and fchmodat2
		{39, args{p.str("e"), 0o700}, event.Mkdir, "83", want{params.FilePath: dir + "/e"}},
		{15, args{p.str("e"), 0o4711}, event.Chmod, "90", want{params.FilePath: dir + "/e", params.FileMode: "04711", params.Retval: "0"}},
		{94, args{99, 0o711}, event.Chmod, "91", want{params.FilePath: "", params.FileMode: "0711", params.Retval: "-9"}},
		{306, args{atFDCWD, p.str("e"), 0o700}, event.Chmod, "268", want{params.FilePath: dir + "/e", params.FileMode: "0700", params.Retval: "0"}},
		{452, args{atFDCWD, p.str("e"), 0o711, 0}, event.Chmod, "452", want{params.FilePath: dir + "/e", params.FileMode: "0711"}},
		// chown, lchown and fchown, first with 16 bits, and fchownat
		{182, args{p.str("e"), 1, 0xffff}, event.Chown, "92", want{params.FilePath: dir + "/e", params.FileUID: "1", params.FileGID: "-1", params.Retval: "0"}},
		{16, args{p.str("l"), 2, 3}, event.Chown, "94", want{params.FilePath: dir + "/l", params.FileUID: "2", params.FileGID: "3", params.Retval: "0"}},
		{95, args{99, 4, 5}, event.Chown, "93", want{params.FilePath: "", params.FileUID: "4", params.Retval: "-9"}},
		{212, args{p.str("e"), 100000, 0xffffffff}, event.Chown, "92", want{params.FilePath: dir + "/e", params.FileUID: "100000", params.FileGID: "-1", params.Retval: "0"}},
		{198, args{p.str("l"), 6, 7}, event.Chown, "94", want{params.FilePath: dir + "/l", params.FileUID: "6", params.FileGID: "7", params.Retval: "0"}},
		{207, args{99, 8, 9}, event.Chown, "93", want{params.FilePath: "", params.FileGID: "9", params.Retval: "-9"}},
		{298, args{atFDCWD, p.str("l"), 10, 11, 0x100}, event.Chown, "260", want{params.FilePath: dir + "/l", params.FileUID: "10", params.Retval: "0"}},
		// chroot, close_range, pipe and pipe2
		{61, args{p.str("nope")}, event.Chroot, "161", want{params.FilePath: dir + "/nope", params.Retval: "-2"}},
		{436, args{8, 19, 0}, 0, "", nil},
		{42, args{p.words(0, 0)}, event.Pipe, "22", want{params.ReadFD: "8", params.WriteFD: "9", params.Retval: "0"}},
		{331, args{p.words(0, 0), 0x80000}, event.Pipe, "293", want{params.ReadFD: "10", params.WriteFD: "11", params.FileFlags: "O_CLOEXEC"}},
		// socketcall with SYS_BIND, and bind
		{102, args{2, p.words(5, p.words(syscall.AF_INET|0x5000<<16, 0x010200c0, 0, 0), 16)}, event.Bind, "49", want{params.NetSIP: "192.0.2.1", params.NetSport: "80", params.FD: "5", params.Retval: "-99"}},
		{361, args{5, addr, 1}, event.Bind, "49", want{params.FD: "5", params.Retval: "-22"}},
		// munmap, mprotect and pkey_mprotect of the program itself
		{91, args{1, 4096}, event.Munmap, "11", want{params.MemBaseAddress: "1", params.MemRegionSize: "4096", params.Retval: "-22"}},
		{125, args{base32, imageLen32, 7}, event.Mprotect, "10", want{params.FilePath: dir + "/elf32", params.MemBaseAddress: "8048000", params.MemProtect: "PROT_READ|PROT_WRITE|PROT_EXEC", params.OldProtect: "PROT_READ|PROT_WRITE|PROT_EXEC", params.Retval: "0"}},
		{380, args{base32, imageLen32, 7, 0xffffffff}, event.Mprotect, "329", want{params.FilePath: dir + "/elf32", params.Retval: "0"}},
		// delete_module, keyctl, seccomp and bpf
		{129, args{p.str("nope"), 0x800}, event.DeleteModule, "176", want{params.ModuleName: "nope", params.ModuleFlags: "O_NONBLOCK"}},
		{288, args{5, 1, 2, 3, 4}, event.Keyctl, "250", want{params.KeyctlOperation: "KEYCTL_SETPERM", params.KeyctlArg2: "1", params.KeyctlArg5: "4"}},
		{354, args{1, 2, 0}, event.Seccomp, "317", want{params.SeccompOperation: "SECCOMP_SET_MODE_FILTER", params.SeccompFlags: "SECCOMP_FILTER_FLAG_LOG", params.Retval: "-14"}},
		{357, args{0, p.words(2, 4, 4, 1, 0, 0, 0, 0x0032336d), 32}, event.BPF, "321", want{params.BPFCmd: "BPF_MAP_CREATE", params.BPFMapType: "BPF_MAP_TYPE_ARRAY", params.BPFMapName: "m32", params.Retval: "12"}},
		// setgid, setregid and setresgid, first with 16 bits, and the same for the user
		{46, args{1}, event.Setgid, "106", want{params.NewGID: "1", params.NewEGID: "1", params.NewSGID: "1", params.Retval: "0"}},
		{214, args{100000}, event.Setgid, "106", want{params.NewGID: "100000", params.Retval: "0"}},
		{71, args{2, 0xffff}, event.Setgid, "114", want{params.NewGID: "2", params.NewEGID: "100000", params.Retval: "0"}},
		{204, args{3, 0xffffffff}, event.Setgid, "114", want{params.NewGID: "3", params.NewEGID: "100000", params.Retval: "0"}},
		{170, args{4, 5, 6}, event.Setgid, "119", want{params.NewGID: "4", params.NewEGID: "5", params.NewSGID: "6"}},
		{210, args{7, 8, 9}, event.Setgid, "119", want{params.NewGID: "7", params.NewEGID: "8", params.NewSGID: "9"}},
		{23, args{0}, event.Setuid, "105", want{params.NewUID: "0", params.Retval: "0"}},
		{213, args{0}, event.Setuid, "105", want{params.NewUID: "0", params.Retval: "0"}},
		{70, args{0, 0}, event.Setuid, "113", want{params.NewUID: "0", params.Retval: "0"}},
		{203, args{0, 0}, event.Setuid, "113", want{params.NewUID: "0", params.Retval: "0"}},
		{164, args{0, 0, 0}, event.Setuid, "117", want{params.NewUID: "0", params.Retval: "0"}},
		{208, args{0, 0, 1}, event.Setuid, "117", want{params.NewUID: "0", params.NewEUID: "0", params.NewSUID: "1", params.Retval: "0"}},
		// capset of another process, and setsid
		{185, args{p.words(0x20080522, 1), p.words(1, 3, 0, 1<<7, 1<<7, 0)}, event.Capset, "126", want{params.CapEffective: "CAP_CHOWN|CAP_BPF", params.CapPermitted: "CAP_CHOWN|CAP_DAC_OVERRIDE|CAP_BPF", params.CapInheritable: "0", params.Retval: "-1"}},
		{66, nil, event.Setsid, "112", nil},
		// chdir, open and setns
		{12, args{p.str("/proc")}, 0, "", nil},
		{5, args{p.str("/proc/self/ns/mnt"), 0}, event.Openat, "2", want{params.FD: "13"}},
		{346, args{13, 0}, 0, "", nil},
	}
	for _, c := range calls {
		p.syscall(c.nr, c.args...)
	}
	p.syscall(2)    // fork
	p.syscall(1, 7) // exit

	path := filepath.Join(dir, "elf32")
	writeProgram(t, path, p.elf())
	cmd := exec.Command(path, "arg")
	cmd.Dir = dir
	err = cmd.Run()
	var status *exec.ExitError
	if !errors.As(err, &status) || status.ExitCode() != 7 {
		t.Skipf("no support for 32-bit programs: %v", err)
	}
	pid := cmd.Process.Pid

	// the kernel rewrites the syscall number when a program of another
	// architecture is executed
	execve := await(t, c, "execve", of(event.Execve, pid))
	assert.Equal(t, path, execve.GetParamAsString(params.Exe))
	assert.Equal(t, path+" arg", execve.GetParamAsString(params.Cmdline))
	assert.Equal(t, "59", execve.GetParamAsString(params.SyscallID))
	assert.Equal(t, "60", await(t, c, "exit", of(event.Exit, pid)).GetParamAsString(params.SyscallID))

	var events []*event.Event
	for _, evt := range c.all() {
		if pidOf(evt) == pid && evt.Num > execve.Num && evt.Type != event.Exit {
			events = append(events, evt)
		}
	}
	last := events[len(events)-1]
	for _, c := range calls {
		if c.typ == event.Unknown {
			continue
		}
		require.NotEmptyf(t, events, "%s is missing", c.typ)
		evt := events[0]
		events = events[1:]
		require.Equal(t, c.typ, evt.Type)
		assert.Equal(t, c.id, evt.GetParamAsString(params.SyscallID), evt.Type)
		for name, want := range c.want {
			assert.Equal(t, want, evt.GetParamAsString(name), "%s %s", evt.Type, name)
		}
	}
	assert.Empty(t, events)

	fork := await(t, c, "fork", func(e *event.Event) bool {
		return e.Type == event.Clone && e.PS != nil && e.PS.Exe == path
	})
	assert.Equal(t, "57", fork.GetParamAsString(params.SyscallID))
	assert.Equal(t, execve.PID, fork.PS.Ppid)
	assert.Equal(t, "/", fork.PS.Cwd)
	assert.Equal(t, "/proc", last.PS.Cwd)
	// The program doesn't tell whether it needs an executable stack. The kernel makes all of
	// the memory it can read executable then, including the first two mappings.
	files := mapsOf(fork.PS)
	require.Len(t, files, 5)
	assert.Equal(t, "08048000-08049000 rwxp "+strings.TrimPrefix(path, "/"), files[0])
	assert.Equal(t, "08058000-08059000 r-xp "+strings.TrimPrefix(path, "/"), files[1])
	assert.Equal(t, "20000000-20001000 r-xp etc/passwd", files[2])
	assert.Contains(t, files[3], " r-xp etc/passwd")
	assert.Contains(t, files[4], " r-xp etc/passwd")
}

// A 64-bit program can make 32-bit syscalls too, which take their numbers from
// the other table. It is a way to deceive sensors that only look at the number.
func test32BitSyscallsOf64BitProgram(t *testing.T, _ *Probe, c *eventCollector) {
	path := filepath.Join(t.TempDir(), "victim")
	require.NoError(t, os.WriteFile(path, nil, 0o600))

	cmd := python(t, `
MAP_32BIT = 0x40
mem = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS | MAP_32BIT, prot=7)
addr = ctypes.addressof(ctypes.c_char.from_buffer(mem))
# call32(nr, ebx, ecx, edx)
mem.write(bytes.fromhex("53 89f8 89f3 4189ca 89d1 4489d2 cd80 5b c3"))
mem.seek(1024)
mem.write(sys.argv[1].encode() + bytes(1))
call32 = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint)(addr)
assert call32(5, addr + 1024, os.O_RDWR, 0) >= 0
assert call32(10, addr + 1024, 0, 0) == 0
`, path)
	if err := cmd.Run(); err != nil {
		t.Skipf("no support for 32-bit syscalls: %v", err)
	}

	for typ, nr := range map[event.Type]string{event.Openat: "2", event.Unlink: "87"} {
		evt := await(t, c, typ.String(), func(e *event.Event) bool {
			return pidOf(e) == cmd.Process.Pid && e.Type == typ && e.GetParamAsString(params.FilePath) == path
		})
		assert.Equal(t, nr, evt.GetParamAsString(params.SyscallID))
	}
}

func testLargeArguments(t *testing.T, _ *Probe, c *eventCollector) {
	big := strings.Repeat("x", 100_000)
	cmd := exec.Command("true", "first", big)
	require.NoError(t, cmd.Run())

	evt := await(t, c, "execve", of(event.Execve, cmd.Process.Pid))
	assert.Contains(t, evt.GetParamAsString(params.Truncated), "TRUNCATED")
	require.Len(t, evt.PS.Args, 3)
	assert.Equal(t, "first", evt.PS.Args[1])
	assert.Len(t, evt.PS.Args[2], 8192-len("true")-len("first")-2)
}

// The kernel drops the excluded events, apart from the ones the process state depends
// on. Nobody else gets to see those.
func TestProbeExcludedEvents(t *testing.T) {
	cfg := testConfig()
	excluded := []event.Type{event.Execve, event.Clone, event.Exit, event.Unlink}
	for _, typ := range excluded {
		cfg.EventSource.ExcludedEvents = append(cfg.EventSource.ExcludedEvents, typ.String())
	}
	cfg.EventSource.EnableDNSEvents = false
	cfg.EventSource.Init()
	p, c := startProbe(t, cfg)

	dir := t.TempDir()
	runPython(t, `
os.chdir("/usr")
dir = os.open(sys.argv[1], os.O_RDONLY)
os.close(os.open("file", os.O_CREAT, dir_fd=dir))
os.unlink("file", dir_fd=dir)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(2): query(s, "example.org", "127.0.53.81")
os.mkdir("last", dir_fd=dir)
os.rmdir("last", dir_fd=dir)
`, dir)

	rmdir := await(t, c, "rmdir", func(e *event.Event) bool {
		return e.Type == event.Rmdir && e.GetParamAsString(params.FilePath) == filepath.Join(dir, "last")
	})
	assert.Contains(t, rmdir.PS.Exe, "python")
	assert.Equal(t, "/usr", rmdir.PS.Cwd)
	for _, e := range c.all() {
		assert.NotContains(t, append(excluded, event.DNSLookup, event.Chdir, event.ExitThread), e.Type)
	}
	assert.Eventually(t, func() bool {
		_, ok := p.psnap.Find(rmdir.PID)
		return !ok
	}, eventTimeout, 20*time.Millisecond)
}

// The kernel only reports what the rules refer to, even if they are replaced while the
// probe is running. The exit of processes concerns the sequences too.
func TestProbeApplyRuleSet(t *testing.T) {
	p, c := startProbe(t, testConfig(), "evt.name in ('clone', 'mkdir')")
	dir := t.TempDir()
	observed := func() []event.Type {
		// a lookup is reported at once if the query is sent again
		pid := runPython(t, `
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(2): query(s, "example.org", "127.0.53.81")
os.mkdir(sys.argv[1] + "/dir")
os.rmdir(sys.argv[1] + "/dir")
`, dir)
		var types []event.Type
		for _, e := range eventsOf(t, c, pid) {
			types = append(types, e.Type)
		}
		return types
	}

	assert.Equal(t, []event.Type{event.Clone, event.Mkdir, event.Exit}, observed())
	applyRules(t, p, "evt.name in ('clone', 'execve', 'rmdir')", "evt.name = 'dns' and dns.name iendswith '.ORG'")
	want := []event.Type{event.Clone, event.Execve, event.DNSLookup, event.Rmdir, event.Exit}
	assert.Equal(t, want, observed())

	// there are no descriptors left for the approvers, so the rules stay as they are
	current := p.GetRuleSet()
	var limit unix.Rlimit
	require.NoError(t, unix.Getrlimit(unix.RLIMIT_NOFILE, &limit))
	require.NoError(t, unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 1, Max: limit.Max}))
	err := p.ApplyRuleSet(newRuleSet(t, "evt.name = 'mkdir'"))
	require.NoError(t, unix.Setrlimit(unix.RLIMIT_NOFILE, &limit))
	require.ErrorIs(t, err, unix.EMFILE)
	assert.Same(t, current, p.GetRuleSet())
	assert.Equal(t, want, observed())
}

// The process state only has the executable files in memory while a rule refers to them.
func TestProbeTracksMmapsOnDemand(t *testing.T) {
	const (
		clone     = "evt.name = 'clone'" // the helpers depend on it
		condition = "evt.name = 'mkdir' and foreach(ps._mmaps, $m, $m.path imatches '*/libc.so*' and $m.protection = 'RX')"
	)
	running := exec.Command("sleep", "60")
	require.NoError(t, running.Start())
	t.Cleanup(func() { _ = running.Process.Kill(); _ = running.Wait() })

	p, c := startProbe(t, testConfig(), clone, "evt.name = 'mkdir'")
	pid := scanFor(t, p, running.Process.Pid).PID
	awaitFiles := func(want []string) {
		t.Helper()
		require.Eventually(t, func() bool {
			// it takes another event to have the result of the scan
			_ = exec.Command("true").Run()
			proc, ok := p.psnap.Find(pid)
			return ok && slices.Equal(mapsOf(proc), want)
		}, eventTimeout, 20*time.Millisecond)
	}
	rule := newFilter(t, condition)
	matches := func() bool {
		events := eventsOf(t, c, runPython(t, `os.mkdir(sys.argv[1])`, filepath.Join(t.TempDir(), "dir")), event.Mkdir)
		require.Len(t, events, 1)
		return rule.Eval(events[0])
	}

	awaitFiles([]string{})
	assert.False(t, matches())
	for range 2 {
		applyRules(t, p, clone, condition)
		awaitFiles(executableFilesOf(t, running.Process.Pid, running.Process.Pid))
		assert.True(t, matches())
		applyRules(t, p, clone, "evt.name = 'mkdir'")
		awaitFiles([]string{})
		assert.False(t, matches())
	}
}

// A restart must not leak state across instances of the same probe.
func TestProbeRestart(t *testing.T) {
	for range 2 {
		p, c := startProbe(t, testConfig())
		require.NoError(t, exec.Command("true").Run())
		await(t, c, "execve", func(e *event.Event) bool { return e.Type == event.Execve })
		require.NoError(t, p.Close())
	}
}

// Processes come and go while the state is captured. Whatever the scan makes of
// them, the events that follow have to lead to an accurate state.
func TestProbeStateConvergesUnderLoad(t *testing.T) {
	churn := exec.Command("sh", "-c", "while :; do sh -c 'true; true' & true; wait; done")
	churn.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(t, churn.Start())
	t.Cleanup(func() { _ = syscall.Kill(-churn.Process.Pid, syscall.SIGKILL); _ = churn.Wait() })
	time.Sleep(200 * time.Millisecond)

	p, _ := startProbe(t, testConfig())
	time.Sleep(time.Second)
	// repair a healthy state, which must not make it any worse
	require.NoError(t, p.resync())
	time.Sleep(time.Second)
	require.NoError(t, syscall.Kill(-churn.Process.Pid, syscall.SIGKILL))
	_ = churn.Wait()
	time.Sleep(300 * time.Millisecond)

	assertStateMatchesKernel(t, p)
}

// assertStateMatchesKernel compares the process state with the kernel. Unrelated
// processes come and go in the meantime. The state has to know the ones that run
// all the time, and must not contain any that are gone.
func assertStateMatchesKernel(t *testing.T, p *Probe) {
	t.Helper()
	first := scan(t, p)
	// the state is read once the events that precede the scan have been handled
	time.Sleep(300 * time.Millisecond)
	state := known(p.psnap)
	start := p.clock.Now()
	last := scan(t, p)

	for pid, proc := range first {
		same := last[pid]
		if same == nil || same.StartBootTime != proc.StartBootTime || same.ExecID != proc.ExecID {
			continue
		}
		if state[pid] == nil {
			t.Errorf("process %d (%s) is missing", pid, proc.Exe)
			continue
		}
		assert.Equal(t, proc.Exe, state[pid].Exe)
		assert.Equal(t, proc.ExecID, state[pid].ExecID)
		if files := mapsOf(proc); slices.Equal(files, mapsOf(same)) {
			assert.Equal(t, files, mapsOf(state[pid]), proc.Exe)
		}
	}
	// If the tests run in a PID namespace, the scan is limited to the processes in there.
	inReach := func(proc *pstypes.PS) bool {
		for p := proc.Parent; p != nil; p = p.Parent {
			if last[p.PID] != nil {
				return true
			}
		}
		return kernel.InInitialPIDNamespace()
	}
	gone := func() (procs []string) {
		for pid, proc := range known(p.psnap) {
			if inReach(proc) && proc.CaptureBootTime < start && last[pid] == nil {
				procs = append(procs, fmt.Sprintf("%d (%s)", pid, proc.Exe))
			}
		}
		return procs
	}
	// the exits reach a busy machine late
	if !assert.Eventually(t, func() bool { return len(gone()) == 0 }, eventTimeout, 50*time.Millisecond) {
		t.Errorf("processes that are gone: %v", gone())
	}
}

// flood fills the part of the ring buffer that is open to all events, provided that
// nobody reads it.
func flood(t *testing.T) {
	t.Helper()
	runPython(t, `
for _ in range(200_000): fails(os.open, "/dev/null/nonexistent", os.O_RDONLY)
`)
}

func TestProbeOverload(t *testing.T) {
	p, c := startProbe(t, testConfig())
	stats := func() ebpf.Stats {
		s, err := p.manager.Stats()
		require.NoError(t, err)
		return s
	}

	// the other events are the first to go
	t.Run("keeps the process events", func(t *testing.T) {
		release := c.block(t)
		flood(t)
		cmd := exec.Command("sh", "-c", "cd /usr; exit 3")
		require.Error(t, cmd.Run())
		lost := stats()
		release()

		assert.Positive(t, lost.RingbufFull)
		assert.Zero(t, lost.StateLost)
		events := eventsOf(t, c, cmd.Process.Pid)
		require.Len(t, events, 3)
		assert.Equal(t, event.Clone, events[0].Type)
		assert.Equal(t, event.Execve, events[1].Type)
		assert.Equal(t, "3", events[2].GetParamAsString(params.ExitStatus))
		assert.Equal(t, "/usr", events[2].PS.Cwd)
	})

	// losing them isn't supposed to leave a permanent mark
	t.Run("repairs the process state", func(t *testing.T) {
		gone := exec.Command("sleep", "60")
		require.NoError(t, gone.Start())
		await(t, c, "sleep", of(event.Execve, gone.Process.Pid))

		release := c.block(t)
		flood(t)
		// the arguments make each of the processes take several kilobytes of the reserve
		runPython(t, `
for _ in range(400):
    if os.fork() == 0: os._exit(0)
    os.wait()
`, strings.Repeat("x", 8000))
		require.NoError(t, gone.Process.Kill())
		require.Error(t, gone.Wait())
		sleeper := exec.Command("sleep", "61")
		require.NoError(t, sleeper.Start())
		t.Cleanup(func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() })
		require.Positive(t, stats().StateLost)
		release()

		pid := scanFor(t, p, sleeper.Process.Pid).PID
		require.Eventually(t, func() bool {
			// the state is repaired as soon as there is another event
			_ = exec.Command("true").Run()
			proc, ok := p.psnap.Find(pid)
			return ok && proc.Cmdline == "sleep 61"
		}, eventTimeout, 20*time.Millisecond)
		assertStateMatchesKernel(t, p)
	})
}

// Events are ordered by a clock that nobody can set, so they arrive on time regardless
// of what the wall clock does.
func TestProbeWallClockIsSet(t *testing.T) {
	_, c := startProbe(t, testConfig())
	set := func(d time.Duration) {
		var now unix.Timespec
		require.NoError(t, unix.ClockGettime(unix.CLOCK_REALTIME, &now))
		now = unix.NsecToTimespec(now.Nano() + int64(d))
		require.NoError(t, unix.ClockSettime(unix.CLOCK_REALTIME, &now))
	}
	const step = eventTimeout + 5*time.Second
	set(-step)
	t.Cleanup(func() { set(step) })

	cmd := exec.Command("true")
	require.NoError(t, cmd.Run())
	await(t, c, "exit", of(event.Exit, cmd.Process.Pid))
}

// The supervisor replaces a reader that gives no sign of life.
func TestProbeSupervision(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	sup := health.NewSupervisor(health.Config{CheckInterval: 20 * time.Millisecond, NoStackDump: true})
	p, err := New(context.Background(), ps.NewSnapshotter(), testConfig(), sup)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, p.Close()) })
	c := &eventCollector{}
	p.AddEventHandler(c)
	require.NoError(t, sup.Register(p.GetPipeline(), health.Options{Timeout: PipelineTimeout}))
	require.NoError(t, p.Init())
	require.NoError(t, p.Start())

	reports := sup.Reports()
	require.Len(t, reports, 2)
	assert.Equal(t, health.EventStream, reports[1].ID)

	impatient := health.NewSupervisor(health.Config{CheckInterval: 20 * time.Millisecond, NoStackDump: true})
	require.NoError(t, impatient.Register(p.stream, health.Options{
		Timeout: 500 * time.Millisecond,
		Policy:  health.RestartPolicy{Grace: time.Millisecond},
		Restart: p.stream.restart,
	}))
	impatient.Start(context.Background())
	t.Cleanup(impatient.Stop)

	require.NoError(t, p.stream.ring.Stop())
	cmd := exec.Command("true")
	require.NoError(t, cmd.Run())
	await(t, c, "exit", of(event.Exit, cmd.Process.Pid))
	assert.Positive(t, impatient.Reports()[0].Restarts)
}
