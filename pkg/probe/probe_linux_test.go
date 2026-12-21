//go:build linux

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
	"os"
	"sync"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/ebpftest"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/probehandlers"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// feed holds the processes running before the probe starts.
type feed struct {
	baseline []ebpftest.Record
}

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
	cfg.Filters = &config.Filters{}
	return cfg
}

// testPID is far above the default kernel PID limit, so it can't collide with
// the identifier of the test process.
const testPID uint32 = 5_000_000

// newTestProbe creates a probe that owns a real eBPF manager. It is never
// started, so nothing here touches the kernel. The tests drive the probe through
// ProcessEvent, exactly as the manager does.
func newTestProbe(t *testing.T, cfg *config.Config) (*Probe, *feed) {
	t.Helper()
	p, err := New(context.Background(), ps.NewSnapshotter(), cfg, nil)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, p.Close()) })
	return p, &feed{}
}

const second = uint64(time.Second)

func newRecord(typ uint32, pid, ppid uint32, start uint64, comm string, pars ...any) ebpftest.Record {
	return ebpftest.Record{
		Header: ebpf.Header{Type: typ, PID: pid, TID: pid},
		Task:   ebpf.Task{PPID: ppid, StartBootTime: start},
		Comm:   comm,
		Params: pars,
	}
}

func procRecord(pid, ppid uint32, start uint64, comm, exe, cwd string, args ...string) ebpftest.Record {
	return newRecord(ebpf.RecordProcess, pid, ppid, start, comm, ebpftest.Image(exe, cwd, args, []string{"USER=" + comm})...)
}

func execRecord(pid, ppid uint32, start uint64, comm, exe, cwd string, args ...string) ebpftest.Record {
	r := procRecord(pid, ppid, start, comm, exe, cwd, args...)
	r.Header.Type = ebpf.RecordExec
	return r
}

// forkRecord describes a child that runs the image of its parent.
func forkRecord(pid, ppid uint32, start uint64, comm string) ebpftest.Record {
	image := ebpftest.Image("/bin/"+comm, "/", []string{comm}, nil)
	r := newRecord(ebpf.RecordFork, pid, ppid, start, comm, append([]any{uint64(unix.SIGCHLD), uint32(unix.SYS_CLONE)}, image...)...)
	r.Header.Ret = int64(pid)
	return r
}

func threadRecord(pid, tid uint32, start uint64) ebpftest.Record {
	r := newRecord(ebpf.RecordFork, pid, 1, start, "worker", uint64(unix.CLONE_THREAD), uint32(unix.SYS_CLONE3))
	r.Header.TID, r.Header.Ret = tid, int64(pid)
	return r
}

func exitRecord(pid uint32, start uint64, comm string, status int64) ebpftest.Record {
	r := newRecord(ebpf.RecordProcessExit, pid, 1, start, comm)
	r.Header.Ret = status
	return r
}

func killRecord(pid uint32, start uint64, comm string) ebpftest.Record {
	return newRecord(unix.SYS_KILL, pid, 1, start, comm, int32(1), int32(0))
}

func chdirRecord(pid uint32, start uint64, cwd string) ebpftest.Record {
	return newRecord(unix.SYS_CHDIR, pid, 1, start, "", cwd)
}

// scanOf builds the result of a scan that finds the given processes.
func scanOf(t *testing.T, p *Probe, start, end uint64, records ...ebpftest.Record) *snapshot {
	t.Helper()
	snap := &snapshot{procs: make(map[uint32]*pstypes.PS), start: start, end: end}
	for _, r := range records {
		require.NoError(t, snap.add(r.Decode(t), p.mapper))
	}
	return snap
}

// send delivers the record stamped with the current time, as the pipeline orders
// events by it.
func send(t *testing.T, p *Probe, r ebpftest.Record) {
	t.Helper()
	r.Header.Timestamp = bootTime()
	require.NoError(t, p.ProcessEvent(r.Decode(t)))
}

// run seeds the state from the baseline, delivers the records and closes the
// probe, which hands over everything in flight.
func run(t *testing.T, p *Probe, f *feed, records ...ebpftest.Record) {
	t.Helper()
	p.seed(scanOf(t, p, 0, 0, f.baseline...))
	p.startPipeline()
	for _, rec := range records {
		send(t, p, rec)
	}
	require.NoError(t, p.Close())
}

func find(t *testing.T, p *Probe, pid uint32) *pstypes.PS {
	t.Helper()
	proc, ok := p.psnap.Find(pid)
	require.Truef(t, ok, "process %d is missing", pid)
	return proc
}

func TestNewRequiresDependencies(t *testing.T) {
	_, err := New(context.Background(), nil, testConfig(), nil)
	require.Error(t, err)
	_, err = New(context.Background(), ps.NewSnapshotter(), nil, nil)
	require.Error(t, err)
	p, err := New(context.Background(), ps.NewSnapshotter(), testConfig(), nil)
	require.NoError(t, err)
	require.NoError(t, p.Close())
}

func TestCloseIsIdempotent(t *testing.T) {
	p, err := New(context.Background(), ps.NewSnapshotter(), testConfig(), nil)
	require.NoError(t, err)
	require.NoError(t, p.Close())
	require.NoError(t, p.Close())
}

// The pipeline and consumer goroutines may not have been scheduled yet when
// the probe is closed.
func TestCloseRightAfterStartingPipeline(t *testing.T) {
	for range 200 {
		p, err := New(context.Background(), ps.NewSnapshotter(), testConfig(), nil)
		require.NoError(t, err)
		p.startPipeline()
		done := make(chan error)
		go func() { done <- p.Close() }()
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(5 * time.Second):
			t.Fatal("Close hangs")
		}
	}
}

func TestEnabledTypes(t *testing.T) {
	t.Run("everything", func(t *testing.T) {
		p, _ := newTestProbe(t, testConfig())
		require.NoError(t, p.Init(nil))
		assert.ElementsMatch(t, event.AllTypes(), p.enabledTypes())
	})

	t.Run("disabled by config", func(t *testing.T) {
		cfg := testConfig()
		cfg.EventSource.EnableFileIOEvents = false
		cfg.EventSource.EnableNetEvents = false
		cfg.EventSource.EnableMemEvents = false
		cfg.EventSource.ExcludedEvents = []string{"prctl", "execve"}
		cfg.EventSource.Init()
		p, _ := newTestProbe(t, cfg)
		assert.ElementsMatch(t,
			[]event.Type{event.Execve, event.Exit, event.Clone, event.Kill, event.Ptrace},
			p.enabledTypes())
	})

	t.Run("narrowed by rules", func(t *testing.T) {
		p, _ := newTestProbe(t, testConfig())
		require.NoError(t, p.Init(&config.RulesCompileResult{UsedEvents: []event.Type{event.Connect}}))
		assert.ElementsMatch(t,
			[]event.Type{event.Execve, event.Exit, event.Clone, event.Connect},
			p.enabledTypes())
	})
}

// The syscalls the process state depends on are instrumented no matter what.
func TestInstrumentedSyscalls(t *testing.T) {
	p, _ := newTestProbe(t, testConfig())
	require.NoError(t, p.Init(&config.RulesCompileResult{UsedEvents: []event.Type{event.Unlink}}))
	nrs := p.syscalls()
	for _, nr := range []uint32{unix.SYS_CHDIR, unix.SYS_FCHDIR, unix.SYS_EXECVE, unix.SYS_CLONE3, unix.SYS_UNLINK, unix.SYS_UNLINKAT} {
		assert.Contains(t, nrs, nr)
	}
	assert.NotContains(t, nrs, uint32(unix.SYS_MMAP))
}

// Processes captured out of order still have to be connected to their parents.
func TestSeed(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	thread := newRecord(ebpf.RecordThread, testPID+1, testPID, 2*second, "bash")
	thread.Header.TID = testPID + 9
	f.baseline = []ebpftest.Record{
		procRecord(testPID+1, testPID, 2*second, "bash", "/usr/bin/bash", "/root", "bash", "-c", "echo hello world"),
		thread,
		procRecord(testPID, 0, second, "init", "/sbin/init", "/", "init"),
	}
	run(t, p, f)

	child := find(t, p, testPID+1)
	assert.Equal(t, "/usr/bin/bash", child.Exe)
	assert.Equal(t, "/root", child.Cwd)
	assert.Equal(t, []string{"bash", "-c", "echo hello world"}, child.Args)
	assert.Equal(t, map[string]string{"USER": "bash"}, child.Envs)
	assert.Contains(t, child.Threads, testPID+9)
	assert.False(t, child.StartTime.IsZero())
	require.NotNil(t, child.Parent, "parent captured after the child is not linked")
	assert.Equal(t, "init", child.Parent.Name)
}

// A process whose main thread exited is described by the remaining threads.
func TestScanOfProcessWithoutMainThread(t *testing.T) {
	p, _ := newTestProbe(t, testConfig())
	first := procRecord(testPID, 1, second, "app", "/bin/app", "/", "app")
	other := first
	first.Header.TID, other.Header.TID = testPID+1, testPID+2

	snap := scanOf(t, p, 0, 0, newRecord(ebpf.RecordThread, testPID+7, 1, second, "orphan"), first, other)
	require.Len(t, snap.procs, 1)
	assert.Equal(t, "/bin/app", snap.procs[testPID].Exe)
	assert.Len(t, snap.procs[testPID].Threads, 2)
}

// The records of processes created while the state was captured are still in the
// ring buffer. They are older than the captured state.
func TestStaleForkKeepsCapturedState(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	f.baseline = []ebpftest.Record{procRecord(testPID, 1, second, "ls", "/bin/ls", "/", "ls")}

	run(t, p, f, forkRecord(testPID, 1, second, "bash"))

	assert.Equal(t, "/bin/ls", find(t, p, testPID).Exe)
	assert.Same(t, find(t, p, testPID), h.all()[0].PS)
}

func TestProcessLifecycle(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)

	const parent, child = testPID, testPID + 1
	f.baseline = []ebpftest.Record{procRecord(parent, 0, second, "bash", "/bin/bash", "/home", "bash", "-l")}

	run(t, p, f,
		forkRecord(child, parent, 2*second, "bash"),
		execRecord(child, parent, 2*second, "ls", "/usr/bin/ls", "/tmp", "ls", "-l"),
		exitRecord(child, 2*second, "ls", 0x100),
	)

	events := h.all()
	require.Len(t, events, 3)
	fork, execve, exited := events[0], events[1], events[2]

	assert.Equal(t, "/bin/bash", fork.PS.Exe)
	assert.Equal(t, "bash -l", fork.PS.Cmdline, "the arguments recorded on execution are preferred")
	assert.Equal(t, map[string]string{"USER": "bash"}, fork.PS.Envs, "the environment is inherited")
	assert.Equal(t, "/bin/bash", fork.GetParamAsString(params.Exe))

	assert.Equal(t, "/usr/bin/ls", execve.PS.Exe)
	assert.Equal(t, "ls", execve.PS.Name)
	assert.Equal(t, "/tmp", execve.PS.Cwd)
	assert.Equal(t, "ls -l", execve.GetParamAsString(params.Cmdline))
	require.NotNil(t, execve.PS.Parent)
	assert.Equal(t, parent, execve.PS.Parent.PID)

	assert.Same(t, execve.PS, exited.PS)
	assert.Equal(t, "/usr/bin/ls", exited.GetParamAsString(params.Exe))
	assert.Equal(t, int64(0x100), exited.Params.GetInt64ByName(params.ExitStatus))

	_, ok := p.psnap.Find(child)
	assert.False(t, ok)
	assert.WithinDuration(t, time.Now(), fork.Timestamp, time.Minute)
	assert.Less(t, fork.Seq, execve.Seq)
}

// The parent remains the process that created the child. Once it exits, the
// kernel hands the child over to a reaper, which says nothing about its origin.
func TestExecKeepsOriginalParent(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	const parent, child = testPID, testPID + 1
	f.baseline = []ebpftest.Record{procRecord(parent, 0, second, "dropper", "/tmp/dropper", "/", "dropper")}

	run(t, p, f,
		forkRecord(child, parent, 2*second, "dropper"),
		exitRecord(parent, second, "dropper", 0),
		execRecord(child, 1, 2*second, "nc", "/bin/nc", "/", "nc"),
	)

	proc := find(t, p, child)
	assert.Equal(t, "/bin/nc", proc.Exe)
	assert.Equal(t, parent, proc.Ppid)
	require.NotNil(t, proc.Parent)
	assert.Equal(t, "dropper", proc.Parent.Name)
}

func TestFailedExecveKeepsImage(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	f.baseline = []ebpftest.Record{procRecord(testPID, 0, second, "bash", "/usr/bin/bash", "/", "bash")}

	failed := newRecord(unix.SYS_EXECVE, testPID, 1, second, "bash", int32(unix.AT_FDCWD), "missing", "/tmp", ebpftest.Strs{"missing", "-x"})
	failed.Header.Ret = -int64(unix.ENOENT)
	run(t, p, f, failed)

	evt := h.all()[0]
	assert.Equal(t, "/tmp/missing", evt.GetParamAsString(params.Exe), "the event reports the attempted path")
	assert.Equal(t, "missing -x", evt.GetParamAsString(params.Cmdline))
	assert.Equal(t, "/usr/bin/bash", evt.PS.Exe)
	assert.Equal(t, "/usr/bin/bash", find(t, p, testPID).Exe)
}

func TestThreadLifecycle(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	f.baseline = []ebpftest.Record{procRecord(testPID, 1, second, "server", "/bin/server", "/", "server")}

	gone := newRecord(ebpf.RecordThreadExit, testPID, 1, second, "worker")
	gone.Header.TID = testPID + 1

	run(t, p, f,
		threadRecord(testPID, testPID+1, second),
		threadRecord(testPID, testPID+2, second),
		gone,
	)

	proc := find(t, p, testPID)
	assert.Equal(t, "server", proc.Name, "a thread must not replace its process")
	assert.Equal(t, map[uint32]pstypes.Thread{testPID + 2: {Pid: testPID, Tid: testPID + 2}}, proc.Threads)
}

func TestWorkingDirectory(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	f.baseline = []ebpftest.Record{procRecord(testPID, 1, second, "sh", "/bin/sh", "/", "sh")}

	run(t, p, f,
		killRecord(testPID, second, "sh"),
		chdirRecord(testPID, second, "/tmp"),
		killRecord(testPID, second, "sh"),
		chdirRecord(testPID, 9*second, "/reused"),
		chdirRecord(testPID+1, second, "/unknown"),
	)

	events := h.all()
	require.Len(t, events, 2, "the change of directory is not an event")
	assert.Equal(t, "/", events[0].PS.Cwd, "published state must not change")
	assert.Equal(t, "/tmp", events[1].PS.Cwd)
	assert.Equal(t, "/tmp", find(t, p, testPID).Cwd)
}

func TestIdentityFollowsMainThread(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	f.baseline = []ebpftest.Record{procRecord(testPID, 1, second, "su", "/bin/su", "/", "su")}

	thread := killRecord(testPID, second, "su")
	thread.Header.TID, thread.Task.UID = testPID+1, 5
	leader := killRecord(testPID, second, "su")
	leader.Task.UID, leader.Task.GID = 1000, 100

	run(t, p, f, thread, leader)

	events := h.all()
	require.Len(t, events, 2)
	assert.Zero(t, events[0].PS.UID)
	assert.Equal(t, uint32(1000), events[1].PS.UID)
	assert.Equal(t, uint32(100), find(t, p, testPID).GID)
}

func mmapRecord(pid uint32, addr int64, size uint64, fd int32, flags uint32, path string) ebpftest.Record {
	r := newRecord(unix.SYS_MMAP, pid, 1, second, "app", uint64(addr), size, uint32(unix.PROT_READ), flags, fd, uint64(0), path)
	r.Header.Ret = addr
	return r
}

func TestExecveDiscardsThreadsAndMappings(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	run(t, p, f,
		forkRecord(testPID, 1, second, "old"),
		threadRecord(testPID, testPID+1, second),
		mmapRecord(testPID, 0x7000, 10, 3, unix.MAP_PRIVATE, "/lib/a.so"),
		execRecord(testPID, 1, second, "new", "/bin/new", "/", "new"),
	)

	proc := find(t, p, testPID)
	assert.Empty(t, proc.Threads)
	assert.Empty(t, proc.Mmaps)
}

func TestMmapState(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	run(t, p, f,
		forkRecord(testPID, 1, second, "app"),
		mmapRecord(testPID, 0x1000, 10, 3, unix.MAP_PRIVATE, "/lib/a.so"),
		mmapRecord(testPID, 0x2000, 10, -1, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS, ""),
		mmapRecord(testPID, 0x3000, 10, -1, unix.MAP_SHARED, ""),
		mmapRecord(testPID, -int64(unix.ENOMEM), 10, 3, unix.MAP_PRIVATE, "/lib/b.so"),
		mmapRecord(testPID, 0x1000, 20, 3, unix.MAP_PRIVATE, "/lib/c.so"),
		forkRecord(testPID+1, testPID, 2*second, "app"),
	)

	proc := find(t, p, testPID)
	assert.Equal(t, []pstypes.Mmap{{BaseAddress: 0x1000, Size: 20, Protection: unix.PROT_READ, Type: "file", File: "/lib/c.so"}}, proc.Mmaps)
	assert.Len(t, find(t, p, testPID+1).Mmaps, 1, "the child inherits the address space")
}

// Threads dying concurrently may both report the exit of their process.
func TestDuplicateExitIsDiscarded(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	exit := exitRecord(testPID, second, "app", 0)
	other := exit
	other.Header.TID++

	run(t, p, f, forkRecord(testPID, 1, second, "app"), exit, other)

	assert.Len(t, h.all(), 2)
}

func TestStaleExitKeepsNewerProcess(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)

	run(t, p, f,
		forkRecord(testPID, 1, 5*second, "newer"),
		exitRecord(testPID, second, "older", 0),
	)

	assert.Equal(t, "newer", find(t, p, testPID).Name)
	assert.Equal(t, "older", h.all()[1].PS.Name)
}

// The creation of a process can be missed if the ring buffer overflows. Its
// identifier may also have been reused since.
func TestUnknownProcessIsReconstructed(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)

	run(t, p, f,
		forkRecord(testPID, 1, second, "previous"),
		killRecord(testPID, 7*second, "sshd"),
	)

	events := h.all()
	require.Len(t, events, 2)
	assert.Equal(t, "sshd", events[1].PS.Name)
	assert.Empty(t, events[1].PS.Exe, "the image of the previous process must not leak")
	assert.True(t, p.missed.Load(), "a scan has to complete the state")
}

func TestMerge(t *testing.T) {
	p, _ := newTestProbe(t, testConfig())
	const start, end = 100 * second, 101 * second
	parent := &pstypes.PS{PID: 1, Name: "origin"}
	put := func(pid uint32, boot, exec uint64, exe string) {
		p.psnap.Put(&pstypes.PS{PID: pid, Ppid: 1, StartBootTime: boot, ExecBootTime: exec, Exe: exe, Parent: parent,
			Threads: map[uint32]pstypes.Thread{pid + 50: {Tid: pid + 50, Pid: pid}}})
	}
	put(10, second, 0, "/bin/same")
	put(11, second, 0, "/bin/missed-exec")
	put(12, second, start+1, "/bin/executed-during-scan")
	put(13, second, 0, "/bin/reused")
	put(14, end+1, 0, "/bin/newer")
	put(15, second, 0, "/bin/gone")
	put(16, start+1, 0, "/bin/started-during-scan")
	p.recentExits.add(exitKey{pid: 18, start: second})

	proc := func(pid, ppid uint32, boot uint64, exe string) ebpftest.Record {
		return procRecord(pid, ppid, boot, "x", exe, "/", "x")
	}
	p.merge(scanOf(t, p, start, end,
		proc(10, 1, second, "/bin/same"),
		proc(11, 99, second, "/bin/new"),
		proc(12, 1, second, "/bin/old"),
		proc(13, 1, 50*second, "/bin/other"),
		proc(14, 1, second, "/bin/older"),
		proc(17, 10, second, "/bin/missing"),
		proc(18, 1, second, "/bin/exited"),
	))

	exes := make(map[uint32]string)
	p.psnap.Purge(func(proc *pstypes.PS) bool { exes[proc.PID] = proc.Exe; return false })
	assert.Equal(t, map[uint32]string{
		10: "/bin/same", 11: "/bin/new", 12: "/bin/executed-during-scan", 13: "/bin/other",
		14: "/bin/newer", 16: "/bin/started-during-scan", 17: "/bin/missing",
	}, exes)

	assert.Empty(t, find(t, p, 10).Threads, "threads whose exit was lost must go")
	assert.Equal(t, uint32(1), find(t, p, 11).Ppid, "a missed exec doesn't change the parent")
	assert.Same(t, parent, find(t, p, 11).Parent)
	require.NotNil(t, find(t, p, 17).Parent)
	assert.Equal(t, "/bin/same", find(t, p, 17).Parent.Exe)
}

// The scan is merged by the sink, once it handled the events that precede it.
func TestRepairIsMergedInOrder(t *testing.T) {
	p, _ := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	p.startPipeline()

	send(t, p, killRecord(testPID, second, "app"))
	require.Eventually(t, func() bool { return len(h.all()) == 1 }, 5*time.Second, time.Millisecond)

	now := bootTime()
	p.repair.Store(scanOf(t, p, now, now, procRecord(testPID, 1, second, "app", "/bin/app", "/", "app")))
	time.Sleep(time.Millisecond)
	send(t, p, killRecord(testPID, second, "app"))
	require.NoError(t, p.Close())

	events := h.all()
	require.Len(t, events, 2)
	assert.Empty(t, events[0].PS.Exe)
	assert.Equal(t, "/bin/app", events[1].PS.Exe)
	assert.Nil(t, p.repair.Load())
}

func TestAncestorChainIsBounded(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	var records []ebpftest.Record
	for i := range uint32(maxAncestors * 3) {
		records = append(records, forkRecord(testPID+i+1, testPID+i, uint64(i+1)*second, "daemon"))
	}
	run(t, p, f, records...)

	assert.LessOrEqual(t, len(find(t, p, testPID+maxAncestors*3).Ancestors()), maxAncestors)
}

func TestHandlerRejectionStopsConsumers(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{err: filter.ErrEventFilteredOut}
	c := &recorder{types: event.AllTypes()}
	p.AddEventHandler(h)
	require.NoError(t, p.AddEventConsumer(c))

	run(t, p, f, forkRecord(testPID, 1, second, "sh"))

	assert.Len(t, h.all(), 1)
	assert.Empty(t, c.all())
	find(t, p, testPID)
}

// Events queued for consumers have to survive the shutdown.
func TestCloseDeliversQueuedEvents(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	c := &recorder{types: []event.Type{event.Clone}}
	require.NoError(t, p.AddEventConsumer(c))

	var records []ebpftest.Record
	for i := range uint32(500) {
		records = append(records, forkRecord(testPID+i, 1, second, "sh"))
	}
	run(t, p, f, records...)

	assert.Len(t, c.all(), 500)
}

func TestEventExclusion(t *testing.T) {
	cfg := testConfig()
	cfg.EventSource.ExcludedEvents = []string{"clone", "prctl"}
	cfg.EventSource.ExcludedProcesses = []string{"noisy"}
	cfg.EventSource.Init()
	p, f := newTestProbe(t, cfg)
	h := &recorder{}
	p.AddEventHandler(h)

	self := uint32(os.Getpid())
	run(t, p, f,
		forkRecord(testPID, 1, second, "quiet"),
		newRecord(unix.SYS_PRCTL, testPID, 1, second, "quiet"),
		killRecord(testPID+1, second, "noisy"),
		forkRecord(self, 1, second, "fibratus"),
		killRecord(self, second, "fibratus"),
		killRecord(testPID, second, "quiet"),
		newRecord(unix.SYS_READ, testPID, 1, second, "bogus"),
	)

	events := h.all()
	require.Len(t, events, 1)
	assert.Equal(t, event.Kill, events[0].Type)
	assert.Equal(t, testPID, events[0].PID)
	// excluded events still feed the state
	find(t, p, testPID)
	find(t, p, self)
}

func TestProcessEventAfterClose(t *testing.T) {
	p, _ := newTestProbe(t, testConfig())
	require.NoError(t, p.Close())
	require.Error(t, p.ProcessEvent(forkRecord(testPID, 1, second, "sh").Decode(t)))
}

// A record that can't be decoded must not take the pipeline down.
func TestMalformedRecordIsRejected(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	p.seed(scanOf(t, p, 0, 0, f.baseline...))
	p.startPipeline()

	for _, typ := range []uint32{ebpf.RecordExec, ebpf.RecordFork, unix.SYS_CHDIR, unix.SYS_KILL} {
		require.ErrorIs(t, p.ProcessEvent(newRecord(typ, testPID, 1, second, "x").Decode(t)), ebpf.ErrShortParams)
	}
	send(t, p, forkRecord(testPID, 1, second, "sh"))
	require.NoError(t, p.Close())
	assert.Len(t, h.all(), 1)
}

func BenchmarkProcessEvent(b *testing.B) {
	p, err := New(context.Background(), ps.NewSnapshotter(), testConfig(), nil)
	require.NoError(b, err)
	defer p.Close()
	p.startPipeline()
	p.psnap.Put(&pstypes.PS{PID: testPID, StartBootTime: second, Exe: "/bin/app"})
	rec := newRecord(unix.SYS_OPENAT, testPID, 1, second, "app", int32(unix.AT_FDCWD), uint64(0), uint32(0),
		"/etc/passwd", "", "/etc/passwd").Decode(b)
	b.ReportAllocs()
	for b.Loop() {
		rec.Header.Timestamp = bootTime()
		if err := p.ProcessEvent(rec); err != nil {
			b.Fatal(err)
		}
	}
}

func TestExitSetEviction(t *testing.T) {
	var s exitSet
	assert.False(t, s.has(exitKey{pid: 1, start: 1}))
	assert.True(t, s.add(exitKey{pid: 1, start: 1}))
	assert.True(t, s.has(exitKey{pid: 1, start: 1}))
	assert.False(t, s.add(exitKey{pid: 1, start: 1}))
	for i := range uint32(maxRecentExits) {
		assert.True(t, s.add(exitKey{pid: i + 10, start: 1}))
	}
	assert.True(t, s.add(exitKey{pid: 1, start: 1}))
	assert.Len(t, s.seen, maxRecentExits)
}
