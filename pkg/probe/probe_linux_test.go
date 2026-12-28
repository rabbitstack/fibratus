//go:build linux && !integration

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
	"fmt"
	"maps"
	"math/rand/v2"
	"path"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/ebpftest"
	"github.com/rabbitstack/fibratus/internal/ebpf/kernel"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/probehandlers"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	logtest "github.com/sirupsen/logrus/hooks/test"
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
	p.dnsCgroup = "/sys/fs/cgroup"
	require.NoError(t, p.ApplyRuleSet(nil))
	return p, &feed{}
}

func newFilter(t *testing.T, expr string) filter.Filter {
	t.Helper()
	f, err := filter.New(expr)
	require.NoError(t, err)
	return f
}

const second = uint64(time.Second)

func newRecord(typ event.Type, pid, ppid uint32, start uint64, comm string, pars ...any) ebpftest.Record {
	return ebpftest.Record{
		Header: ebpf.Header{Type: uint16(typ), PID: pid, TID: pid, PPID: ppid},
		Task:   ebpf.Task{StartBootTime: start, ExecID: 1},
		Comm:   comm,
		Params: pars,
	}
}

// procRecord describes a running process. Its parent was started after one second.
func procRecord(pid, ppid uint32, start uint64, comm, exe, cwd string, args ...string) ebpftest.Record {
	r := newRecord(event.Type(ebpf.RecordProcess), pid, ppid, start, comm)
	r.TaskInfo = &ebpftest.TaskInfo{
		Exe: exe, Args: args, Cwd: cwd, ParentStartBootTime: second, Envs: []string{"USER=" + comm},
	}
	return r
}

func execRecord(pid, ppid uint32, start uint64, comm, exe, cwd string, args ...string) ebpftest.Record {
	r := procRecord(pid, ppid, start, comm, exe, cwd, args...)
	r.Header.Type = uint16(event.Execve)
	return after(1, r)
}

// after turns the record into one of a process that has executed as many programs since
// it was created.
func after(executions uint64, r ebpftest.Record) ebpftest.Record {
	r.Task.ExecID += executions
	return r
}

// forkRecord describes a child that runs the program of its parent, which was started
// after one second.
func forkRecord(pid, ppid uint32, start uint64, comm string) ebpftest.Record {
	r := newRecord(event.Clone, pid, ppid, start, comm, uint64(unix.SIGCHLD))
	r.TaskInfo = &ebpftest.TaskInfo{Exe: "/bin/" + comm, Args: []string{comm}, Cwd: "/", ParentStartBootTime: second}
	r.Header.Ret = int64(pid)
	return r
}

func threadRecord(pid, tid uint32, start uint64) ebpftest.Record {
	r := newRecord(event.Clone, pid, 1, start, "worker", uint64(unix.CLONE_THREAD))
	r.Header.TID, r.Header.Ret = tid, int64(tid)
	return r
}

func exitRecord(pid uint32, start uint64, comm string, status int64) ebpftest.Record {
	r := newRecord(event.Exit, pid, 1, start, comm)
	r.Header.Ret = status
	return r
}

func killRecord(pid uint32, start uint64, comm string) ebpftest.Record {
	return newRecord(event.Kill, pid, 1, start, comm, int32(1), int32(0))
}

func lookupRecord(pid uint32, start uint64, comm string) ebpftest.Record {
	return newRecord(event.DNSLookup, pid, 1, start, comm, lookupParams...)
}

var lookupParams = []any{
	"example.org", uint16(1), uint16(unix.AF_INET), []byte{127, 0, 0, 53}, uint16(53), []byte{127, 0, 0, 1}, uint16(40000),
	int32(3), ebpftest.DNSAnswers{},
}

func chdirRecord(pid uint32, start uint64, cwd string) ebpftest.Record {
	return newRecord(event.Chdir, pid, 1, start, "", cwd)
}

// mappingRecord tells that the executable file takes up the pages from the first to the last
// one. If the name is empty, there is none in there anymore. The process was started after
// one second.
func mappingRecord(pid uint32, first, last uint64, file string) ebpftest.Record {
	return newRecord(event.Mapping, pid, 1, second, "app", mappingParams(first, last, file)...)
}

const pageSize = 4096

func mappingParams(first, last uint64, file string) []any {
	protect := uint32(unix.PROT_READ | unix.PROT_EXEC)
	if file == "" {
		protect = 0
	}
	return []any{file, first * pageSize, (last - first + 1) * pageSize, protect, uint32(unix.MAP_PRIVATE)}
}

// scanOf builds the result of a scan that finds the given processes.
func scanOf(t *testing.T, p *Probe, start, end uint64, records ...ebpftest.Record) *ps.Scan {
	t.Helper()
	scan := ps.NewScan(p.mapper)
	scan.Start, scan.End, scan.Complete = start, end, true
	for _, r := range records {
		require.NoError(t, scan.Add(r.Decode(t)))
	}
	return scan
}

// send delivers the record stamped with the current time, as the pipeline orders
// events by it.
func send(t *testing.T, p *Probe, r ebpftest.Record) {
	t.Helper()
	r.Header.Timestamp = p.clock.Now()
	require.NoError(t, p.ProcessEvent(r.Decode(t)))
}

// run seeds the state from the baseline, delivers the records and closes the
// probe, which hands over everything in flight.
func run(t *testing.T, p *Probe, f *feed, records ...ebpftest.Record) {
	t.Helper()
	p.psnap.Merge(scanOf(t, p, 0, 0, f.baseline...))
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

// The kernel may stop and start to run the hooks at any time. Each change is logged once.
func TestVerifyHooks(t *testing.T) {
	p, _ := newTestProbe(t, testConfig())
	messages := logtest.NewGlobal()
	for _, tt := range []struct {
		selfTests, silent uint64
		messages          int
	}{{1, 0, 0}, {2, 0, 0}, {2, 1, 1}, {2, 2, 1}, {3, 2, 2}, {5, 2, 2}, {5, 3, 3}} {
		p.verifyHooks(tt.selfTests)
		assert.Equal(t, tt.silent, p.stats.Stream.HooksSilent.Load())
		assert.Len(t, messages.AllEntries(), tt.messages)
	}
	assert.Contains(t, messages.LastEntry().Message, "kernel.ftrace_enabled=")
}

func TestEnabledTypes(t *testing.T) {
	enabled := func(p *Probe) []event.Type {
		types, missing := p.enabledTypes(p.GetRuleSet())
		assert.Empty(t, missing)
		return types
	}

	t.Run("everything", func(t *testing.T) {
		p, _ := newTestProbe(t, testConfig())
		var all []event.Type
		for _, typ := range event.AllTypes() {
			if !typ.OnlyState() {
				all = append(all, typ)
			}
		}
		assert.ElementsMatch(t, all, enabled(p))

		p.dnsCgroup = ""
		all = slices.DeleteFunc(all, func(typ event.Type) bool { return typ == event.DNSLookup })
		assert.ElementsMatch(t, all, enabled(p), "lookups can't be observed without a control group")
	})

	t.Run("disabled by config", func(t *testing.T) {
		cfg := testConfig()
		cfg.EventSource.EnableFileIOEvents = false
		cfg.EventSource.EnableNetEvents = false
		cfg.EventSource.EnableMemEvents = false
		cfg.EventSource.ExcludedEvents = []string{"prctl", "execve"}
		cfg.EventSource.Init()
		p, _ := newTestProbe(t, cfg)
		want := []event.Type{
			event.Exit, event.Clone, event.Kill, event.Ptrace, event.InitModule, event.DeleteModule, event.BPF, event.DNSLookup,
			event.Setuid, event.Setgid, event.Setsid, event.Capset, event.Seccomp, event.Keyctl,
		}
		assert.ElementsMatch(t, want, enabled(p))
	})

	t.Run("narrowed by rules", func(t *testing.T) {
		p, _ := newTestProbe(t, testConfig())
		applyRules(t, p, "evt.name = 'connect'")
		assert.ElementsMatch(t, []event.Type{event.Exit, event.Connect}, enabled(p))
		applyRules(t, p, "evt.name = 'execve'")
		assert.ElementsMatch(t, []event.Type{event.Exit, event.Execve}, enabled(p))
	})

	t.Run("wanted by rules but disabled", func(t *testing.T) {
		cfg := testConfig()
		cfg.EventSource.EnableFileIOEvents = false
		p, _ := newTestProbe(t, cfg)
		p.dnsCgroup = ""
		applyRules(t, p, "evt.name in ('openat', 'mmap', 'dns') and file.path = '/etc/shadow'")
		types, missing := p.enabledTypes(p.GetRuleSet())
		assert.ElementsMatch(t, []event.Type{event.Exit, event.Mmap}, types)
		assert.ElementsMatch(t, []event.Type{event.Openat, event.DNSLookup}, missing)
	})
}

// Processes captured out of order still have to be connected to their parents.
func TestRunningProcesses(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	thread := newRecord(event.Type(ebpf.RecordThread), testPID+1, testPID, 2*second, "bash")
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
	assert.True(t, child.Threads.Contains(testPID+9))
	assert.False(t, child.StartTime.IsZero())
	require.NotNil(t, child.Parent, "parent captured after the child is not linked")
	assert.Equal(t, "init", child.Parent.Name)
}

// The records of processes created while the state was captured are still in the
// ring buffer. They are older than the captured state.
func TestEventsCatchUpWithCapturedState(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	f.baseline = []ebpftest.Record{after(1, procRecord(testPID, 1, second, "ls", "/bin/ls", "/", "ls"))}

	run(t, p, f,
		forkRecord(testPID, 1, second, "bash"),
		killRecord(testPID, second, "bash"),
		execRecord(testPID, 1, second, "ls", "/bin/ls", "/", "ls"),
		after(1, killRecord(testPID, second, "ls")),
	)

	events := h.all()
	require.Len(t, events, 4)
	assert.Equal(t, "/bin/bash", events[0].PS.Exe)
	assert.Equal(t, "/bin/bash", events[1].PS.Exe)
	assert.Equal(t, "/bin/ls", events[2].PS.Exe)
	assert.Equal(t, "/bin/ls", events[3].PS.Exe)
	assert.Same(t, find(t, p, testPID), events[2].PS)
	assert.Zero(t, p.stats.ProcessesMissed.Load())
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
		after(1, exitRecord(child, 2*second, "ls", 0x100)),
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
	assert.WithinDuration(t, time.Now(), fork.Time(), time.Minute)
	assert.Less(t, fork.Num, execve.Num)
}

func TestFailedExecveKeepsProgram(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	f.baseline = []ebpftest.Record{procRecord(testPID, 0, second, "bash", "/usr/bin/bash", "/", "bash")}

	failed := newRecord(event.Execve, testPID, 1, second, "bash", "/tmp/missing", ebpftest.Strs{"missing", "-x"})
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

	gone := newRecord(event.ExitThread, testPID, 1, second, "worker")
	gone.Header.TID = testPID + 1

	failed := threadRecord(testPID, testPID, second)
	failed.Header.Ret = -int64(unix.EAGAIN)

	run(t, p, f,
		threadRecord(testPID, testPID+1, second),
		threadRecord(testPID, testPID+2, second),
		gone,
		failed,
	)

	proc := find(t, p, testPID)
	assert.Equal(t, "server", proc.Name, "a thread must not replace its process")
	assert.Equal(t, 1, proc.Threads.Len())
	assert.True(t, proc.Threads.Contains(testPID+2))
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
		chdirRecord(testPID+1, second, "/unknown"),
	)

	events := h.all()
	require.Len(t, events, 2, "the change of directory is not an event")
	assert.Equal(t, "/", events[0].PS.Cwd, "published state must not change")
	assert.Equal(t, "/tmp", events[1].PS.Cwd)
	assert.Equal(t, "/tmp", find(t, p, testPID).Cwd)
	assert.Equal(t, "/unknown", find(t, p, testPID+1).Cwd)
}

// by has the thread act on behalf of the user.
func by(tid, uid uint32, r ebpftest.Record) ebpftest.Record {
	r.Header.TID, r.Task.UID = tid, uid
	return r
}

// A thread that changes the user leaves the others alone. The main one stands for the
// process, but the events have the user of the thread that has caused them.
func TestCredentialsOfThreads(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	f.baseline = []ebpftest.Record{procRecord(testPID, 1, second, "smbd", "/bin/smbd", "/", "smbd")}

	const main, worker, idle, unknown = testPID, testPID + 1, testPID + 2, testPID + 3
	kill := killRecord(testPID, second, "smbd")
	setuid := newRecord(event.Setuid, testPID, 1, second, "smbd", uint32(0), uint32(0), uint32(0))
	run(t, p, f,
		threadRecord(testPID, worker, second),
		threadRecord(testPID, idle, second),
		by(worker, 1000, setuid),
		by(worker, 1000, kill),
		by(main, 0, kill),
		// nothing has told about this change
		by(worker, 1001, kill),
		by(worker, 1002, setuid),
		by(main, 1000, setuid),
		by(main, 1000, kill),
		by(idle, 1000, setuid),
		// nobody knows who this one was before
		by(unknown, 7, kill),
		by(unknown, 8, setuid),
		by(worker, 1003, exitRecord(testPID, second, "smbd", 0)),
	)

	var got []string
	for _, evt := range h.all()[2:] {
		got = append(got, fmt.Sprintf("%s by %d", evt.Type, evt.PS.Credentials.RealUID))
	}
	assert.Equal(t, []string{
		"setuid by 0", "kill by 1000", "kill by 0", "kill by 1001", "setuid by 1001",
		"setuid by 0", "kill by 1000", "setuid by 0",
		"kill by 7", "setuid by 1000", "exit by 1003",
	}, got)
}

// The state of the process must not end up with the credentials of a thread, no matter
// what the thread does.
func TestThreadOfAnotherUserChangesProcess(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	f.baseline = []ebpftest.Record{procRecord(testPID, 1, second, "smbd", "/bin/smbd", "/", "smbd")}

	const worker, uid = testPID + 1, 1000
	run(t, p, f,
		by(worker, uid, threadRecord(testPID, worker, second)),
		by(worker, uid, chdirRecord(testPID, second, "/srv")),
		by(worker, uid, mappingRecord(testPID, 1, 1, "/lib/a.so")),
		by(worker, uid, mappingRecord(testPID, 2, 2, "/lib/b.so")),
		by(worker, uid, mappingRecord(testPID, 1, 1, "")),
		by(worker, uid, killRecord(testPID, second, "smbd")),
	)

	proc := find(t, p, testPID)
	assert.Zero(t, proc.Credentials)
	assert.Equal(t, uint32(uid), proc.ThreadCredentials(worker).RealUID)
	assert.Equal(t, "/srv", proc.Cwd)
	require.Len(t, proc.Mmaps, 1)
	assert.Equal(t, "/lib/b.so", proc.Mmaps[0].File)
	last := h.all()[1].PS
	assert.Equal(t, uint32(uid), last.Credentials.RealUID)
	assert.Equal(t, proc.Mmaps, last.Mmaps)
}

// It is the former user who changes to another one, and likewise for the capabilities and
// the session.
func TestChangeOfUserAndSession(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	su := procRecord(testPID, 1, second, "su", "/bin/su", "/", "su")
	su.TaskInfo.TTY = "pts0"
	f.baseline = []ebpftest.Record{su}

	setgid := newRecord(event.Setgid, testPID, 1, second, "su", uint32(100), uint32(100), uint32(100))
	setgid.Task.GID = 100
	setuid := newRecord(event.Setuid, testPID, 1, second, "su", uint32(1000), uint32(1000), uint32(0))
	setuid.Task.UID, setuid.Task.EUID, setuid.Task.GID = 1000, 1000, 100
	capset := newRecord(event.Capset, testPID, 1, second, "su", uint64(1), uint64(3), uint64(0))
	capset.Task = setuid.Task
	capset.Task.CapEffective = 1
	setsid := newRecord(event.Setsid, testPID, 1, second, "su")
	setsid.Task = capset.Task
	setsid.Task.PGID, setsid.Task.SID = testPID, testPID
	// the group and the session belong to the process, so any thread can change them
	setpgid := killRecord(testPID, second, "su")
	setpgid.Task, setpgid.Header.TID = setsid.Task, testPID+1
	setpgid.Task.PGID, setpgid.Task.EUID = 7, 5
	kill := killRecord(testPID, second, "su")
	kill.Task = setpgid.Task
	// only the effective user is another one
	kill.Task.EUID = 2
	// nothing but the capabilities have changed
	drop := kill
	drop.Task.CapEffective = 0

	run(t, p, f, setgid, setuid, capset, setsid, setpgid, kill, drop)

	var got []string
	for _, evt := range h.all() {
		creds := evt.PS.Credentials
		got = append(got, fmt.Sprintf("%s by %d(%d):%d %x in %d:%d %s", evt.Type, creds.RealUID, creds.EffectiveUID, creds.RealGID,
			uint64(creds.CapEffective), evt.PS.PGID, evt.PS.SessionID, evt.PS.TTY))
	}
	assert.Equal(t, []string{
		"setgid by 0(0):0 0 in 0:0 pts/0", "setuid by 0(0):100 0 in 0:0 pts/0",
		"capset by 1000(1000):100 0 in 0:0 pts/0", "setsid by 1000(1000):100 1 in 0:0 pts/0",
		"kill by 1000(5):100 1 in 7:5000000 ", "kill by 1000(2):100 1 in 7:5000000 ", "kill by 1000(2):100 0 in 7:5000000 ",
	}, got)
}

// A lookup is reported when the reply arrives. In the meantime, the process may have
// executed another program, changed its credentials or exited.
func TestLateLookup(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	f.baseline = []ebpftest.Record{procRecord(testPID, 1, second, "curl", "/bin/curl", "/", "curl")}
	run(t, p, f,
		by(testPID, 1000, killRecord(testPID, second, "curl")),
		by(testPID, 500, lookupRecord(testPID, second, "curl")),
		execRecord(testPID, 1, second, "true", "/bin/true", "/", "true"),
		lookupRecord(testPID, second, "curl"),
		after(1, exitRecord(testPID, second, "true", 0)),
		after(1, lookupRecord(testPID, second, "true")),
		lookupRecord(testPID+1, second, "nc"),
	)

	events := h.all()
	require.Len(t, events, 7)
	assert.Equal(t, uint32(500), events[1].PS.Credentials.RealUID)
	assert.Equal(t, "/bin/curl", events[1].GetParamAsString(params.Exe))
	assert.Equal(t, "/bin/curl", events[3].GetParamAsString(params.Exe))
	assert.Equal(t, "/bin/true", events[5].GetParamAsString(params.Exe))

	// nobody knows whether this one is still running
	assert.Equal(t, "nc", events[6].PS.Name)
	assert.Zero(t, p.psnap.Size())
}

func TestMappingState(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	kill := killRecord(testPID, second, "app")
	run(t, p, f,
		forkRecord(testPID, 1, second, "app"),
		mappingRecord(testPID, 1, 2, "/lib/a.so"),
		mappingRecord(testPID, 4, 4, "/lib/b.so"),
		kill,
		forkRecord(testPID+1, testPID, 2*second, "app"),
		mappingRecord(testPID, 2, 4, ""),
		kill,
		execRecord(testPID, 1, second, "true", "/bin/true", "/", "true"),
	)

	a := pstypes.Mmap{BaseAddress: pageSize, Size: 2 * pageSize, Protection: unix.PROT_READ | unix.PROT_EXEC, Type: "PRIVATE", File: "/lib/a.so"}
	b := a
	b.BaseAddress, b.Size, b.File = 4*pageSize, pageSize, "/lib/b.so"
	rest := a
	rest.Size = pageSize

	events := h.all()
	require.Len(t, events, 5, "the mappings aren't published")
	for i, want := range [][]pstypes.Mmap{nil, {a, b}, {a, b}, {rest}, nil} {
		assert.Equal(t, want, events[i].PS.Mmaps, "%s", events[i].Type)
	}
	assert.Equal(t, []pstypes.Mmap{a, b}, find(t, p, testPID+1).Mmaps, "the child has an address space of its own")
}

func TestWantsMmaps(t *testing.T) {
	const (
		mmap    = "evt.name = 'mmap'"
		foreach = "evt.name = 'connect' and foreach(ps._mmaps, $m, $m.path imatches '/tmp/*')"
	)
	for name, tt := range map[string]struct {
		filter string
		rules  []string
		want   bool
	}{
		"events without a filter": {"", nil, false},
		"filter refers to them":   {foreach, nil, true},
		"filter doesn't":          {mmap, nil, false},
		"one of the rules does":   {"", []string{mmap, foreach}, true},
		"none of the rules does":  {"", []string{mmap}, false},
		"rule in spite of filter": {mmap, []string{foreach}, true},
	} {
		t.Run(name, func(t *testing.T) {
			p, _ := newTestProbe(t, testConfig())
			if tt.filter != "" {
				require.NoError(t, p.SetFilter(newFilter(t, tt.filter)))
			}
			if tt.rules != nil {
				applyRules(t, p, tt.rules...)
			}
			assert.Equal(t, tt.want, p.wantsMmaps(p.GetRuleSet()))
		})
	}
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
	assert.Empty(t, events[1].PS.Exe, "the program of the previous process must not leak")
	assert.True(t, p.missed.Load(), "a scan has to complete the state")
}

// The scan is merged by the sink, once it handled the events that precede it. Until
// then, the events are attributed to what the process was running last.
func TestRepairIsMergedInOrder(t *testing.T) {
	tests := map[string]struct {
		known  []ebpftest.Record
		former string
	}{
		"creation missed":  {},
		"execution missed": {[]ebpftest.Record{procRecord(testPID, 1, second, "sh", "/bin/sh", "/", "sh")}, "/bin/sh"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			p, _ := newTestProbe(t, testConfig())
			h := &recorder{}
			p.AddEventHandler(h)
			p.psnap.Merge(scanOf(t, p, 0, 0, tt.known...))
			p.startPipeline()

			send(t, p, after(1, killRecord(testPID, second, "app")))
			require.Eventually(t, func() bool { return len(h.all()) == 1 }, 5*time.Second, time.Millisecond)

			now := p.clock.Now()
			p.repair.Store(scanOf(t, p, now, now, after(1, procRecord(testPID, 1, second, "app", "/bin/app", "/", "app"))))
			time.Sleep(time.Millisecond)
			send(t, p, after(1, killRecord(testPID, second, "app")))
			require.NoError(t, p.Close())

			events := h.all()
			require.Len(t, events, 2)
			assert.Equal(t, tt.former, events[0].PS.Exe)
			assert.Equal(t, "/bin/app", events[1].PS.Exe)
			assert.Nil(t, p.repair.Load())
			assert.Equal(t, uint64(1), p.stats.ProcessResyncs.Load())
		})
	}
}

// kernelModel imitates the processes of a system. Whatever happens is described by
// the record the programs would report.
type kernelModel struct {
	rnd *rand.Rand
	now uint64
	// nested tells that the sensor runs in a PID namespace. A scan can't tell whether the
	// processes it misses run outside of it.
	nested bool
	procs  map[uint32]*modelProc
	// exits holds the time at which the last process with the identifier exited
	exits map[uint32]uint64
	// lookups wait for a reply
	lookups []modelLookup
}

// modelLookup is a DNS lookup of the process in the state it had then.
type modelLookup struct {
	proc modelProc
	rec  ebpftest.Record
}

type modelProc struct {
	main               modelThread
	pid, ppid, creator uint32
	sid                uint32
	start, execID      uint64
	exe, cwd, tty      string
	ino                uint64 // every execution runs another file
	creatorStart       uint64
	creatorExe         string
	threads            []modelThread // all but the main one
	memory             [modelPages]string
	createdAt          uint64
	// the probe can't tell who created the process if the event was lost
	creatorUnsure bool
	// the probe wasn't sure about the memory of the parent when it created the process
	memoryUnsure bool
}

// modelThread is a thread, which may act on behalf of another user than the rest.
type modelThread struct {
	tid, uid uint32
	// when the user last changed. In case of the main thread, this includes the session
	idsAt uint64
	// the probe doesn't know in which order a scan and the events saw the changes
	idsUnsure bool
}

// merged tells the process that the scan was merged.
func (proc *modelProc) merged(scan *ps.Scan) {
	proc.memoryUnsure = proc.memoryUnsure && proc.createdAt >= scan.Start
	proc.main.idsUnsure = proc.main.idsAt >= scan.Start
	for i := range proc.threads {
		proc.threads[i].idsUnsure = proc.threads[i].idsAt >= scan.Start
	}
}

// modelIDs is the number of identifiers that processes and threads share. It is small
// to have them reused often. The memory is small to have the mappings replace each other. Its
// first page holds the program.
const (
	modelIDs   = 48
	modelPages = 10
)

func newKernelModel(seed uint64) *kernelModel {
	k := &kernelModel{rnd: rand.New(rand.NewPCG(seed, 0)), now: second, nested: seed%2 != 0, exits: make(map[uint32]uint64)}
	k.procs = map[uint32]*modelProc{testPID: {
		pid: testPID, main: modelThread{tid: testPID}, start: 1, execID: 1, exe: "/sbin/init", ino: 1, cwd: "/",
		memory: [modelPages]string{"/sbin/init"},
	}}
	return k
}

// owner returns the process that goes by the identifier, or has a thread that does.
func (k *kernelModel) owner(id uint32) *modelProc {
	for _, proc := range k.procs {
		if proc.pid == id || slices.ContainsFunc(proc.threads, func(thread modelThread) bool { return thread.tid == id }) {
			return proc
		}
	}
	return nil
}

// anyThread returns one of the threads, which may be the main one.
func (k *kernelModel) anyThread(proc *modelProc) *modelThread {
	if i := k.rnd.IntN(len(proc.threads) + 1); i > 0 {
		return &proc.threads[i-1]
	}
	return &proc.main
}

func (k *kernelModel) record(proc *modelProc, thread *modelThread, typ event.Type, pars ...any) ebpftest.Record {
	rec := by(thread.tid, thread.uid, newRecord(typ, proc.pid, proc.ppid, proc.start, path.Base(proc.exe), pars...))
	rec.Header.Timestamp, rec.Task.SID, rec.Task.ExecID = k.now, proc.sid, proc.execID
	return rec
}

func (k *kernelModel) recordTaskInfo(proc *modelProc, typ event.Type, pars ...any) ebpftest.Record {
	rec := k.record(proc, &proc.main, typ, pars...)
	rec.TaskInfo = &ebpftest.TaskInfo{Exe: proc.exe, Args: []string{proc.exe}, Cwd: proc.cwd, TTY: proc.tty}
	if typ != event.Clone {
		rec.TaskInfo.ExeIno = proc.ino
	}
	if parent := k.procs[proc.ppid]; parent != nil {
		rec.TaskInfo.ParentStartBootTime = parent.start
	}
	return rec
}

// visit returns what the task iterator reports for the identifier, if it is in use.
func (k *kernelModel) visit(id uint32) (rec ebpftest.Record, ok bool) {
	proc := k.owner(id)
	switch {
	case proc == nil:
		return rec, false
	case proc.pid == id:
		return k.recordTaskInfo(proc, event.Type(ebpf.RecordProcess)), true
	}
	i := slices.IndexFunc(proc.threads, func(thread modelThread) bool { return thread.tid == id })
	return k.record(proc, &proc.threads[i], event.Type(ebpf.RecordThread)), true
}

// step has a random process do something.
func (k *kernelModel) step() (*modelProc, ebpftest.Record) {
	k.now += 10
	pids := slices.Sorted(maps.Keys(k.procs))
	proc := k.procs[pids[k.rnd.IntN(len(pids))]]
	id := testPID + uint32(k.rnd.IntN(modelIDs))

	switch k.rnd.IntN(12) {
	case 0, 1:
		if k.owner(id) != nil {
			break
		}
		child := *proc
		child.pid, child.ppid, child.createdAt = id, proc.pid, k.now
		child.main = modelThread{tid: id, uid: k.anyThread(proc).uid}
		child.creator, child.creatorStart, child.creatorExe = proc.pid, proc.start, proc.exe
		// the kernel takes the start time a while before it reports the process, but
		// after the identifier has become available
		child.start = max(proc.start+1, k.exits[id]+1, k.now-uint64(k.rnd.IntN(30)))
		child.threads, child.creatorUnsure = nil, false
		k.procs[id] = &child
		rec := k.recordTaskInfo(&child, event.Clone, uint64(unix.SIGCHLD))
		rec.Header.Ret = int64(id)
		return &child, rec
	case 2:
		proc.execID++
		proc.exe, proc.ino = "/bin/"+strconv.Itoa(k.rnd.IntN(3)), k.now
		proc.tty = []string{"", "tty1", proc.tty}[k.rnd.IntN(3)]
		// the thread that executes the program takes the place of the main one
		proc.main = modelThread{tid: proc.pid, uid: k.anyThread(proc).uid}
		proc.threads = nil
		proc.memory, proc.memoryUnsure = [modelPages]string{proc.exe}, false
		return proc, k.recordTaskInfo(proc, event.Execve)
	case 3:
		proc.cwd = "/" + strconv.Itoa(k.rnd.IntN(3))
		return proc, k.record(proc, k.anyThread(proc), event.Chdir, proc.cwd)
	case 4:
		if k.owner(id) != nil {
			break
		}
		thread := modelThread{tid: id, uid: k.anyThread(proc).uid}
		proc.threads = append(slices.Clone(proc.threads), thread)
		rec := k.record(proc, &thread, event.Clone, uint64(unix.CLONE_THREAD))
		rec.Header.Ret = int64(id)
		return proc, rec
	case 5:
		if len(proc.threads) == 0 {
			break
		}
		rec := k.record(proc, &proc.threads[0], event.ExitThread)
		proc.threads = proc.threads[1:]
		return proc, rec
	case 6, 7:
		if proc.pid == testPID {
			break
		}
		delete(k.procs, proc.pid)
		k.exits[proc.pid] = k.now
		for _, child := range k.procs {
			if child.ppid == proc.pid {
				child.ppid = testPID
			}
		}
		return proc, k.record(proc, k.anyThread(proc), event.Exit)
	case 8:
		k.lookups = append(k.lookups, modelLookup{*proc, k.record(proc, k.anyThread(proc), event.DNSLookup, lookupParams...)})
		if len(k.lookups) < 5 {
			break
		}
		// the reply to an earlier query arrives
		done := k.lookups[0]
		k.lookups = k.lookups[1:]
		done.rec.Header.Timestamp = k.now
		return &done.proc, done.rec
	case 9, 10:
		first := 1 + k.rnd.Uint64N(modelPages-1)
		last := first + k.rnd.Uint64N(modelPages-first)
		file := []string{"", "/lib/a.so", "/lib/b.so"}[k.rnd.IntN(3)]
		for page := first; page <= last; page++ {
			proc.memory[page] = file
		}
		// the kernel merges adjacent mappings
		for file != "" && proc.memory[first-1] == file {
			first--
		}
		return proc, k.record(proc, k.anyThread(proc), event.Mapping, mappingParams(first, last, file)...)
	}
	proc.threads = slices.Clone(proc.threads)
	thread := k.anyThread(proc)
	thread.uid, thread.idsAt, thread.idsUnsure = uint32(k.rnd.IntN(3)), k.now, false
	if thread == &proc.main && k.rnd.IntN(3) == 0 {
		// there is no way back into a session
		proc.sid, proc.tty = uint32(k.now), ""
	}
	if k.rnd.IntN(2) == 0 {
		return proc, k.record(proc, thread, event.Setuid, thread.uid, thread.uid, thread.uid)
	}
	return proc, k.record(proc, thread, event.Kill, int32(1), int32(0))
}

// diff describes how the state of the process differs from the kernel.
func (k *kernelModel) diff(want *modelProc, got *pstypes.PS) string {
	switch {
	case got.StartBootTime != want.start:
		return "another process"
	case got.ExecID != want.execID || got.Exe != want.exe:
		return "another program"
	case got.ExeInode.Ino != 0 && got.ExeInode.Ino != want.ino:
		return "another executable"
	case got.Cwd != want.cwd:
		return "another working directory"
	case !want.main.idsUnsure && (got.SessionID != want.sid || got.TTY != want.tty):
		return "another session or terminal"
	case !want.creatorUnsure && got.Ppid != want.creator:
		return "another parent"
	case got.Parent != nil && (got.Parent.PID != got.Ppid || got.Parent.StartBootTime >= got.StartBootTime):
		return "linked to another process"
	case !want.memoryUnsure && memoryOf(got) != want.memory:
		return "another memory"
	case got.Threads.Len() != len(want.threads):
		return "another number of threads"
	}
	for _, thread := range want.threads {
		known, ok := got.Threads.Get(thread.tid)
		if !ok {
			return "other threads"
		}
		if !thread.idsUnsure && known.Credentials.RealUID != thread.uid {
			return "another user of a thread"
		}
	}
	return ""
}

// memoryOf returns the file in every page of the process. The model leaves out the event that
// reports the mapping of the program itself.
func memoryOf(proc *pstypes.PS) (memory [modelPages]string) {
	for _, m := range proc.Mmaps {
		first := m.BaseAddress.Uint64() / pageSize
		for page := first; page < first+m.Size/pageSize; page++ {
			memory[page] = m.File
		}
	}
	memory[0] = proc.Exe
	return memory
}

// misattributed describes what the state of an event gets wrong about the process and
// its creator. It may lack something if events were lost, but it must not be wrong.
func (k *kernelModel) misattributed(want *modelProc, got *pstypes.PS) string {
	switch parent := got.Parent; {
	case got.PID != want.pid || got.StartBootTime != want.start:
		return "another process"
	case want.creatorUnsure || parent == nil:
		return ""
	case parent.PID != want.creator || parent.StartBootTime != want.creatorStart:
		return "another creator"
	case !parent.IsPartial() && parent.Exe != want.creatorExe || parent.Name != path.Base(want.creatorExe):
		return "another program of the creator"
	}
	return ""
}

// ran reports whether the process was running the program its state tells.
func (proc *modelProc) ran(got *pstypes.PS) bool {
	return (got.IsPartial() || got.Exe == proc.exe) && got.Name == path.Base(proc.exe)
}

// tellsProgram reports whether the record itself says which program it is about.
func tellsProgram(rec ebpftest.Record) bool {
	return rec.TaskInfo != nil || rec.Header.Type == uint16(event.DNSLookup)
}

// isFork reports whether the record is about the creation of a process.
func isFork(rec ebpftest.Record) bool {
	return rec.Header.Type == uint16(event.Clone) && rec.TaskInfo != nil
}

// isBy reports whether the event has the user of the thread that has caused it. The change
// to another user is up to the former one.
func isBy(rec ebpftest.Record, evt *event.Event) bool {
	return evt.Type == event.Setuid || evt.PS.Credentials.RealUID == rec.Task.UID
}

// capture scans the processes and threads one after the other, while they keep
// changing.
func (k *kernelModel) capture(t *testing.T, mapper *ps.Mapper, meanwhile func()) *ps.Scan {
	t.Helper()
	scan := ps.NewScan(mapper)
	k.now++
	scan.Start, scan.Complete, scan.HasMmaps = k.now, !k.nested, true
	for id := testPID; id < testPID+modelIDs; id++ {
		k.now++
		if rec, ok := k.visit(id); ok {
			require.NoError(t, scan.Add(rec.Decode(t)))
		}
		if k.rnd.IntN(4) == 0 {
			meanwhile()
		}
	}
	for id := testPID; id < testPID+modelIDs; id++ {
		k.now++
		if proc := k.procs[id]; proc != nil {
			for page, file := range proc.memory {
				if file != "" {
					rec := k.record(proc, &proc.main, event.Mapping, mappingParams(uint64(page), uint64(page), file)...)
					require.NoError(t, scan.AddMmap(rec.Decode(t)))
				}
			}
		}
		if k.rnd.IntN(4) == 0 {
			meanwhile()
		}
	}
	k.now++
	scan.End = k.now
	return scan
}

// isInNamespace reports whether the state gives away that the process runs in the PID
// namespace of the sensor.
func (k *kernelModel) isInNamespace(proc *pstypes.PS) bool {
	for p := proc.Parent; p != nil; p = p.Parent {
		if running := k.procs[p.PID]; running != nil && running.start == p.StartBootTime {
			return true
		}
	}
	return false
}

// verify compares the state of all processes with the kernel.
func (k *kernelModel) verify(t *testing.T, p *Probe) {
	t.Helper()
	for pid := testPID; pid < testPID+modelIDs; pid++ {
		got, ok := p.psnap.Find(pid)
		want := k.procs[pid]
		switch {
		case want == nil:
			require.Falsef(t, ok && (!k.nested || k.isInNamespace(got)), "process %d is gone at %d", pid, k.now)
		case !ok:
			t.Fatalf("process %d is missing at %d", pid, k.now)
		default:
			require.Emptyf(t, k.diff(want, got), "process %d at %d", pid, k.now)
			require.Truef(t, want.main.idsUnsure || got.Credentials.RealUID == want.main.uid, "user of process %d at %d", pid, k.now)
		}
	}
}

func newConvergenceTest(t *testing.T, seed uint64) (*kernelModel, *Probe, func(ebpftest.Record) *event.Event) {
	p, _ := newTestProbe(t, testConfig())
	k := newKernelModel(seed)
	// nothing is known about the processes that ran before the probe
	for range 300 {
		k.step()
	}
	for _, proc := range k.procs {
		proc.creatorUnsure = true
	}
	k.lookups = nil
	return k, p, func(rec ebpftest.Record) *event.Event {
		evt := &event.Event{}
		require.NoError(t, p.parse(evt, rec.Decode(t)))
		p.Handle(evt)
		return evt
	}
}

// The events that happen while the probe captures the running processes gather in
// the ring buffer. They are handled afterwards, although the state is newer.
func TestStateConvergesAfterStart(t *testing.T) {
	type happening struct {
		proc modelProc
		rec  ebpftest.Record
	}
	for seed := range uint64(500) {
		k, p, handle := newConvergenceTest(t, seed)
		var backlog []happening
		p.psnap.Merge(k.capture(t, p.mapper, func() {
			for range 5 {
				proc, rec := k.step()
				// by the time the event is handled, the parent may have changed its memory
				proc.memoryUnsure = proc.memoryUnsure || isFork(rec)
				backlog = append(backlog, happening{*proc, rec})
			}
		}))
		for _, h := range backlog {
			evt := handle(h.rec)
			require.Emptyf(t, k.misattributed(&h.proc, evt.PS), "%s of process %d", evt.Type, evt.PID)
			require.Truef(t, isBy(h.rec, evt), "%s of process %d has another user", evt.Type, evt.PID)
			// the scan may know about a later execution already
			if tellsProgram(h.rec) || evt.PS.ExecID <= h.proc.execID {
				require.Truef(t, h.proc.ran(evt.PS), "%s of process %d blames %s", evt.Type, evt.PID, evt.PS.Exe)
			}
			if h.rec.TaskInfo != nil {
				require.Emptyf(t, k.diff(&h.proc, evt.PS), "%s of process %d", evt.Type, evt.PID)
			}
		}
		k.verify(t, p)

		// the second scan settles the rest
		p.psnap.Merge(k.capture(t, p.mapper, func() {}))
		for _, proc := range k.procs {
			proc.memoryUnsure = false
		}
		k.verify(t, p)
	}
}

// Whatever gets lost and whenever a scan runs, the state agrees with the kernel as
// soon as a scan that started after the last loss was merged.
func TestStateConvergesAfterLoss(t *testing.T) {
	for seed := range uint64(32) {
		t.Run(strconv.FormatUint(seed, 10), func(t *testing.T) {
			t.Parallel()
			k, p, handle := newConvergenceTest(t, seed)
			p.psnap.Merge(k.capture(t, p.mapper, func() {}))
			var (
				lostAt  uint64
				scan    *ps.Scan // waits to be merged
				stale   bool
				repairs int
			)
			act := func() {
				proc, rec := k.step()
				proc.memoryUnsure = proc.memoryUnsure || stale && isFork(rec)
				if k.rnd.IntN(40) == 0 {
					lostAt, stale = k.now, true
					proc.creatorUnsure = proc.creatorUnsure || rec.Header.Type == uint16(event.Clone)
					return
				}
				evt := handle(rec)
				require.Emptyf(t, k.misattributed(proc, evt.PS), "%s at %d", evt.Type, k.now)
				require.LessOrEqual(t, evt.PS.ExecID, proc.execID)
				require.Truef(t, isBy(rec, evt), "%s at %d has another user", evt.Type, k.now)
				if tellsProgram(rec) {
					require.Truef(t, proc.ran(evt.PS), "%s at %d blames %s", evt.Type, k.now, evt.PS.Exe)
				}
				if scan != nil && p.repair.Load() == nil {
					proc.merged(scan)
					for _, proc := range k.procs {
						proc.merged(scan)
					}
					if scan.Start > lostAt && stale {
						stale = false
						repairs++
					}
					scan = nil
				}
				if stale {
					return
				}
				require.Truef(t, proc.ran(evt.PS), "%s at %d blames %s", evt.Type, k.now, evt.PS.Exe)
				if evt.Type != event.DNSLookup && evt.Type != event.Setuid {
					require.Emptyf(t, k.diff(proc, evt.PS), "%s at %d", evt.Type, k.now)
				}
				k.verify(t, p)
			}
			for range 3000 {
				if scan == nil && k.rnd.IntN(100) == 0 {
					scan = k.capture(t, p.mapper, act)
					p.repair.Store(scan)
				}
				act()
			}
			assert.Greater(t, repairs, 5, "the state was hardly ever repaired")
		})
	}
}

func TestFilter(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	c := &recorder{types: event.AllTypes()}
	require.NoError(t, p.SetFilter(newFilter(t, "evt.name = 'kill'")))
	require.NoError(t, p.AddEventConsumer(c))

	run(t, p, f, forkRecord(testPID, 1, second, "sh"), killRecord(testPID, second, "sh"))

	events := c.all()
	require.Len(t, events, 1)
	assert.Equal(t, event.Kill, events[0].Type)
	find(t, p, testPID)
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
	cfg.EventSource.ExcludedProcesses = []string{"noisy"}
	cfg.EventSource.ExcludedEvents = []string{"clone"}
	cfg.EventSource.Init()
	p, f := newTestProbe(t, cfg)
	h := &recorder{}
	p.AddEventHandler(h)

	self := kernel.SensorPID()
	run(t, p, f,
		forkRecord(testPID, 1, second, "quiet"),
		killRecord(testPID+1, second, "noisy"),
		forkRecord(self, 1, second, "fibratus"),
		killRecord(self, second, "fibratus"),
		killRecord(testPID, second, "quiet"),
		newRecord(event.Unknown, testPID, 1, second, "bogus"),
	)

	events := h.all()
	require.Len(t, events, 1)
	assert.Equal(t, event.Kill, events[0].Type)
	assert.Equal(t, testPID, events[0].PID)
	// they still keep the state current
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
	p.psnap.Merge(scanOf(t, p, 0, 0, f.baseline...))
	p.startPipeline()

	for _, typ := range []event.Type{event.Execve, event.Clone, event.Chdir, event.Kill} {
		require.ErrorIs(t, p.ProcessEvent(newRecord(typ, testPID, 1, second, "x").Decode(t)), event.ErrShortBuffer)
	}
	broken := execRecord(testPID, 1, second, "x", "/bin/x", "/", "x").Decode(t)
	broken.Header.TaskInfo = broken.Header.Len
	require.ErrorIs(t, p.ProcessEvent(broken), event.ErrShortBuffer)
	send(t, p, forkRecord(testPID, 1, second, "sh"))
	require.NoError(t, p.Close())
	assert.Len(t, h.all(), 1)
	assert.Equal(t, uint64(5), p.stats.EventsMalformed.Load())
}

// All events are handled on a single goroutine.
func BenchmarkHandle(b *testing.B) {
	p, err := New(context.Background(), ps.NewSnapshotter(), testConfig(), nil)
	require.NoError(b, err)
	defer p.Close()
	require.NoError(b, p.ApplyRuleSet(nil))
	evt := &event.Event{}
	for _, rec := range []ebpftest.Record{forkRecord(testPID, 1, second, "app"), threadRecord(testPID, testPID+1, second)} {
		evt.Reset()
		require.NoError(b, p.parse(evt, rec.Decode(b)))
		p.Handle(evt)
	}

	for _, bm := range []struct {
		name     string
		tid, uid uint32
	}{{"main_thread", testPID, 0}, {"other_thread", testPID + 1, 0}, {"other_user", testPID + 1, 1000}} {
		b.Run(bm.name, func(b *testing.B) {
			rec := newRecord(event.Openat, testPID, 1, second, "app", "/etc/passwd", int32(unix.AT_FDCWD), uint64(0), uint32(0))
			rec.Header.TID, rec.Task.UID = bm.tid, bm.uid
			evt.Reset()
			require.NoError(b, p.parse(evt, rec.Decode(b)))
			b.ReportAllocs()
			for b.Loop() {
				p.Handle(evt)
			}
		})
	}
}

func BenchmarkProcessEvent(b *testing.B) {
	p, err := New(context.Background(), ps.NewSnapshotter(), testConfig(), nil)
	require.NoError(b, err)
	defer p.Close()
	require.NoError(b, p.ApplyRuleSet(nil))
	p.startPipeline()
	p.psnap.Put(&pstypes.PS{PID: testPID, StartBootTime: second, Exe: "/bin/app"})
	rec := newRecord(event.Openat, testPID, 1, second, "app", "/etc/passwd", int32(unix.AT_FDCWD), uint64(0), uint32(0)).Decode(b)
	b.ReportAllocs()
	for b.Loop() {
		rec.Header.Timestamp = p.clock.Now()
		if err := p.ProcessEvent(rec); err != nil {
			b.Fatal(err)
		}
	}
}
