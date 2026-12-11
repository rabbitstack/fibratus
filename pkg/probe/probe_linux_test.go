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
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/probehandlers"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	sysebpf "github.com/rabbitstack/fibratus/pkg/sys/ebpf"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// feed holds the records the probe observes while it captures the state of the
// running processes. The tests drive the probe through ProcessEvent, exactly as
// the eBPF manager does, so nothing here touches the kernel.
type feed struct {
	baseline []sysebpf.EventRecord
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

// newTestProbe creates a probe with an empty procfs. The probe owns a real
// eBPF manager that is never started, so Close is a no-op for the kernel.
func newTestProbe(t *testing.T, cfg *config.Config) (*Probe, *feed) {
	t.Helper()
	p, err := New(context.Background(), ps.NewSnapshotter(), cfg, nil)
	require.NoError(t, err)
	p.procRoot = t.TempDir()
	t.Cleanup(func() { assert.NoError(t, p.Close()) })
	return p, &feed{}
}

// fakeProc populates the procfs entry of a process.
func fakeProc(t *testing.T, p *Probe, pid uint32, startBootTime uint64, exe, cwd string, args ...string) {
	t.Helper()
	dir := filepath.Join(p.procRoot, strconv.Itoa(int(pid)))
	require.NoError(t, os.RemoveAll(dir))
	require.NoError(t, os.MkdirAll(dir, 0o755))
	require.NoError(t, os.Symlink(exe, filepath.Join(dir, "exe")))
	require.NoError(t, os.Symlink(cwd, filepath.Join(dir, "cwd")))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cmdline"), []byte(strings.Join(args, "\x00")+"\x00"), 0o600))
	stat := fmt.Sprintf("%d (a) b)) S%s %d 0 0\n", pid, strings.Repeat(" 0", 18), startBootTime/nsPerClockTick)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "stat"), []byte(stat), 0o600))
}

const second = uint64(time.Second)

// stamp assigns the reservation time the kernel would. The pipeline orders
// events by it, so records are stamped as they are sent.
func stamp(r sysebpf.EventRecord) sysebpf.EventRecord {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err == nil {
		r.TimestampNs = uint64(ts.Nano())
	}
	return r
}

func record(typ event.Type, pid, ppid uint32, start uint64, comm string) sysebpf.EventRecord {
	r := sysebpf.EventRecord{Type: uint32(typ), PID: pid, TID: pid, TGID: pid, PPID: ppid, StartBootTime: start}
	copy(r.CommBuf[:], comm)
	return r
}

func snapshotRecord(pid, ppid uint32, start uint64, comm string) sysebpf.EventRecord {
	r := record(event.Unknown, pid, ppid, start, comm)
	r.Type = sysebpf.RecordSnapshot
	return r
}

func execRecord(pid, ppid uint32, start uint64, comm, path string) sysebpf.EventRecord {
	r := record(event.Execve, pid, ppid, start, comm)
	copy(r.FilenameBuf[:], path)
	return r
}

func forkRecord(pid, ppid uint32, start uint64, comm string) sysebpf.EventRecord {
	r := record(event.Clone, pid, ppid, start, comm)
	r.Retval = int64(pid)
	return r
}

func threadRecord(pid, tid uint32, start uint64) sysebpf.EventRecord {
	r := record(event.Clone, pid, 1, start, "worker")
	r.TID, r.Retval, r.Flags = tid, int64(pid), unix.CLONE_THREAD
	return r
}

// run starts the delivery of events, replays the baseline followed by the
// records and closes the probe, which delivers everything in flight.
func run(t *testing.T, p *Probe, f *feed, records ...sysebpf.EventRecord) {
	t.Helper()
	p.startPipeline()
	process := func(rec sysebpf.EventRecord) {
		rec = stamp(rec)
		require.NoError(t, p.ProcessEvent(&rec))
	}
	for _, rec := range f.baseline {
		process(rec)
	}
	process(sysebpf.EventRecord{Type: sysebpf.RecordStateCaptured})
	for _, rec := range records {
		process(rec)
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

// Processes captured out of order still have to be connected to their parents,
// and events observed during the capture are replayed against the full state.
func TestStateCaptureAndReplay(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	fakeProc(t, p, testPID+1, 2*second, "/usr/bin/bash", "/root", "bash", "-c", "echo hello world")

	openat := record(event.Openat, testPID+1, testPID, 2*second, "bash")
	copy(openat.FilenameBuf[:], "/etc/passwd")
	// the event precedes the snapshot of its process in the record stream
	f.baseline = []sysebpf.EventRecord{
		openat,
		snapshotRecord(testPID+1, testPID, 2*second, "bash"),
		snapshotRecord(testPID, 0, second, "init"),
	}
	run(t, p, f)

	child := find(t, p, testPID+1)
	assert.Equal(t, "/usr/bin/bash", child.Exe)
	assert.Equal(t, "/root", child.Cwd)
	assert.Equal(t, []string{"bash", "-c", "echo hello world"}, child.Args)
	assert.False(t, child.StartTime.IsZero())
	require.NotNil(t, child.Parent, "parent captured after the child is not linked")
	assert.Equal(t, "init", child.Parent.Name)

	events := h.all()
	require.Len(t, events, 1)
	assert.Same(t, child, events[0].PS)
	assert.Equal(t, "/usr/bin/bash", events[0].GetParamAsString(params.Exe))
}

func TestPendingOverflowGoesLiveWithoutLoss(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	p.maxPending = 2
	h := &recorder{}
	p.AddEventHandler(h)
	for i := range uint32(5) {
		f.baseline = append(f.baseline, forkRecord(testPID+i, 1, second, "sh"))
	}
	// a late snapshot must not override what live events established
	f.baseline = append(f.baseline, snapshotRecord(testPID, 1, second, "stale"))
	run(t, p, f)

	events := h.all()
	require.Len(t, events, 5)
	for i, evt := range events {
		assert.Equal(t, testPID+uint32(i), evt.PID, "events are out of order")
	}
	assert.Equal(t, "sh", find(t, p, testPID).Name)
}

func TestCloseBeforeStateCaptureCompletes(t *testing.T) {
	p, _ := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)

	p.sourceWG.Add(1)
	go p.pipeline.Start()
	rec := stamp(forkRecord(testPID, 1, second, "sh"))
	require.NoError(t, p.ProcessEvent(&rec))
	p.sourceWG.Done()
	require.NoError(t, p.Close())

	assert.Len(t, h.all(), 1)
}

func TestProcessLifecycle(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)

	const parent, child = testPID, testPID + 1
	fakeProc(t, p, parent, second, "/usr/bin/bash", "/home/nedo", "bash")
	f.baseline = []sysebpf.EventRecord{snapshotRecord(parent, 0, second, "bash")}

	exit := record(event.Exit, child, parent, 2*second, "ls")
	exit.Retval = 0x100

	// the child is gone from procfs by the time its records are consumed
	run(t, p, f,
		forkRecord(child, parent, 2*second, "bash"),
		execRecord(child, parent, 2*second, "ls", "/usr/bin/ls"),
		exit,
	)

	events := h.all()
	require.Len(t, events, 3)
	fork, execve, exited := events[0], events[1], events[2]

	assert.Equal(t, "/usr/bin/bash", fork.PS.Exe, "a forked child runs the image of its parent")
	assert.Equal(t, "/home/nedo", fork.PS.Cwd)
	assert.Equal(t, "bash", fork.PS.Cmdline)

	assert.Equal(t, "/usr/bin/ls", execve.PS.Exe)
	assert.Equal(t, "ls", execve.PS.Name)
	assert.Equal(t, "/home/nedo", execve.PS.Cwd, "exec preserves the working directory")
	require.NotNil(t, execve.PS.Parent)
	assert.Equal(t, parent, execve.PS.Parent.PID)

	assert.Same(t, execve.PS, exited.PS)
	assert.Equal(t, "/usr/bin/ls", exited.GetParamAsString(params.Exe))
	assert.Equal(t, int64(0x100), exited.Params.GetInt64ByName(params.ExitStatus))

	_, ok := p.psnap.Find(child)
	assert.False(t, ok)
	assert.False(t, fork.Timestamp.IsZero())
	assert.WithinDuration(t, time.Now(), fork.Timestamp, time.Minute)
	assert.Less(t, fork.Seq, execve.Seq)
}

func TestExecveEnrichment(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	fakeProc(t, p, testPID, second, "/usr/bin/python3.12", "/srv", "python3", "-c", "import os")

	run(t, p, f, execRecord(testPID, 1, second, "python3", "./python3"))

	evt := h.all()[0]
	assert.Equal(t, "/usr/bin/python3.12", evt.GetParamAsString(params.Exe))
	assert.Equal(t, "python3 -c import os", evt.GetParamAsString(params.Cmdline))
	assert.Equal(t, []string{"python3", "-c", "import os"}, evt.PS.Args)
	assert.Equal(t, "/srv", evt.PS.Cwd)
}

// Procfs describes whoever holds the identifier at the time of the read.
func TestExecveEnrichmentRejectsReusedPID(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	fakeProc(t, p, testPID, 90*second, "/usr/bin/impostor", "/", "impostor")

	run(t, p, f, execRecord(testPID, 1, second, "real", "/usr/bin/real"))

	assert.Equal(t, "/usr/bin/real", h.all()[0].PS.Exe)
	assert.Equal(t, "/usr/bin/real", h.all()[0].PS.Cmdline)
}

func TestFailedExecveKeepsImage(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	fakeProc(t, p, testPID, second, "/usr/bin/bash", "/", "bash")
	f.baseline = []sysebpf.EventRecord{snapshotRecord(testPID, 0, second, "bash")}

	failed := execRecord(testPID, 1, second, "bash", "/tmp/missing")
	failed.Retval = -int64(unix.ENOENT)
	run(t, p, f, failed)

	evt := h.all()[0]
	assert.Equal(t, "/tmp/missing", evt.GetParamAsString(params.Exe), "the event reports the attempted path")
	assert.Equal(t, "/usr/bin/bash", evt.PS.Exe)
	assert.Equal(t, "/usr/bin/bash", find(t, p, testPID).Exe)
}

func TestThreadLifecycle(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	f.baseline = []sysebpf.EventRecord{snapshotRecord(testPID, 1, second, "server")}

	gone := record(event.Unknown, testPID, 1, second, "worker")
	gone.Type, gone.TID = sysebpf.RecordThreadExit, testPID+1

	// kernel-created threads carry no clone flags
	iouring := threadRecord(testPID, testPID+3, second)
	iouring.Flags = 0

	run(t, p, f,
		threadRecord(testPID, testPID+1, second),
		threadRecord(testPID, testPID+2, second),
		gone,
		iouring,
	)

	proc := find(t, p, testPID)
	assert.Equal(t, "server", proc.Name, "a thread must not replace its process")
	assert.Len(t, proc.Threads, 2)
	assert.Contains(t, proc.Threads, testPID+2)
	assert.Contains(t, proc.Threads, testPID+3)
}

func TestExecveDiscardsThreadsAndMappings(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	mmap := record(event.Mmap, testPID, 1, second, "old")
	mmap.Retval, mmap.Arg3 = 0x7000, 3

	run(t, p, f,
		forkRecord(testPID, 1, second, "old"),
		threadRecord(testPID, testPID+1, second),
		mmap,
		execRecord(testPID, 1, second, "new", "/bin/new"),
	)

	proc := find(t, p, testPID)
	assert.Empty(t, proc.Threads)
	assert.Empty(t, proc.Mmaps)
}

func TestMmapState(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	mapping := func(addr int64, size uint64, fd int32, flags uint64) sysebpf.EventRecord {
		r := record(event.Mmap, testPID, 1, second, "app")
		r.Retval, r.Arg1, r.Arg3, r.Flags = addr, size, uint64(uint32(fd)), flags
		return r
	}

	run(t, p, f,
		forkRecord(testPID, 1, second, "app"),
		mapping(0x1000, 10, 3, unix.MAP_PRIVATE),
		mapping(0x2000, 10, -1, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS),
		mapping(0x3000, 10, -1, unix.MAP_SHARED),
		mapping(-int64(unix.ENOMEM), 10, 3, unix.MAP_PRIVATE),
		mapping(0x1000, 20, 3, unix.MAP_PRIVATE),
		forkRecord(testPID+1, testPID, 2*second, "app"),
	)

	proc := find(t, p, testPID)
	require.Len(t, proc.Mmaps, 1)
	assert.Equal(t, va.Address(0x1000), proc.Mmaps[0].BaseAddress)
	assert.Equal(t, uint64(20), proc.Mmaps[0].Size)
	assert.Len(t, find(t, p, testPID+1).Mmaps, 1, "the child inherits the address space")
}

// Threads dying concurrently may both report the exit of their process.
func TestDuplicateExitIsDiscarded(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	exit := record(event.Exit, testPID, 1, second, "app")
	other := exit
	other.TID++

	run(t, p, f, forkRecord(testPID, 1, second, "app"), exit, other)

	assert.Len(t, h.all(), 2)
}

func TestStaleExitKeepsNewerProcess(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)

	run(t, p, f,
		forkRecord(testPID, 1, 5*second, "newer"),
		record(event.Exit, testPID, 1, second, "older"),
	)

	assert.Equal(t, "newer", find(t, p, testPID).Name)
	assert.Equal(t, "older", h.all()[1].PS.Name)
}

// The creation of a process can be missed, because the ring buffer overflowed
// or the identifier was reused since.
func TestUnknownProcessIsRecovered(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	h := &recorder{}
	p.AddEventHandler(h)
	fakeProc(t, p, testPID, 7*second, "/usr/sbin/sshd", "/", "sshd", "-D")

	run(t, p, f,
		forkRecord(testPID, 1, second, "previous"),
		record(event.Kill, testPID, 1, 7*second, "sshd"),
		// nothing is left to read for this one
		record(event.Kill, testPID+1, 1, second, "ghost"),
	)

	events := h.all()
	require.Len(t, events, 3)
	assert.Equal(t, "/usr/sbin/sshd", events[1].PS.Exe)
	assert.Equal(t, "sshd -D", events[1].GetParamAsString(params.Cmdline))
	assert.Equal(t, "ghost", events[2].PS.Name)
}

func TestAncestorChainIsBounded(t *testing.T) {
	p, f := newTestProbe(t, testConfig())
	var records []sysebpf.EventRecord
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

	var records []sysebpf.EventRecord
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
		record(event.Prctl, testPID, 1, second, "quiet"),
		record(event.Kill, testPID+1, 1, second, "noisy"),
		forkRecord(self, 1, second, "fibratus"),
		record(event.Kill, self, 1, second, "fibratus"),
		record(event.Kill, testPID, 1, second, "quiet"),
		record(event.MaxEvent, testPID, 1, second, "bogus"),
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
	p.baselined = true
	require.NoError(t, p.Close())
	rec := forkRecord(testPID, 1, second, "sh")
	require.Error(t, p.ProcessEvent(&rec))
}

func TestReadProcOfRunningProcess(t *testing.T) {
	p, _ := newTestProbe(t, testConfig())
	p.procRoot = procRoot

	ticks, err := readStartTicks("/proc/self/stat")
	require.NoError(t, err)

	proc, err := p.readProc(uint32(os.Getpid()), ticks*nsPerClockTick)
	require.NoError(t, err)
	exe, err := os.Executable()
	require.NoError(t, err)
	assert.Equal(t, exe, proc.Exe)
	assert.Equal(t, os.Args, proc.Args)

	_, err = p.readProc(uint32(os.Getpid()), (ticks+100)*nsPerClockTick)
	require.ErrorContains(t, err, "replaced")
}

func TestReadStartTicksRejectsMalformedInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stat")
	for _, content := range []string{"", "1 sh S 0", "1 (sh) S 0"} {
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		_, err := readStartTicks(path)
		assert.Errorf(t, err, "%q", content)
	}
}

func TestExitSetEviction(t *testing.T) {
	var s exitSet
	assert.True(t, s.add(exitKey{pid: 1, start: 1}))
	assert.False(t, s.add(exitKey{pid: 1, start: 1}))
	for i := range uint32(maxRecentExits) {
		assert.True(t, s.add(exitKey{pid: i + 10, start: 1}))
	}
	assert.True(t, s.add(exitKey{pid: 1, start: 1}))
	assert.Len(t, s.seen, maxRecentExits)
}
