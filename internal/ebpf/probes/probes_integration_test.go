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

package probes

import (
	"bytes"
	"fmt"
	"math"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/approver"
	"github.com/rabbitstack/fibratus/internal/ebpf/bytecode"
	"github.com/rabbitstack/fibratus/internal/ebpf/ebpftest"
	"github.com/rabbitstack/fibratus/internal/ebpf/kernel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// record is what the tests need to know about a raw record.
type record struct {
	ebpf.Header
	task     ebpf.Task
	taskInfo ebpftest.TaskInfo
	params   []byte
}

// capture runs the programs and delivers what they report on a channel.
type capture struct {
	manager *ebpf.Manager
	records chan record
	errs    chan error
}

// startManager attaches the probes of the given event types.
func startManager(tb testing.TB, ring ebpf.RingBufferOptions, types ...uint16) *ebpf.Manager {
	tb.Helper()
	require.NoError(tb, kernel.IdentifySensor())
	m := &ebpf.Manager{
		Probes:      All(),
		RingBuffers: []*ebpf.RingBuffer{{Name: EventsRingBuffer, RingBufferOptions: ring}},
	}
	cgroup, err := kernel.TopCgroup()
	require.NoError(tb, err)
	opts, err := Options(cgroup.Path)
	require.NoError(tb, err)
	require.NoError(tb, m.Init(bytes.NewReader(bytecode.Probe), opts))
	tb.Cleanup(func() { assert.NoError(tb, m.Close()) })
	require.NoError(tb, Enable(m, withoutApprovers(types...)))
	require.NoError(tb, m.Start())
	return m
}

// withoutApprovers returns the argument of Enable that lets all events of the given
// types pass.
func withoutApprovers(types ...uint16) map[uint16][]approver.Approver {
	events := make(map[uint16][]approver.Approver, len(types))
	for _, typ := range types {
		events[typ] = nil
	}
	return events
}

func startCapture(t *testing.T, types ...uint16) *capture {
	t.Helper()
	c := &capture{records: make(chan record, 1<<16), errs: make(chan error, 64)}
	c.manager = startManager(t, ebpf.RingBufferOptions{
		RecordHandler: func(rec *ebpf.EventRecord) error {
			params := rec.ReadBytes(ebpf.ParamsOffset, rec.Header.Len-ebpf.ParamsOffset)
			r := record{Header: rec.Header, task: rec.Task, params: bytes.Clone(params)}
			if rec.Header.TaskInfo != 0 {
				r.taskInfo = ebpftest.DecodeTaskInfo(rec)
			}
			c.records <- r
			return nil
		},
		ErrChan: c.errs,
	}, types...)
	return c
}

// await returns the first record that satisfies the predicate.
func (c *capture) await(t *testing.T, what string, match func(record) bool) record {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case rec := <-c.records:
			if match(rec) {
				return rec
			}
		case err := <-c.errs:
			t.Fatalf("reading records: %v", err)
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// executes returns the predicate of the execution of the true command with the
// given argument. The processes are recognised by their arguments, because the
// identifiers in the records belong to the initial namespace.
func executes(marker string) func(record) bool {
	return func(rec record) bool {
		return rec.Type == unix.SYS_EXECVE && len(rec.taskInfo.Args) == 2 && rec.taskInfo.Args[1] == marker
	}
}

func newMarker() string { return strconv.FormatInt(time.Now().UnixNano(), 10) }

// calls returns the predicate of the syscalls made by the test process.
func calls(t *testing.T, types ...uint16) func(record) bool {
	comm, err := os.ReadFile("/proc/self/comm")
	require.NoError(t, err)
	return func(rec record) bool {
		return rec.task.Comm() == strings.TrimSpace(string(comm)) && slices.Contains(types, rec.Type)
	}
}

// createMemfd makes a syscall that the Go runtime never makes on its own. It returns the
// predicate of the record, which nobody else on the machine can satisfy.
func createMemfd(t *testing.T) func(record) bool {
	t.Helper()
	name := newMarker()
	fd, err := unix.MemfdCreate(name, 0)
	require.NoError(t, err)
	require.NoError(t, unix.Close(fd))
	return func(rec record) bool {
		return rec.Type == unix.SYS_MEMFD_CREATE && bytes.HasPrefix(rec.params, []byte(name+"\x00"))
	}
}

func TestTaskIterator(t *testing.T) {
	c := startCapture(t)

	wd, err := os.Getwd()
	require.NoError(t, err)
	exe, err := os.Executable()
	require.NoError(t, err)
	loginUID := uint64(math.MaxUint32)
	if b, err := os.ReadFile("/proc/self/loginuid"); err == nil {
		loginUID, err = strconv.ParseUint(string(b), 10, 32)
		require.NoError(t, err)
	}

	// every run has to start over
	for range 3 {
		var self *ebpftest.TaskInfo
		var task ebpf.Task
		threads := 0
		require.NoError(t, c.manager.RunIterator(TaskIterator, func(rec *ebpf.EventRecord) error {
			own := rec.Header.PID == kernel.SensorPID()
			assert.Equal(t, own, rec.Header.Ret == int64(os.Getpid()))
			switch rec.Header.Type {
			case ebpf.RecordProcess:
				if own {
					info := ebpftest.DecodeTaskInfo(rec)
					self, task = &info, rec.Task
					assert.Equal(t, rec.Header.PID, rec.Header.TID)
				}
			case ebpf.RecordThread:
				assert.Zero(t, rec.Header.TaskInfo)
				if own {
					threads++
				}
			}
			return nil
		}))
		require.NotNil(t, self, "the test process is missing")
		assert.Positive(t, threads)
		assert.Equal(t, exe, self.Exe)
		assert.Equal(t, os.Args, self.Args)
		assert.Equal(t, os.Environ(), self.Envs)
		assert.Equal(t, wd, self.Cwd)
		assert.NotZero(t, self.CapEffective)
		assert.NotZero(t, task.ExecID)
		assert.NotZero(t, self.ParentStartBootTime)
		assert.LessOrEqual(t, self.ParentStartBootTime, task.StartBootTime)
		assert.Equal(t, uint32(loginUID), self.LoginUID)
	}
}

func TestProcessLifecycle(t *testing.T) {
	c := startCapture(t)

	marker := newMarker()
	cmd := exec.Command("true", marker)
	require.NoError(t, cmd.Run())

	// the fork has gone by once the execution shows up, hence the records are kept
	var seen []record
	execve := c.await(t, "exec", func(rec record) bool {
		seen = append(seen, rec)
		return executes(marker)(rec)
	})
	exit := c.await(t, "exit", func(rec record) bool {
		return rec.Type == unix.SYS_EXIT_GROUP && rec.PID == execve.PID
	})
	var fork record
	for _, rec := range seen {
		if rec.Type == unix.SYS_CLONE && rec.PID == execve.PID && rec.TID == execve.PID {
			fork = rec
		}
	}

	assert.Equal(t, int64(cmd.Process.Pid), fork.Ret)
	assert.Equal(t, kernel.InInitialPIDNamespace(), fork.Ret == int64(fork.PID))
	assert.Equal(t, kernel.SensorPID(), fork.PPID)
	assert.Equal(t, fork.task.ExecID+1, execve.task.ExecID)
	assert.Equal(t, execve.task.ExecID, exit.task.ExecID)
	assert.NotZero(t, fork.taskInfo.ParentStartBootTime)
	assert.Equal(t, fork.taskInfo.ParentStartBootTime, execve.taskInfo.ParentStartBootTime)
	assert.Less(t, fork.taskInfo.ParentStartBootTime, fork.task.StartBootTime)
	assert.Empty(t, fork.taskInfo.Envs, "the environment is inherited")
	assert.Equal(t, cmd.Environ(), execve.taskInfo.Envs)
	assert.Equal(t, uint16(unix.SYS_EXECVE), execve.Syscall)
	assert.Equal(t, uint16(unix.SYS_EXIT_GROUP), exit.Syscall)

	assert.Equal(t, "true", execve.task.Comm())
	assert.NotZero(t, execve.task.StartBootTime)
	assert.Equal(t, execve.task.StartBootTime, fork.task.StartBootTime)
	assert.Equal(t, execve.task.StartBootTime, exit.task.StartBootTime)
	assert.LessOrEqual(t, fork.Timestamp, execve.Timestamp)
	assert.LessOrEqual(t, execve.Timestamp, exit.Timestamp)
}

func TestOnlySelectedSyscallsAreObserved(t *testing.T) {
	c := startCapture(t, unix.SYS_MEMFD_CREATE)

	open := func() {
		f, err := os.Open(os.DevNull)
		require.NoError(t, err)
		require.NoError(t, f.Close())
	}
	both := calls(t, unix.SYS_MEMFD_CREATE, unix.SYS_OPENAT)

	open()
	createMemfd(t)
	assert.Equal(t, uint16(unix.SYS_MEMFD_CREATE), c.await(t, "syscall", both).Type)

	require.NoError(t, Enable(c.manager, withoutApprovers(unix.SYS_OPENAT)))
	createMemfd(t)
	open()
	assert.Equal(t, uint16(unix.SYS_OPENAT), c.await(t, "syscall", both).Type)

	stats, err := c.manager.Stats()
	require.NoError(t, err)
	assert.Zero(t, stats.Lost())
}

// The process state depends on events nobody may have asked for. They are reported
// nevertheless, but the attempts that failed are not.
func TestStateEvents(t *testing.T) {
	c := startCapture(t)

	for _, enabled := range [][]uint16{nil, {unix.SYS_EXECVE}, {unix.SYS_EXIT_GROUP, unix.SYS_CLONE}} {
		require.NoError(t, Enable(c.manager, withoutApprovers(enabled...)))
		marker := newMarker()
		require.NoError(t, exec.Command("sh", "-c", "exec 2>&-; (exec /missing); exec true "+marker).Run())

		var execve record
		var failed bool
		var seen []record
		c.await(t, "exit", func(rec record) bool {
			seen = append(seen, rec)
			failed = failed || rec.Type == unix.SYS_EXECVE && bytes.HasPrefix(rec.params, []byte("/missing\x00"))
			if executes(marker)(rec) {
				execve = rec
			}
			return rec.Type == unix.SYS_EXIT_GROUP && rec.PID == execve.PID
		})
		types := make(map[uint16]struct{})
		for _, rec := range seen {
			if rec.PID == execve.PID {
				types[rec.Type] = struct{}{}
			}
		}
		assert.Contains(t, types, uint16(unix.SYS_CLONE))
		assert.Contains(t, types, uint16(unix.SYS_EXECVE))
		assert.Equal(t, slices.Contains(enabled, unix.SYS_EXECVE), failed)
	}
}

// The sensor makes syscalls to deliver the events. If they were reported, they
// would keep it busy forever.
func TestSyscallsOfSensorAreNotObserved(t *testing.T) {
	c := startCapture(t, unix.SYS_MEMFD_CREATE)
	require.NoError(t, FilterPID(c.manager, kernel.SensorPID()))

	own := createMemfd(t)
	marker := newMarker()
	require.NoError(t, exec.Command("true", marker).Run())
	c.await(t, "exec", func(rec record) bool {
		assert.False(t, own(rec))
		return executes(marker)(rec)
	})
}

// Nobody gets to hide behind the identifier of a filtered process.
func TestFilterEndsWithProcess(t *testing.T) {
	c := startCapture(t)
	marker := newMarker()
	cmd := exec.Command("sh", "-c", "read -r _; exec sleep 60", marker)
	in, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	sh := c.await(t, "exec of sh", func(rec record) bool { return slices.Contains(rec.taskInfo.Args, marker) && rec.task.Comm() == "sh" })

	filtered, err := c.manager.GetMap(pidFilterMap)
	require.NoError(t, err)
	filter := func() {
		require.NoError(t, FilterPID(c.manager, sh.PID))
		require.NoError(t, filtered.Lookup(sh.PID, new(uint8)))
	}
	awaitNext := func(what string, typ uint16) {
		c.await(t, what, func(rec record) bool { return rec.PID == sh.PID && rec.Type == typ })
		require.ErrorIs(t, filtered.Lookup(sh.PID, new(uint8)), cebpf.ErrKeyNotExist)
	}

	filter()
	require.NoError(t, in.Close())
	awaitNext("exec of sleep", unix.SYS_EXECVE)
	filter()
	require.NoError(t, cmd.Process.Kill())
	awaitNext("exit", unix.SYS_EXIT_GROUP)
}

// Close has to hand over the records that are still in the ring buffer.
func TestCloseDrainsRingBuffer(t *testing.T) {
	c := startCapture(t)

	marker := newMarker()
	require.NoError(t, exec.Command("true", marker).Run())
	require.NoError(t, c.manager.Close())
	close(c.records)

	var pid uint32
	var exited bool
	for rec := range c.records {
		if executes(marker)(rec) {
			pid = rec.PID
		}
		exited = exited || (rec.Type == unix.SYS_EXIT_GROUP && rec.PID == pid && pid != 0)
	}
	assert.True(t, exited)
	require.NoError(t, c.manager.Close())
}

// BenchmarkSyscallOverhead measures how much the programs slow down the syscalls
// of a workload, depending on whether somebody is interested in them.
func BenchmarkSyscallOverhead(b *testing.B) {
	file, err := unix.BytePtrFromString("/usr/lib/os-release")
	require.NoError(b, err)
	calls := map[string]func(){
		"getppid": func() { _, _, _ = syscall.RawSyscall(unix.SYS_GETPPID, 0, 0, 0) },
		"open+close": func() {
			cwd := unix.AT_FDCWD
			fd, _, _ := syscall.RawSyscall6(unix.SYS_OPENAT, uintptr(cwd), uintptr(unsafe.Pointer(file)), unix.O_RDONLY, 0, 0, 0)
			_, _, _ = syscall.RawSyscall(unix.SYS_CLOSE, fd, 0, 0)
		},
	}
	run := func(b *testing.B) {
		for _, name := range []string{"getppid", "open+close"} {
			b.Run(name, func(b *testing.B) {
				for b.Loop() {
					calls[name]()
				}
			})
		}
	}

	// the approvers of 100 rules, one of which may be interested in the file
	approvers := func(last approver.Condition) map[uint16][]approver.Approver {
		var approvers []approver.Approver
		for i := range 99 {
			pattern := fmt.Sprintf("/home/*/.config/app%d/*", i)
			approvers = append(approvers, approver.Approver{{Attribute: approver.FilePath, Values: approver.Strings{{Text: pattern}}}})
		}
		return map[uint16][]approver.Approver{unix.SYS_OPENAT: append(approvers, approver.Approver{last})}
	}
	path := func(p string) approver.Condition {
		return approver.Condition{Attribute: approver.FilePath, Values: approver.Strings{{Text: p}}}
	}
	var truncates approver.Flags
	truncates.Accept(1, unix.O_TRUNC>>8)
	flags := approver.Condition{Attribute: approver.FileFlags, Values: truncates}

	b.Run("detached", run)
	for _, bb := range []struct {
		name   string
		events map[uint16][]approver.Approver
	}{
		{"attached", withoutApprovers(unix.SYS_KILL)},
		{"reported", withoutApprovers(unix.SYS_OPENAT)},
		{"approved", approvers(path("*/os-release"))},
		{"rejected-by-path", approvers(path("*/passwd"))},
		{"rejected-by-flags", map[uint16][]approver.Approver{unix.SYS_OPENAT: {{flags}}}},
	} {
		b.Run(bb.name, func(b *testing.B) { benchmarkAttached(b, bb.events, run) })
	}
}

// The dynamic loader changes the protection of memory several times per execution, so
// calls that no rule asks for have to be cheap.
func BenchmarkMprotectOverhead(b *testing.B) {
	page, err := unix.Mmap(-1, 0, unix.Getpagesize(), unix.PROT_READ, unix.MAP_PRIVATE|unix.MAP_ANON)
	require.NoError(b, err)
	b.Cleanup(func() { assert.NoError(b, unix.Munmap(page)) })
	run := func(b *testing.B) {
		for b.Loop() {
			_, _, _ = syscall.RawSyscall(unix.SYS_MPROTECT, uintptr(unsafe.Pointer(&page[0])), uintptr(len(page)), unix.PROT_READ)
		}
	}
	var executable approver.Flags
	executable.Accept(0, unix.PROT_EXEC)
	protection := approver.Condition{Attribute: approver.MemProtection, Values: executable}

	b.Run("detached", run)
	for _, bb := range []struct {
		name   string
		events map[uint16][]approver.Approver
	}{
		{"attached", withoutApprovers(unix.SYS_KILL)},
		{"reported", withoutApprovers(unix.SYS_MPROTECT)},
		{"rejected", map[uint16][]approver.Approver{unix.SYS_MPROTECT: {{protection}}}},
	} {
		b.Run(bb.name, func(b *testing.B) { benchmarkAttached(b, bb.events, run) })
	}
}

// benchmarkAttached runs the benchmark while the given events are collected.
func benchmarkAttached(b *testing.B, events map[uint16][]approver.Approver, run func(*testing.B)) {
	b.Helper()
	handler := ebpf.RingBufferOptions{RecordHandler: func(*ebpf.EventRecord) error { return nil }}
	m := startManager(b, handler)
	require.NoError(b, Enable(m, events))
	run(b)
	stats, err := m.Stats()
	require.NoError(b, err)
	assert.Zero(b, stats.Lost())
}
