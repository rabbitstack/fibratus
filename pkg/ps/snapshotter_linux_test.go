//go:build linux && !integration

/*
 * Copyright 2026 by Mostafa Moradian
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

package ps

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newProc describes a process the way the mapper does.
func newProc(pid, ppid uint32, start, execID uint64, exe string) *pstypes.PS {
	return &pstypes.PS{
		PID: pid, SensorPID: pid, Ppid: ppid, StartBootTime: start, CaptureBootTime: start, ExecID: execID,
		Exe: exe, Name: filepath.Base(exe), Args: []string{exe}, Cmdline: exe, Cwd: "/",
	}
}

func find(t *testing.T, s Snapshotter, pid uint32) *pstypes.PS {
	t.Helper()
	proc, ok := s.Find(pid)
	require.Truef(t, ok, "process %d is missing", pid)
	return proc
}

func mmapAt(addr uint64, file string) pstypes.Mmap {
	return pstypes.Mmap{BaseAddress: va.Address(addr), Size: 4096, Type: "file", File: file}
}

// The arguments and the environment are recorded when a program is executed. It is
// free to overwrite them afterwards, and so is its name.
func TestForkInheritsProgram(t *testing.T) {
	s := NewSnapshotter()
	parent := newProc(10, 1, 1, 5, "/bin/bash")
	parent.Args, parent.Cmdline = []string{"bash", "-l"}, "bash -l"
	parent.Envs = map[string]string{"HOME": "/root"}
	s.Put(parent)
	s.AddThread(parent, 11, 6)
	parent = s.AddMmap(parent, mmapAt(1, "/lib/a.so"))

	child := newProc(20, 10, 2, 5, "/bin/bash")
	child.Name, child.Args, child.Cmdline, child.Cwd = "[kworker]", []string{"[kworker]"}, "[kworker]", "/tmp"
	s.Fork(child)

	child = find(t, s, 20)
	assert.Same(t, parent, child.Parent)
	assert.Equal(t, "bash", child.Name)
	assert.Equal(t, []string{"bash", "-l"}, child.Args)
	assert.Equal(t, "bash -l", child.Cmdline)
	assert.Equal(t, map[string]string{"HOME": "/root"}, child.Envs)
	assert.Equal(t, parent.Mmaps, child.Mmaps)
	assert.Equal(t, "/tmp", child.Cwd)
	assert.Zero(t, child.Threads.Len(), "only the thread that forks is duplicated")

	// from here on, the address spaces are apart
	child = s.AddMmap(child, mmapAt(2, "/lib/child.so"))
	parent = s.AddMmap(parent, mmapAt(2, "/lib/parent.so"))
	assert.Equal(t, "/lib/child.so", child.Mmaps[1].File)
	assert.Equal(t, "/lib/parent.so", parent.Mmaps[1].File)
}

// The parent runs another program than it is known for, because the event of its
// execution got lost.
func TestForkOfUnknownProgram(t *testing.T) {
	s := NewSnapshotter()
	parent := newProc(10, 1, 1, 5, "/bin/bash")
	parent.Envs = map[string]string{"HOME": "/root"}
	s.Put(parent)
	parent = s.AddMmap(parent, mmapAt(1, "/lib/a.so"))
	s.Fork(newProc(20, 10, 2, 6, "/bin/nc"))

	child := find(t, s, 20)
	assert.Same(t, parent, child.Parent)
	assert.Equal(t, "nc", child.Name)
	assert.Equal(t, "/bin/nc", child.Cmdline)
	assert.Empty(t, child.Envs)
	assert.Empty(t, child.Mmaps)
}

// The events are applied in order, so nothing that is known by the identifier of a
// new process is of any use.
func TestForkReplacesFormerProcess(t *testing.T) {
	tests := map[string]*pstypes.PS{
		"the exit of an older process was lost": newProc(20, 1, 1, 9, "/bin/older"),
		"a scan was ahead of the events":        newProc(20, 1, 5, 7, "/bin/executed-later"),
	}
	for name, former := range tests {
		t.Run(name, func(t *testing.T) {
			s := NewSnapshotter()
			s.Put(former)
			s.AddThread(former, 21, 6)
			s.Fork(newProc(20, 10, 5, 6, "/bin/child"))

			child := find(t, s, 20)
			assert.Equal(t, "/bin/child", child.Exe)
			assert.Equal(t, uint32(10), child.Ppid)
			assert.Zero(t, child.Threads.Len())
			assert.Equal(t, uint32(1), s.Size())
		})
	}
}

// Once the parent is gone, the kernel hands the process over to a reaper, which
// says nothing about its origin.
func TestExecKeepsParent(t *testing.T) {
	s := NewSnapshotter()
	s.Put(newProc(1, 0, 1, 1, "/sbin/init"))
	parent := newProc(10, 1, 2, 5, "/tmp/dropper")
	s.Put(parent)
	s.Fork(newProc(20, 10, 3, 5, "/tmp/dropper"))
	s.Exit(10, 2)
	s.Exec(newProc(20, 1, 3, 6, "/bin/nc"))

	proc := find(t, s, 20)
	assert.Equal(t, "/bin/nc", proc.Exe)
	assert.Equal(t, uint32(10), proc.Ppid)
	assert.Same(t, parent, proc.Parent)
	assert.Equal(t, []string{"dropper (10)", "init (1)"}, proc.Ancestors())
}

// The creation of the parent was lost, so the child could not be linked to it.
func TestExecLinksParentKnownSince(t *testing.T) {
	s := NewSnapshotter()
	s.Fork(newProc(20, 10, 3, 5, "/bin/sh"))
	assert.Nil(t, find(t, s, 20).Parent)

	parent := newProc(10, 1, 2, 5, "/bin/sh")
	s.Put(parent)
	s.Exec(newProc(20, 10, 3, 6, "/bin/ls"))
	assert.Same(t, parent, find(t, s, 20).Parent)
}

// The kernel starts some programs on its own, and those are not preceded by a fork.
func TestExecOfUnknownProcess(t *testing.T) {
	s := NewSnapshotter()
	parent := newProc(10, 1, 2, 5, "/bin/sh")
	s.Put(parent)
	s.Put(newProc(20, 1, 1, 9, "/bin/older"))
	s.Exec(newProc(20, 10, 3, 6, "/bin/ls"))

	proc := find(t, s, 20)
	assert.Equal(t, "/bin/ls", proc.Exe)
	assert.Same(t, parent, proc.Parent)
	assert.Equal(t, uint32(10), proc.Ppid)
}

// A secondary thread that executes a program takes over the identity of the main
// one, which may have exited long ago. All others are gone.
func TestExecDiscardsThreadsAndMappings(t *testing.T) {
	s := NewSnapshotter()
	before := newProc(10, 1, 1, 5, "/bin/app")
	s.Put(before)
	s.AddThread(before, 11, 6)
	s.AddThread(before, 12, 6)
	before = s.AddMmap(before, mmapAt(1, "/lib/a.so"))
	s.RemoveThread(before, 10, 6)
	require.Same(t, before, find(t, s, 10), "the process outlives its main thread")

	s.Exec(newProc(10, 1, 1, 6, "/bin/new"))
	after := find(t, s, 10)
	assert.Equal(t, "/bin/new", after.Exe)
	assert.Zero(t, after.Threads.Len())
	assert.Empty(t, after.Mmaps)

	assert.Equal(t, 2, before.Threads.Len(), "events may still refer to the former state")
	assert.Len(t, before.Mmaps, 1)
}

func TestExit(t *testing.T) {
	s := NewSnapshotter()
	proc := newProc(10, 1, 5, 1, "/bin/app")
	s.Put(proc)

	last, ok := s.Exit(10, 5)
	assert.True(t, ok)
	assert.Same(t, proc, last)
	_, ok = s.Find(10)
	assert.False(t, ok)

	// threads that exit at the same time may all report the exit
	last, ok = s.Exit(10, 5)
	assert.False(t, ok)
	assert.Same(t, proc, last)

	// late events still find the process, but they can't change it nor bring it back
	late, ok := s.FindInstance(10, 5)
	require.True(t, ok)
	assert.Same(t, proc, late)
	assert.Same(t, proc, s.SetCwd(late, "/late", 9))
	s.Put(newProc(10, 1, 5, 0, ""))
	assert.Zero(t, s.Size())

	_, ok = s.FindInstance(10, 6)
	assert.False(t, ok)
}

func TestExitOfUnknownProcess(t *testing.T) {
	s := NewSnapshotter()
	proc, ok := s.Exit(10, 5)
	assert.True(t, ok)
	assert.Nil(t, proc)

	_, ok = s.Exit(10, 5)
	assert.False(t, ok)
	_, ok = s.FindInstance(10, 5)
	assert.False(t, ok)
	s.Put(newProc(10, 1, 5, 0, ""))
	assert.Zero(t, s.Size())
}

func TestExitOfReusedIdentifier(t *testing.T) {
	s := NewSnapshotter()
	newer := newProc(10, 1, 5, 1, "/bin/newer")
	s.Put(newer)
	proc, ok := s.Exit(10, 1)
	assert.True(t, ok)
	assert.Nil(t, proc)
	assert.Same(t, newer, find(t, s, 10))

	// the exit of the known process must have been lost
	proc, ok = s.Exit(10, 9)
	assert.True(t, ok)
	assert.Nil(t, proc)
	assert.Zero(t, s.Size())
}

func TestExitedProcessesAreForgotten(t *testing.T) {
	s := NewSnapshotter().(*snapshotter)
	for pid := range uint32(maxExited + 10) {
		s.Exit(pid, 1)
	}
	assert.Len(t, s.exited.procs, maxExited)
	assert.Len(t, s.exited.exits, maxExited)
	_, ok := s.Exit(maxExited, 1)
	assert.False(t, ok)
	_, ok = s.Exit(0, 1)
	assert.True(t, ok, "the first one had to make room")

	for i := range s.exited.exits {
		s.exited.exits[i].time = time.Now().Add(-exitedPeriod - time.Second)
	}
	s.Exit(1<<20, 1)
	assert.Len(t, s.exited.procs, 1)
	assert.Len(t, s.exited.exits, 1)
}

func TestThreadsOfProcess(t *testing.T) {
	s := NewSnapshotter()
	proc := newProc(10, 1, 1, 5, "/bin/app")
	s.Put(proc)
	s.AddThread(proc, 11, 6)

	// all states of the process share the threads, no matter which one was found
	latest := s.SetCwd(proc, "/tmp", 2)
	s.AddThread(latest, 12, 6)
	s.RemoveThread(proc, 11, 6)
	assert.Equal(t, 1, proc.Threads.Len())
	assert.True(t, latest.Threads.Contains(12))
}

func TestAddMmap(t *testing.T) {
	s := NewSnapshotter()
	proc := newProc(10, 1, 1, 5, "/bin/app")
	s.Put(proc)

	one := s.AddMmap(proc, mmapAt(1, "/lib/a.so"))
	two := s.AddMmap(one, mmapAt(2, "/lib/b.so"))
	assert.Same(t, two, s.AddMmap(two, mmapAt(2, "/lib/b.so")), "nothing has changed")
	replaced := s.AddMmap(two, mmapAt(1, "/lib/c.so"))
	three := s.AddMmap(replaced, mmapAt(3, "/lib/d.so"))
	assert.Same(t, three, find(t, s, 10))

	files := func(ps *pstypes.PS) []string {
		var files []string
		for _, m := range ps.Mmaps {
			files = append(files, m.File)
		}
		return files
	}
	assert.Empty(t, files(proc))
	assert.Equal(t, []string{"/lib/a.so"}, files(one))
	assert.Equal(t, []string{"/lib/a.so", "/lib/b.so"}, files(two))
	assert.Equal(t, []string{"/lib/c.so", "/lib/b.so"}, files(replaced))
	assert.Equal(t, []string{"/lib/c.so", "/lib/b.so", "/lib/d.so"}, files(three))

	for i := range uint64(maxMmaps) {
		three = s.AddMmap(three, mmapAt(100+i, ""))
	}
	assert.Len(t, three.Mmaps, maxMmaps)
}

func TestSetUser(t *testing.T) {
	s := NewSnapshotter().(*snapshotter)
	s.users = &UserResolver{users: map[uint32]string{0: "root", 1000: "alice"}, refreshed: time.Now()}
	proc := newProc(10, 1, 1, 5, "/bin/su")
	s.Put(proc)
	assert.Equal(t, "root", proc.Username)

	alice := s.SetUser(proc, 1000, 100)
	assert.Same(t, alice, find(t, s, 10))
	assert.Equal(t, "alice", alice.Username)
	assert.Equal(t, uint32(1000), alice.UID)
	assert.Equal(t, uint32(100), alice.GID)
	assert.Same(t, alice, s.SetUser(alice, 1000, 100))

	assert.Equal(t, "root", proc.Username)
	assert.Empty(t, s.SetUser(alice, 1001, 100).Username)
}

func TestFindParent(t *testing.T) {
	s := NewSnapshotter()
	parent := newProc(10, 1, 5, 1, "/bin/sh")
	s.Put(parent)

	assert.Same(t, parent, s.FindParent(newProc(20, 10, 6, 1, "")))
	assert.Nil(t, s.FindParent(newProc(20, 10, 4, 1, "")), "the identifier belongs to a younger process")
	assert.Nil(t, s.FindParent(newProc(20, 9, 6, 1, "")))
}

func TestStateIsBounded(t *testing.T) {
	s := NewSnapshotter()
	dropped := processDrops.Value()
	for pid := range uint32(maxProcesses + 1) {
		s.Put(&pstypes.PS{PID: pid})
	}
	assert.Equal(t, uint32(maxProcesses), s.Size())
	assert.Equal(t, dropped+1, processDrops.Value())
	_, ok := s.Find(maxProcesses)
	assert.False(t, ok)

	// known processes can still change
	s.SetCwd(find(t, s, 1), "/tmp", 1)
	assert.Equal(t, "/tmp", find(t, s, 1).Cwd)

	require.NoError(t, s.Close())
	assert.Zero(t, s.Size())
}

func newScan(start, end uint64, procs ...*pstypes.PS) *Scan {
	scan := NewScan(nil)
	scan.Start, scan.End = start, end
	for _, proc := range procs {
		if proc.Threads == nil {
			proc.Threads = pstypes.NewThreads()
		}
		scan.procs[proc.PID] = proc
	}
	return scan
}

// at sets when the state was captured.
func at(time uint64, proc *pstypes.PS) *pstypes.PS {
	proc.CaptureBootTime = time
	return proc
}

// Children may be found before their parents, because identifiers are reused.
func TestMergeIntoEmptyState(t *testing.T) {
	s := NewSnapshotter()
	added, updated, removed := s.Merge(newScan(100, 200,
		newProc(5, 30, 40, 3, "/bin/leaf"),
		newProc(30, 1, 30, 2, "/bin/middle"),
		newProc(1, 0, 1, 1, "/sbin/init"),
	))
	assert.Equal(t, []int{3, 0, 0}, []int{added, updated, removed})
	assert.Equal(t, []string{"middle (30)", "init (1)"}, find(t, s, 5).Ancestors())
}

func TestMerge(t *testing.T) {
	const start, end = 100, 200
	parent := newProc(1, 0, 1, 1, "/sbin/init")
	tests := map[string]struct {
		known, found *pstypes.PS
		want         *pstypes.PS // unset if the process must be gone
	}{
		"nothing missed": {
			known: newProc(10, 1, 5, 3, "/bin/app"),
			found: newProc(10, 1, 5, 3, "/bin/app"),
			want:  newProc(10, 1, 5, 3, "/bin/app"),
		},
		"unknown": {
			found: newProc(10, 1, 5, 3, "/bin/app"),
			want:  newProc(10, 1, 5, 3, "/bin/app"),
		},
		"program overwrote its arguments": {
			known: newProc(10, 1, 5, 3, "/bin/app"),
			found: func() *pstypes.PS {
				proc := newProc(10, 1, 5, 3, "/bin/app")
				proc.Name, proc.Args, proc.Cmdline = "innocent", []string{"innocent"}, "innocent"
				return proc
			}(),
			want: newProc(10, 1, 5, 3, "/bin/app"),
		},
		"missed execution": {
			known: newProc(10, 1, 5, 3, "/bin/app"),
			found: at(150, newProc(10, 99, 5, 4, "/bin/app")),
			want:  at(150, newProc(10, 1, 5, 4, "/bin/app")),
		},
		"executed since": {
			known: at(180, newProc(10, 1, 5, 4, "/bin/new")),
			found: at(150, newProc(10, 1, 5, 3, "/bin/old")),
			want:  at(180, newProc(10, 1, 5, 4, "/bin/new")),
		},
		"identifier reused before": {
			known: newProc(10, 1, 5, 3, "/bin/older"),
			found: at(150, newProc(10, 1, 50, 3, "/bin/newer")),
			want:  at(150, newProc(10, 1, 50, 3, "/bin/newer")),
		},
		"identifier reused since": {
			known: newProc(10, 1, 160, 3, "/bin/newer"),
			found: at(150, newProc(10, 1, 5, 3, "/bin/older")),
			want:  newProc(10, 1, 160, 3, "/bin/newer"),
		},
		"exit missed": {
			known: newProc(10, 1, 5, 3, "/bin/app"),
		},
		// The kernel stamps a process before it becomes visible, but not the event.
		"created since": {
			known: at(101, newProc(10, 1, 99, 3, "/bin/app")),
			want:  at(101, newProc(10, 1, 99, 3, "/bin/app")),
		},
		"out of sight": {
			known: func() *pstypes.PS { proc := newProc(10, 1, 5, 3, "/bin/app"); proc.SensorPID = 0; return proc }(),
			want:  func() *pstypes.PS { proc := newProc(10, 1, 5, 3, "/bin/app"); proc.SensorPID = 0; return proc }(),
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			s := NewSnapshotter()
			s.Put(parent)
			if tt.known != nil {
				s.Put(tt.known)
			}
			found := []*pstypes.PS{newProc(1, 0, 1, 1, "/sbin/init")}
			if tt.found != nil {
				found = append(found, tt.found)
			}
			s.Merge(newScan(start, end, found...))

			got, ok := s.Find(10)
			if tt.want == nil {
				assert.False(t, ok)
				return
			}
			require.True(t, ok)
			require.NotNil(t, got.Parent)
			assert.Equal(t, uint32(1), got.Parent.PID)
			tt.want.SetParent(got.Parent)
			tt.want.Threads, tt.want.Username = got.Threads, got.Username
			assert.Equal(t, tt.want, got)
		})
	}
}

// The process exited after the scan came across it.
func TestMergeDoesNotReviveExitedProcess(t *testing.T) {
	s := NewSnapshotter()
	s.Put(newProc(10, 1, 5, 3, "/bin/app"))
	s.Exit(10, 5)
	s.Exit(11, 6)
	s.Merge(newScan(100, 200, newProc(10, 1, 5, 3, "/bin/app"), newProc(11, 1, 6, 3, "/bin/app")))
	assert.Zero(t, s.Size())
}

// Nothing reports that a process changes its user. The events merely tell on whose
// behalf they happened.
func TestMergeUser(t *testing.T) {
	s := NewSnapshotter()
	s.Put(newProc(10, 1, 5, 3, "/bin/su"))
	found := at(150, newProc(10, 1, 5, 3, "/bin/su"))
	found.UID, found.GID = 1000, 100
	s.Merge(newScan(100, 200, found))

	proc := find(t, s, 10)
	assert.Equal(t, uint32(1000), proc.UID)
	assert.Equal(t, uint32(100), proc.GID)
}

// The scan visits the threads one after the other. It doesn't know what has happened to
// a thread since, or to an identifier it has already passed.
func TestMergeThreads(t *testing.T) {
	const start, end, tid = 100, 200, 11
	add := func(time uint64) func(Snapshotter, *pstypes.PS) {
		return func(s Snapshotter, proc *pstypes.PS) { s.AddThread(proc, tid, time) }
	}
	remove := func(time uint64) func(Snapshotter, *pstypes.PS) {
		return func(s Snapshotter, proc *pstypes.PS) { s.RemoveThread(proc, tid, time) }
	}
	tests := map[string]struct {
		events []func(Snapshotter, *pstypes.PS)
		found  bool
		want   bool
	}{
		"start missed":          {nil, true, true},
		"end missed":            {[]func(Snapshotter, *pstypes.PS){add(50)}, false, false},
		"ended before the scan": {[]func(Snapshotter, *pstypes.PS){add(50), remove(99)}, false, false},
		"started since":         {[]func(Snapshotter, *pstypes.PS){add(100)}, false, true},
		"ended since":           {[]func(Snapshotter, *pstypes.PS){add(50), remove(150)}, true, false},
		"started and ended":     {[]func(Snapshotter, *pstypes.PS){add(120), remove(150)}, true, false},
		"identifier reused":     {[]func(Snapshotter, *pstypes.PS){add(50), remove(120), add(150)}, false, true},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			s := NewSnapshotter()
			known := newProc(10, 1, 5, 3, "/bin/app")
			s.Put(known)
			for _, event := range tt.events {
				event(s, known)
			}
			found := newProc(10, 1, 5, 3, "/bin/app")
			if tt.found {
				found.Threads = pstypes.NewThreads(tid)
			}
			s.Merge(newScan(start, end, found))

			assert.Equal(t, tt.want, find(t, s, 10).Threads.Contains(tid))
			assert.Equal(t, tt.want, known.Threads.Contains(tid), "all states of the process share the threads")
		})
	}
}

// The scan came across a thread that didn't survive the execution of a program, and only
// then across the process.
func TestMergeThreadsVisitedBeforeExecution(t *testing.T) {
	s := NewSnapshotter()
	former := newProc(10, 1, 5, 3, "/bin/app")
	s.Put(former)
	s.AddThread(former, 9, 50)
	s.Exec(at(130, newProc(10, 1, 5, 4, "/bin/app")))
	s.AddThread(find(t, s, 10), 12, 160)

	found := newProc(10, 1, 5, 4, "/bin/app")
	found.Threads = pstypes.NewThreads(9)
	s.Merge(newScan(100, 200, found))

	threads := find(t, s, 10).Threads
	assert.Equal(t, 1, threads.Len())
	assert.True(t, threads.Contains(12))
}

func TestThreadLogIsBounded(t *testing.T) {
	var log threadLog
	proc := instance{pid: 10, start: 5}
	for i := range uint32(maxThreadChanges + 10) {
		log.add(threadChange{proc: proc, tid: i, time: uint64(i)})
	}
	changes := log.since(0)[proc]
	require.Len(t, changes, maxThreadChanges)
	assert.Equal(t, uint32(10), changes[0].tid)
	assert.Equal(t, uint32(maxThreadChanges+9), changes[maxThreadChanges-1].tid)
	assert.Len(t, log.since(maxThreadChanges)[proc], 10)
	assert.Empty(t, log.since(maxThreadChanges+10))
}

func TestMergeThreadsAndDirectory(t *testing.T) {
	const visited = 150
	tests := map[string]struct {
		execID uint64
		cwd    string
		cwdAt  uint64
		want   string
	}{
		"change of directory missed":                      {4, "/old", 5, "/found"},
		"changed directory since":                         {4, "/new", 160, "/new"},
		"execution and change of directory missed":        {3, "/old", 5, "/found"},
		"execution missed and changed directory since":    {3, "/new", 160, "/new"},
		"known from an event and changed directory since": {0, "/new", 160, "/new"},
		"known from an event":                             {0, "", 160, "/found"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			s := NewSnapshotter()
			known := newProc(10, 1, 5, tt.execID, "/bin/app")
			known.Cwd, known.CaptureBootTime = tt.cwd, tt.cwdAt
			s.Put(known)
			s.AddThread(known, 11, 6)

			found := at(visited, newProc(10, 1, 5, 4, "/bin/app"))
			found.Cwd, found.Threads = "/found", pstypes.NewThreads(12)
			s.Merge(newScan(100, 200, found))

			proc := find(t, s, 10)
			assert.Equal(t, tt.want, proc.Cwd)
			assert.Equal(t, uint64(4), proc.ExecID)
			assert.Equal(t, 1, proc.Threads.Len())
			assert.True(t, proc.Threads.Contains(12), "events of threads were lost")
		})
	}
}

// Consumers read the state on their own goroutines while events keep changing it.
func TestConcurrentReads(t *testing.T) {
	s := NewSnapshotter()
	s.Put(newProc(1, 0, 1, 1, "/sbin/init"))
	done := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				for pid := range uint32(20) {
					proc, ok := s.Find(pid)
					if !ok {
						continue
					}
					_ = proc.Cwd + proc.Username + proc.String()
					_ = proc.Ancestors()
					_ = proc.Threads.Len()
					for _, m := range proc.Mmaps {
						_ = m.File
					}
					_ = s.FindParent(proc)
					_, _ = s.FindInstance(pid, proc.StartBootTime)
				}
			}
		})
	}
	for i := range uint64(2000) {
		pid := uint32(i%15) + 2
		proc := newProc(pid, pid-1, i+2, i, "/bin/app")
		s.Fork(proc)
		s.AddThread(proc, uint32(i), i)
		proc = s.AddMmap(proc, mmapAt(i, "/lib/a.so"))
		proc = s.AddMmap(proc, mmapAt(i+1, "/lib/b.so"))
		proc = s.SetCwd(proc, "/tmp", i+2)
		proc = s.SetUser(proc, uint32(i), 0)
		s.RemoveThread(proc, uint32(i), i)
		if i%3 == 0 {
			s.Exec(newProc(pid, 1, i+2, i+1, "/bin/other"))
		}
		if i%5 == 0 {
			s.Exit(pid, i+2)
		}
		if i%100 == 0 {
			s.Merge(newScan(i, i+2, newProc(1, 0, 1, 1, "/sbin/init")))
		}
	}
	close(done)
	wg.Wait()
}

func BenchmarkFindInstance(b *testing.B) {
	s := NewSnapshotter()
	for pid := range uint32(1000) {
		s.Put(newProc(pid, 1, 1, 1, "/bin/app"))
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := s.FindInstance(500, 1); !ok {
			b.Fatal("missing")
		}
	}
}

func BenchmarkProcessLifecycle(b *testing.B) {
	s := NewSnapshotter()
	s.Put(newProc(1, 0, 1, 1, "/bin/sh"))
	start := uint64(1)
	b.ReportAllocs()
	for b.Loop() {
		start++
		s.Fork(&pstypes.PS{PID: 10, Ppid: 1, StartBootTime: start, ExecID: 1})
		s.Exec(&pstypes.PS{PID: 10, Ppid: 1, StartBootTime: start, ExecID: 2})
		s.Exit(10, start)
	}
}

func BenchmarkAddMmap(b *testing.B) {
	s := NewSnapshotter()
	proc := newProc(10, 1, 1, 1, "/bin/app")
	s.Put(proc)
	addr := uint64(0)
	b.ReportAllocs()
	for b.Loop() {
		addr = (addr + 1) % 64
		proc = s.AddMmap(proc, mmapAt(addr, "/lib/a.so"))
		if addr == 0 {
			proc = newProc(10, 1, 1, 1, "/bin/app")
			s.Put(proc)
		}
	}
}
