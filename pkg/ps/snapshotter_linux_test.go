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
	"math/rand/v2"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// newProc describes a process the way the mapper does.
func newProc(pid, ppid uint32, start, execID uint64, exe string) *pstypes.PS {
	return &pstypes.PS{
		PID: pid, Ppid: ppid, StartBootTime: start, CaptureBootTime: start, ExecID: execID,
		Exe: exe, Name: filepath.Base(exe), Args: []string{exe}, Cmdline: exe, Cwd: "/",
	}
}

// childOf describes a process that the parent has created.
func childOf(parent *pstypes.PS, pid uint32, start, execID uint64, exe string) *pstypes.PS {
	proc := newProc(pid, parent.PID, start, execID, exe)
	proc.ParentStartBootTime = parent.StartBootTime
	return proc
}

// observed adds what an execution tells about the program and a fork doesn't.
func observed(proc *pstypes.PS) *pstypes.PS {
	proc.Envs = map[string]string{"HOME": "/root"}
	proc.ExecTime = time.Unix(30, 0)
	proc.ExeInode = pstypes.Inode{Ino: 4711, Dev: 0x801, Ctime: time.Unix(20, 0), Mtime: time.Unix(10, 0)}
	proc.IsExeWritable, proc.IsExeMemfd = true, true
	proc.Stdin = pstypes.StreamInfo{Mode: 0o100644, Path: "/in"}
	proc.Stdout = pstypes.StreamInfo{Mode: 0o010600, Path: "pipe:[1]"}
	proc.Stderr = pstypes.StreamInfo{Mode: 0o140777, Path: "socket:[2]", Socket: &pstypes.SocketInfo{Path: "/run/err"}}
	return proc
}

func find(t *testing.T, s Snapshotter, pid uint32) *pstypes.PS {
	t.Helper()
	proc, ok := s.Find(pid)
	require.Truef(t, ok, "process %d is missing", pid)
	return proc
}

// setCwd changes the working directory of the process and returns the new state. It tells
// whether the snapshotter has accepted it.
func setCwd(s Snapshotter, proc *pstypes.PS, cwd string, bootTime uint64) (*pstypes.PS, bool) {
	proc = proc.Clone()
	proc.SetCwd(cwd, bootTime)
	return proc, s.Put(proc)
}

// mmapOf describes the file that takes up the pages from the first to the last one.
func mmapOf(first, last uint64, file string) pstypes.Mmap {
	const page = 4096
	return pstypes.Mmap{
		BaseAddress: va.Address(first * page), Size: (last - first + 1) * page,
		Protection: unix.PROT_READ | unix.PROT_EXEC, Type: "PRIVATE", File: file,
	}
}

func mmapAt(page uint64, file string) pstypes.Mmap { return mmapOf(page, page, file) }

// The arguments and the environment are recorded when a program is executed. It is
// free to overwrite them afterwards, and so is its name.
func TestForkInheritsProgram(t *testing.T) {
	s := NewSnapshotter()
	parent := newProc(10, 1, 1, 5, "/bin/bash")
	parent.Args, parent.Cmdline = []string{"bash", "-l"}, "bash -l"
	observed(parent)
	s.Put(parent)
	s.AddThread(parent, 11, pstypes.Thread{}, 6)
	parent = s.SetMmap(parent, mmapAt(1, "/lib/a.so"), 6)

	child := childOf(parent, 20, 2, 5, "/bin/bash")
	child.Name, child.Args, child.Cmdline, child.Cwd = "[kworker]", []string{"[kworker]"}, "[kworker]", "/tmp"
	child.TTY, child.LoginUID = "pts/0", 1000
	s.Fork(child)

	child = find(t, s, 20)
	assert.Same(t, parent, child.Parent)
	assert.Equal(t, "bash", child.Name)
	assert.Equal(t, []string{"bash", "-l"}, child.Args)
	assert.Equal(t, "bash -l", child.Cmdline)
	assert.Equal(t, parent.Mmaps, child.Mmaps)
	want := newProc(20, 10, 2, 5, "/bin/bash")
	keepProgram(want, child)
	assert.Equal(t, observed(newProc(20, 10, 2, 5, "/bin/bash")), want)
	assert.Equal(t, "/tmp", child.Cwd)
	assert.Equal(t, "pts/0", child.TTY)
	assert.Equal(t, uint32(1000), child.LoginUID)
	assert.Zero(t, child.Threads.Len(), "only the thread that forks is duplicated")

	// from here on, the address spaces are apart
	child = s.SetMmap(child, mmapAt(2, "/lib/child.so"), 7)
	parent = s.SetMmap(parent, mmapAt(2, "/lib/parent.so"), 7)
	assert.Equal(t, "/lib/child.so", child.Mmaps[1].File)
	assert.Equal(t, "/lib/parent.so", parent.Mmaps[1].File)
}

// The parent runs another program than it is known for, because the event of its
// execution got lost. The child tells which one.
func TestForkOfUnknownProgram(t *testing.T) {
	for name, exe := range map[string]string{"outdated": "/bin/bash", "partial": ""} {
		t.Run(name, func(t *testing.T) {
			s := NewSnapshotter()
			init := newProc(1, 0, 1, 1, "/sbin/init")
			s.Put(init)
			known := newProc(10, 1, 2, 5, exe)
			if exe == "" {
				known.ExecID = 0
			}
			s.Put(observed(known))
			known = s.SetMmap(known, mmapAt(1, "/lib/a.so"), 6)
			s.Fork(childOf(known, 20, 3, 6, "/bin/nc"))

			child := find(t, s, 20)
			assert.Equal(t, "nc", child.Name)
			assert.Equal(t, "/bin/nc", child.Cmdline)
			assert.Empty(t, child.Envs)
			assert.Empty(t, child.ExeInode)
			assert.Empty(t, child.Stdin)
			assert.Empty(t, child.Mmaps)

			parent := child.Parent
			require.NotNil(t, parent)
			assert.Equal(t, Identity{PID: 10, StartBootTime: 2, ExecID: 6}, identityOf(parent))
			assert.Equal(t, "/bin/nc", parent.Exe)
			assert.Equal(t, "nc", parent.Name)
			assert.Equal(t, uint32(1), parent.Ppid)
			assert.Same(t, init, parent.Parent)
			assert.Same(t, known, find(t, s, 10), "a scan completes the state")
		})
	}
}

// The scan at the start is ahead of the events, so the parent is already known for the
// program it executed after it had created the process.
func TestForkBeforeExecution(t *testing.T) {
	s := NewSnapshotter()
	s.Put(newProc(10, 1, 1, 6, "/bin/later"))
	s.Exec(newProc(10, 1, 1, 5, "/bin/sh"))
	former := find(t, s, 10)
	s.Exec(newProc(10, 1, 1, 6, "/bin/later"))
	s.Fork(childOf(former, 20, 2, 5, "/bin/sh"))
	assert.Same(t, former, find(t, s, 20).Parent)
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
			s.AddThread(former, 21, pstypes.Thread{}, 6)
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
	s.Fork(childOf(parent, 20, 3, 5, "/tmp/dropper"))
	s.Exit(Identity{PID: 10, StartBootTime: 2, ExecID: 5})
	s.Exec(newProc(20, 1, 3, 6, "/bin/nc"))

	proc := find(t, s, 20)
	assert.Equal(t, "/bin/nc", proc.Exe)
	assert.Equal(t, uint32(10), proc.Ppid)
	assert.Same(t, parent, proc.Parent)
	assert.Equal(t, []string{"dropper (10)", "init (1)"}, proc.Ancestors())
}

// The creation of the parent was lost. The child tells what it was running, no matter
// what becomes known about it later on.
func TestForkOfUnknownParent(t *testing.T) {
	s := NewSnapshotter()
	later := newProc(10, 1, 2, 6, "/bin/later")
	child := childOf(later, 20, 5, 5, "/bin/sh")
	child.StartTime = time.Unix(0, 1005)
	s.Fork(child)
	s.Put(later)
	s.Exec(childOf(later, 20, 5, 6, "/bin/ls"))

	parent := find(t, s, 20).Parent
	require.NotNil(t, parent)
	assert.Equal(t, Identity{PID: 10, StartBootTime: 2, ExecID: 5}, identityOf(parent))
	assert.Equal(t, time.Unix(0, 1002), parent.StartTime)
	assert.Equal(t, "/bin/sh", parent.Exe)
	assert.Zero(t, parent.Ppid)
	assert.Nil(t, parent.Parent)
}

// The identifier of the parent was reused, but only the kernel has seen that. The other
// process happens to have executed as many programs.
func TestForkByReusedIdentifier(t *testing.T) {
	s := NewSnapshotter()
	former := newProc(10, 1, 2, 5, "/bin/former")
	s.Put(former)
	s.Fork(childOf(newProc(10, 1, 3, 5, "/bin/sh"), 20, 4, 5, "/bin/sh"))

	parent := find(t, s, 20).Parent
	require.NotNil(t, parent)
	assert.Equal(t, uint64(3), parent.StartBootTime)
	assert.Equal(t, "/bin/sh", parent.Exe)
	assert.Nil(t, parent.Parent)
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
	s.AddThread(before, 11, pstypes.Thread{}, 6)
	s.AddThread(before, 12, pstypes.Thread{}, 6)
	before = s.SetMmap(before, mmapAt(1, "/lib/a.so"), 6)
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

	id := identityOf(proc)
	last, ok := s.Exit(id)
	assert.True(t, ok)
	assert.Same(t, proc, last)
	_, ok = s.Find(10)
	assert.False(t, ok)

	// threads that exit at the same time may all report the exit
	last, ok = s.Exit(id)
	assert.False(t, ok)
	assert.Same(t, proc, last)

	// late events still find the process, but they can't change it nor bring it back
	late, ok := s.FindInstance(id)
	require.True(t, ok)
	assert.Same(t, proc, late)
	_, ok = setCwd(s, late, "/late", 9)
	assert.False(t, ok)
	assert.Same(t, proc, s.SetMmap(late, mmapAt(1, "/lib/late.so"), 9))
	assert.False(t, s.Put(newProc(10, 1, 5, 2, "")))
	assert.Zero(t, s.Size())

	id.StartBootTime++
	_, ok = s.FindInstance(id)
	assert.False(t, ok)
}

func TestExitOfUnknownProcess(t *testing.T) {
	s := NewSnapshotter()
	id := Identity{PID: 10, StartBootTime: 5, ExecID: 1}
	proc, ok := s.Exit(id)
	assert.True(t, ok)
	assert.Nil(t, proc)

	_, ok = s.Exit(id)
	assert.False(t, ok)
	_, ok = s.FindInstance(id)
	assert.False(t, ok)
	assert.False(t, s.Put(newProc(10, 1, 5, 1, "")))
	assert.Zero(t, s.Size())
}

func TestExitOfReusedIdentifier(t *testing.T) {
	s := NewSnapshotter()
	newer := newProc(10, 1, 5, 1, "/bin/newer")
	s.Put(newer)
	proc, ok := s.Exit(Identity{PID: 10, StartBootTime: 1, ExecID: 1})
	assert.True(t, ok)
	assert.Nil(t, proc)
	assert.Same(t, newer, find(t, s, 10))

	// the exit of the known process must have been lost
	proc, ok = s.Exit(Identity{PID: 10, StartBootTime: 9, ExecID: 1})
	assert.True(t, ok)
	assert.Nil(t, proc)
	assert.Zero(t, s.Size())
}

func TestHistoryIsBounded(t *testing.T) {
	h := newHistory[int]()
	proc := newProc(10, 1, 5, 1, "/bin/app")
	for i := range maxHistory + 10 {
		h.add(i, proc)
	}
	assert.Len(t, h.states, maxHistory)
	assert.Len(t, h.entries, maxHistory)
	assert.Contains(t, h.states, maxHistory)
	assert.NotContains(t, h.states, 0, "the first ones had to make room")

	for i := range h.entries {
		h.entries[i].time = time.Now().Add(-historyPeriod - time.Second)
	}
	h.add(-1, proc)
	assert.Len(t, h.states, 1)
	assert.Len(t, h.entries, 1)
}

// Events can arrive after the process has executed another program, for example if they
// wait for the outcome of a request. They must not be blamed on the new one.
func TestFindReplacedProgram(t *testing.T) {
	s := NewSnapshotter()
	s.Put(newProc(10, 1, 5, 1, "/sbin/init"))
	malware := newProc(10, 1, 5, 2, "/tmp/malware")
	s.Exec(malware)
	s.Exec(newProc(10, 1, 5, 3, "/bin/innocent"))
	s.Exec(newProc(10, 1, 5, 4, "/bin/other"))

	found := func(execID uint64) string {
		t.Helper()
		proc, ok := s.FindInstance(Identity{PID: 10, StartBootTime: 5, ExecID: execID})
		if !ok {
			return "unknown"
		}
		return proc.Exe
	}
	check := func() {
		t.Helper()
		assert.Equal(t, "/bin/other", found(0), "the last one")
		assert.Equal(t, "/sbin/init", found(1))
		assert.Equal(t, "/tmp/malware", found(2))
		assert.Equal(t, "/bin/innocent", found(3))
		assert.Equal(t, "/bin/other", found(4))
		assert.Equal(t, "unknown", found(5))
	}
	check()

	// it can't change what the process is running now
	assert.Same(t, malware, s.SetMmap(malware, mmapAt(1, "/lib/late.so"), 9))
	s.AddThread(malware, 11, pstypes.Thread{}, 9)
	assert.Empty(t, find(t, s, 10).Mmaps)
	assert.Zero(t, find(t, s, 10).Threads.Len())

	last, ok := s.Exit(Identity{PID: 10, StartBootTime: 5, ExecID: 4})
	assert.True(t, ok)
	assert.Equal(t, "/bin/other", last.Exe)
	check()
}

// Nothing but an event tells about the process, because its creation was missed.
func TestPutUnknownProcess(t *testing.T) {
	s := NewSnapshotter()
	parent := newProc(1, 0, 1, 1, "/sbin/init")
	s.Put(parent)
	s.Put(newProc(10, 1, 4, 1, "/bin/older"))

	partial := newProc(10, 1, 5, 0, "")
	require.True(t, s.Put(partial))
	assert.Same(t, partial, find(t, s, 10))
	assert.True(t, partial.IsPartial())
	assert.Same(t, parent, partial.Parent)
	assert.NotNil(t, partial.Threads)

	// another process has taken over the identifier
	outdated := newProc(10, 1, 4, 0, "")
	assert.False(t, s.Put(outdated))
	assert.Same(t, parent, outdated.Parent)
	assert.Same(t, partial, find(t, s, 10))

	// what it was running may be known by its number
	proc, ok := s.FindInstance(Identity{PID: 10, StartBootTime: 5})
	assert.True(t, ok)
	assert.Same(t, partial, proc)
	_, ok = s.FindInstance(Identity{PID: 10, StartBootTime: 5, ExecID: 3})
	assert.False(t, ok)
}

func TestThreadsOfProcess(t *testing.T) {
	s := NewSnapshotter()
	proc := newProc(10, 1, 1, 5, "/bin/app")
	s.Put(proc)
	s.AddThread(proc, 11, pstypes.Thread{}, 6)

	// all states of the process share the threads, no matter which one was found
	latest, ok := setCwd(s, proc, "/tmp", 2)
	require.True(t, ok)
	s.AddThread(latest, 12, pstypes.Thread{}, 6)
	s.RemoveThread(proc, 11, 6)
	assert.Equal(t, 1, proc.Threads.Len())
	assert.True(t, latest.Threads.Contains(12))
}

func TestSetMmap(t *testing.T) {
	s := NewSnapshotter()
	proc := newProc(10, 1, 1, 5, "/bin/app")
	s.Put(proc)

	states := []*pstypes.PS{proc}
	for _, mmap := range []pstypes.Mmap{
		mmapAt(1, "a"), mmapAt(2, "b"), mmapAt(1, "c"), mmapAt(2, ""), mmapAt(9, ""), mmapAt(3, "d"),
	} {
		proc = s.SetMmap(proc, mmap, 6)
		assert.Same(t, proc, find(t, s, 10))
		states = append(states, proc)
	}
	// a state that was handed out never changes, even though they share memory
	for i, want := range []string{"", "a:1-1", "a:1-1 b:2-2", "b:2-2 c:1-1", "c:1-1", "c:1-1", "c:1-1 d:3-3"} {
		assert.Equal(t, want, layout(states[i].Mmaps))
	}
	assert.Same(t, states[1], s.SetMmap(states[1], mmapAt(4, "e"), 7), "it isn't the current one")
	assert.Same(t, proc, find(t, s, 10))
}

func TestOverwrite(t *testing.T) {
	const former = "a:1-1 b:2-4 c:6-7"
	tests := map[string]struct {
		mmap pstypes.Mmap
		want string
	}{
		"free region":        {mmapAt(5, "x"), former + " x:5-5"},
		"same region":        {mmapOf(2, 4, "x"), "a:1-1 c:6-7 x:2-4"},
		"start of a mapping": {mmapAt(2, "x"), "a:1-1 b:3-4 c:6-7 x:2-2"},
		"end of a mapping":   {mmapOf(4, 5, "x"), "a:1-1 b:2-3 c:6-7 x:4-5"},
		"middle":             {mmapAt(3, "x"), "a:1-1 b:2-2 b:4-4 c:6-7 x:3-3"},
		"several mappings":   {mmapOf(0, 6, "x"), "c:7-7 x:0-6"},
		"part removed":       {mmapAt(3, ""), "a:1-1 b:2-2 b:4-4 c:6-7"},
		"all removed":        {mmapOf(0, 100, ""), ""},
		"nothing removed":    {mmapAt(5, ""), former},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			mmaps := []pstypes.Mmap{mmapAt(1, "a"), mmapOf(2, 4, "b"), mmapOf(6, 7, "c")}
			assert.Equal(t, tt.want, layout(overwrite(mmaps, tt.mmap)))
			assert.Equal(t, former, layout(mmaps))
		})
	}
}

// The mappings agree with the memory at any time, no matter how they have replaced each
// other.
func TestOverwriteAtRandom(t *testing.T) {
	const pages = 40
	rnd := rand.New(rand.NewPCG(1, 2))
	for range 200 {
		var (
			memory [pages]string
			mmaps  []pstypes.Mmap
		)
		for range 100 {
			first := rnd.Uint64N(pages)
			last := first + rnd.Uint64N(min(pages-first, 10))
			file := []string{"", "a", "b", "c"}[rnd.IntN(4)]
			mmaps = overwrite(mmaps, mmapOf(first, last, file))
			for page := first; page <= last; page++ {
				memory[page] = file
			}

			var got [pages]string
			for _, m := range mmaps {
				require.NotEmpty(t, m.File)
				start, end := region(m)
				require.Less(t, start, end)
				for page := start / 4096; page < end/4096; page++ {
					require.Empty(t, got[page], "two mappings share a page")
					got[page] = m.File
				}
			}
			require.Equal(t, memory, got)
		}
	}
}

func TestMmapsAreBounded(t *testing.T) {
	for _, file := range []string{"/lib/a.so", strings.Repeat("/long", 800)} {
		limit := maxMmapsSize / (int(unsafe.Sizeof(pstypes.Mmap{})) + len(file))
		drops := mmapDrops.Value()
		var mmaps []pstypes.Mmap
		for i := range uint64(limit + 10) {
			mmaps = overwrite(mmaps, mmapOf(10*i, 10*i+8, file))
		}
		assert.Len(t, mmaps, limit)
		assert.Equal(t, mmapOf(0, 8, file), mmaps[0])
		assert.Equal(t, drops+10, mmapDrops.Value())
		// every hole leaves two mappings behind
		for i := range uint64(10) {
			mmaps = overwrite(mmaps, mmapAt(10*i+4, ""))
		}
		assert.Len(t, mmaps, limit)
		assert.Equal(t, drops+20, mmapDrops.Value())
	}
}

func TestSetCredentials(t *testing.T) {
	s := NewSnapshotter().(*snapshotter)
	s.users = &UserResolver{users: map[uint32]string{0: "root", 1000: "alice"}, refreshed: time.Now()}
	proc := newProc(10, 1, 1, 5, "/bin/su")
	s.Put(proc)
	assert.Equal(t, "root", proc.Username)

	set := func(proc *pstypes.PS, creds pstypes.Credentials) *pstypes.PS {
		proc = proc.Clone()
		proc.SetCredentials(creds)
		require.True(t, s.Put(proc))
		return proc
	}
	setuid := pstypes.Credentials{RealUID: 1000, EffectiveUID: 0, SavedUID: 0, RealGID: 100}
	alice := set(proc, setuid)
	assert.Same(t, alice, find(t, s, 10))
	assert.Equal(t, "alice", alice.Username, "the name belongs to the real user")
	assert.Equal(t, setuid, alice.Credentials)
	assert.Empty(t, set(alice, pstypes.Credentials{RealUID: 1001}).Username)
	assert.Equal(t, "root", proc.Username, "a state that was handed out never changes")
}

// The state on behalf of a thread is only meant for the events of the thread.
func TestWithCredentials(t *testing.T) {
	s := NewSnapshotter().(*snapshotter)
	s.users = &UserResolver{users: map[uint32]string{0: "root", 1000: "alice"}, refreshed: time.Now()}
	proc := newProc(10, 1, 1, 5, "/bin/smbd")
	s.Put(proc)

	alice := pstypes.Credentials{RealUID: 1000}
	thread := s.WithCredentials(proc, alice)
	assert.Equal(t, alice, thread.Credentials)
	assert.Equal(t, "alice", thread.Username)
	assert.Equal(t, "/bin/smbd", thread.Exe)
	assert.Same(t, proc.Threads, thread.Threads)
	assert.Same(t, proc, s.WithCredentials(proc, proc.Credentials))
	assert.Same(t, proc, find(t, s, 10))
	assert.Equal(t, "root", proc.Username)
}

func TestUsersOfContainer(t *testing.T) {
	s := NewSnapshotter().(*snapshotter)
	s.users = &UserResolver{users: map[uint32]string{0: "root", 1000: "alice"}, refreshed: time.Now()}
	runtime := newProc(10, 1, 1, 5, "/bin/runc")
	runtime.Credentials.RealUID = 1000
	s.Put(runtime)
	assert.Equal(t, "alice", find(t, s, 10).Username)

	child := childOf(runtime, 11, 2, 5, "/bin/runc")
	child.Credentials.RealUID, child.InContainer = 1000, true
	s.Fork(child)
	assert.Empty(t, find(t, s, 11).Username)
	root := find(t, s, 11).Clone()
	root.SetCredentials(pstypes.Credentials{})
	s.Put(root)
	assert.Equal(t, "root", find(t, s, 11).Username)

	// the process has moved into the container without executing another program
	found := at(150, newProc(10, 1, 1, 5, "/bin/runc"))
	found.Credentials.RealUID, found.InContainer = 1000, true
	s.Merge(newScan(100, 200, found))
	assert.Empty(t, find(t, s, 10).Username)
}

// The oldest shell stands for the login, no matter how much of the ancestry is learned
// from events and how much from a scan.
func TestLoginShellOfDescendants(t *testing.T) {
	s := NewSnapshotter()
	s.Merge(newScan(100, 200,
		newProc(30, 20, 3, 6, "/usr/bin/sudo"),
		newProc(20, 10, 2, 5, "/usr/bin/bash"),
		newProc(10, 1, 1, 4, "/usr/sbin/sshd"),
	))
	assert.Zero(t, find(t, s, 10).LoginShellID)
	assert.Equal(t, uint32(20), find(t, s, 20).LoginShellID)
	assert.Equal(t, uint32(20), find(t, s, 30).LoginShellID)

	s.Fork(childOf(find(t, s, 30), 40, 300, 6, "/usr/bin/sudo"))
	assert.Equal(t, uint32(20), find(t, s, 40).LoginShellID)
	s.Exec(newProc(40, 30, 300, 7, "/usr/bin/zsh"))
	assert.Equal(t, uint32(20), find(t, s, 40).LoginShellID)

	s.Fork(childOf(find(t, s, 10), 50, 301, 4, "/usr/sbin/sshd"))
	assert.Zero(t, find(t, s, 50).LoginShellID)
	s.Exec(newProc(50, 10, 301, 5, "/usr/bin/zsh"))
	assert.Equal(t, uint32(50), find(t, s, 50).LoginShellID)
	// the shell may give way to another program
	s.Exec(newProc(50, 10, 301, 6, "/usr/bin/top"))
	assert.Zero(t, find(t, s, 50).LoginShellID)

	// the creator is only known from its child
	s.Fork(childOf(newProc(60, 1, 5, 2, "/usr/bin/dash"), 61, 302, 2, "/usr/bin/dash"))
	assert.Equal(t, uint32(60), find(t, s, 61).LoginShellID)
}

func TestFindParent(t *testing.T) {
	s := NewSnapshotter()
	parent := newProc(10, 1, 5, 1, "/bin/sh")
	s.Put(parent)

	assert.Same(t, parent, s.FindParent(newProc(20, 10, 6, 1, "")))
	assert.Nil(t, s.FindParent(newProc(20, 10, 4, 1, "")), "the identifier belongs to a younger process")
	assert.Nil(t, s.FindParent(newProc(20, 9, 6, 1, "")))

	child := childOf(parent, 20, 9, 1, "")
	assert.Same(t, parent, s.FindParent(child))
	child.ParentStartBootTime = 4
	assert.Nil(t, s.FindParent(child), "another process went by the identifier")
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
	proc, ok := setCwd(s, find(t, s, 1), "/tmp", 1)
	assert.True(t, ok)
	assert.Same(t, proc, find(t, s, 1))

	require.NoError(t, s.Close())
	assert.Zero(t, s.Size())
}

func newScan(start, end uint64, procs ...*pstypes.PS) *Scan {
	scan := NewScan(nil)
	scan.Start, scan.End, scan.Complete = start, end, true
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
		"program changed the environment, the file and the streams": {
			known: observed(newProc(10, 1, 5, 3, "/bin/app")),
			found: func() *pstypes.PS {
				proc := newProc(10, 1, 5, 3, "/bin/app")
				proc.Envs = map[string]string{"HOME": "/innocent"}
				proc.ExeInode = pstypes.Inode{Ino: 4711, Dev: 0x801, Ctime: time.Unix(40, 0), Mtime: time.Unix(40, 0)}
				proc.Stdin = pstypes.StreamInfo{Mode: 0o100644, Path: "/redirected"}
				return proc
			}(),
			want: observed(newProc(10, 1, 5, 3, "/bin/app")),
		},
		"only its child tells about the execution": {
			known: newProc(10, 1, 5, 3, "/bin/app"),
			found: observed(newProc(10, 1, 5, 3, "/bin/app")),
			want:  observed(newProc(10, 1, 5, 3, "/bin/app")),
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

// The events come from the whole machine, but a scan doesn't reach beyond the PID namespace
// the sensor runs in.
func TestMergeFromPIDNamespace(t *testing.T) {
	merge := func(complete bool) (left []uint32) {
		s := NewSnapshotter()
		runtime := newProc(5, 1, 1, 1, "/bin/runtime")
		init := childOf(runtime, 10, 2, 1, "/sbin/init")
		child := childOf(init, 11, 3, 1, "/bin/child")
		for _, proc := range []*pstypes.PS{
			runtime, childOf(runtime, 6, 2, 1, "/bin/outside"), init, child, childOf(child, 12, 4, 1, "/bin/grandchild"),
		} {
			s.Put(proc)
		}
		scan := newScan(100, 200, childOf(runtime, 10, 2, 1, "/sbin/init"))
		scan.Complete = complete
		_, _, removed := s.Merge(scan)
		for pid := range uint32(20) {
			if _, ok := s.Find(pid); ok {
				left = append(left, pid)
			}
		}
		assert.Equal(t, 5-len(left), removed)
		return left
	}
	assert.Equal(t, []uint32{5, 6, 10}, merge(false))
	assert.Equal(t, []uint32{10}, merge(true))
}

// The process exited after the scan came across it.
func TestMergeDoesNotReviveExitedProcess(t *testing.T) {
	s := NewSnapshotter()
	s.Put(newProc(10, 1, 5, 3, "/bin/app"))
	s.Exit(Identity{PID: 10, StartBootTime: 5, ExecID: 3})
	s.Exit(Identity{PID: 11, StartBootTime: 6, ExecID: 3})
	s.Merge(newScan(100, 200, newProc(10, 1, 5, 3, "/bin/app"), newProc(11, 1, 6, 3, "/bin/app")))
	assert.Zero(t, s.Size())
}

// Nothing reports that a process changes its user or its session. The events merely tell
// on whose behalf they happened.
func TestMergeUserAndSession(t *testing.T) {
	s := NewSnapshotter()
	s.Put(newProc(10, 1, 5, 3, "/bin/su"))
	found := at(150, newProc(10, 1, 5, 3, "/bin/su"))
	found.Credentials, found.PGID, found.SessionID = sampleCredentials, 9, 8
	found.TTY, found.LoginUID = "pts/0", 1000
	s.Merge(newScan(100, 200, found))

	proc := find(t, s, 10)
	assert.Equal(t, sampleCredentials, proc.Credentials)
	assert.Equal(t, uint32(9), proc.PGID)
	assert.Equal(t, uint32(8), proc.SessionID)
	assert.Equal(t, "pts/0", proc.TTY)
	assert.Equal(t, uint32(1000), proc.LoginUID)
}

// The scan visits the threads one after the other. It doesn't know what has happened to
// a thread since, or to an identifier it has already passed.
func TestMergeThreads(t *testing.T) {
	const start, end, tid = 100, 200, 11
	add := func(time uint64) func(Snapshotter, *pstypes.PS) {
		return func(s Snapshotter, proc *pstypes.PS) { s.AddThread(proc, tid, pstypes.Thread{}, time) }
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

// A scan knows what the threads are like, except for those that have started since.
func TestMergeCredentialsOfThreads(t *testing.T) {
	alice, bob := pstypes.Thread{Credentials: pstypes.Credentials{RealUID: 1000}}, pstypes.Thread{Credentials: pstypes.Credentials{RealUID: 1001}}
	s := NewSnapshotter()
	known := newProc(10, 1, 5, 3, "/bin/smbd")
	s.Put(known)
	s.AddThread(known, 11, pstypes.Thread{}, 50)
	s.AddThread(known, 12, pstypes.Thread{}, 150)
	known.Threads.Update(12, bob)

	found := newProc(10, 1, 5, 3, "/bin/smbd")
	found.Threads = pstypes.NewThreads()
	found.Threads.Add(11, alice)
	s.Merge(newScan(100, 200, found))

	proc := find(t, s, 10)
	assert.Zero(t, proc.Credentials)
	assert.Equal(t, alice.Credentials, proc.ThreadCredentials(11))
	assert.Equal(t, bob.Credentials, proc.ThreadCredentials(12))
}

// The scan came across a thread that didn't survive the execution of a program, and only
// then across the process.
func TestMergeThreadsVisitedBeforeExecution(t *testing.T) {
	s := NewSnapshotter()
	former := newProc(10, 1, 5, 3, "/bin/app")
	s.Put(former)
	s.AddThread(former, 9, pstypes.Thread{}, 50)
	s.Exec(at(130, newProc(10, 1, 5, 4, "/bin/app")))
	s.AddThread(find(t, s, 10), 12, pstypes.Thread{}, 160)

	found := newProc(10, 1, 5, 4, "/bin/app")
	found.Threads = pstypes.NewThreads(9)
	s.Merge(newScan(100, 200, found))

	threads := find(t, s, 10).Threads
	assert.Equal(t, 1, threads.Len())
	assert.True(t, threads.Contains(12))
}

// The scan visits the memory after the process, so it may have got no further than that. It
// doesn't know what has happened since either.
func TestMergeMmaps(t *testing.T) {
	const start, end, app = 100, 200, "/bin/app"
	type events []func(Snapshotter)
	set := func(time, page uint64, file string) func(Snapshotter) {
		return func(s Snapshotter) {
			proc, _ := s.Find(10)
			s.SetMmap(proc, mmapAt(page, file), time)
		}
	}
	exec := func(time, execID uint64) func(Snapshotter) {
		return func(s Snapshotter) { s.Exec(at(time, newProc(10, 1, 5, execID, app))) }
	}
	tests := map[string]struct {
		events events
		execID uint64
		found  []pstypes.Mmap
		want   string
	}{
		"mapping missed":      {events{set(50, 1, app)}, 3, []pstypes.Mmap{mmapAt(1, app), mmapAt(2, "a")}, app + ":1-1 a:2-2"},
		"removal missed":      {events{set(50, 1, app), set(50, 2, "a")}, 3, []pstypes.Mmap{mmapAt(1, app)}, app + ":1-1"},
		"mapped since":        {events{set(50, 1, app), set(150, 2, "a")}, 3, []pstypes.Mmap{mmapAt(1, app)}, app + ":1-1 a:2-2"},
		"removed since":       {events{set(50, 2, "a"), set(150, 2, "")}, 3, []pstypes.Mmap{mmapAt(1, app), mmapAt(2, "a")}, app + ":1-1"},
		"split since":         {events{set(150, 2, "b")}, 3, []pstypes.Mmap{mmapOf(1, 3, app)}, app + ":1-1 " + app + ":3-3 b:2-2"},
		"not visited":         {events{set(50, 1, app), set(150, 2, "a")}, 3, nil, app + ":1-1 a:2-2"},
		"executed since":      {events{set(110, 1, "old"), exec(120, 4), set(130, 2, app)}, 4, []pstypes.Mmap{mmapAt(2, app)}, app + ":2-2"},
		"execution missed":    {events{set(50, 1, "old")}, 4, []pstypes.Mmap{mmapAt(2, app)}, app + ":2-2"},
		"missed, not visited": {events{set(50, 1, "old")}, 4, nil, ""},
		"visited too early":   {events{set(50, 1, "old"), exec(150, 4), set(160, 2, app)}, 3, []pstypes.Mmap{mmapAt(1, "old")}, app + ":2-2"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			s := NewSnapshotter()
			s.Put(newProc(10, 1, 5, 3, app))
			for _, event := range tt.events {
				event(s)
			}
			before := find(t, s, 10)
			known := layout(before.Mmaps)
			found := newProc(10, 1, 5, tt.execID, app)
			found.Mmaps = tt.found
			scan := newScan(start, end, found)
			scan.HasMmaps = true
			s.Merge(scan)

			assert.Equal(t, tt.want, layout(find(t, s, 10).Mmaps))
			assert.Equal(t, known, layout(before.Mmaps), "a state that was handed out never changes")
		})
	}

	t.Run("nobody keeps track", func(t *testing.T) {
		s := NewSnapshotter()
		s.Put(newProc(10, 1, 5, 3, app))
		set(50, 1, app)(s)
		s.Merge(newScan(start, end, newProc(10, 1, 5, 3, app)))
		assert.Empty(t, find(t, s, 10).Mmaps)
	})
}

func TestChangeLogIsBounded(t *testing.T) {
	var log changeLog
	proc := instance{pid: 10, start: 5}
	for i := range uint32(maxChanges + 10) {
		log.add(change{proc: proc, tid: i, time: uint64(i)})
	}
	changes := log.since(0)[proc]
	require.Len(t, changes, maxChanges)
	assert.Equal(t, uint32(10), changes[0].tid)
	assert.Equal(t, uint32(maxChanges+9), changes[maxChanges-1].tid)
	assert.Len(t, log.since(maxChanges)[proc], 10)
	assert.Empty(t, log.since(maxChanges+10))
}

func TestMergeThreadsAndDirectory(t *testing.T) {
	const visited, partial = 150, 0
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
		"known from an event and changed directory since": {partial, "/new", 160, "/new"},
		"known from an event":                             {partial, "", 160, "/found"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			s := NewSnapshotter()
			known := newProc(10, 1, 5, tt.execID, "/bin/app")
			if tt.execID == partial {
				known.Exe = ""
			}
			known.Cwd, known.CaptureBootTime = tt.cwd, tt.cwdAt
			s.Put(known)
			s.AddThread(known, 11, pstypes.Thread{}, 6)

			found := at(visited, newProc(10, 1, 5, 4, "/bin/app"))
			found.Cwd, found.Threads = "/found", pstypes.NewThreads(12)
			s.Merge(newScan(100, 200, found))

			proc := find(t, s, 10)
			assert.Equal(t, tt.want, proc.Cwd)
			assert.Equal(t, uint64(4), proc.ExecID)
			assert.Equal(t, "/bin/app", proc.Exe)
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
					_ = proc.ThreadCredentials(pid)
					for _, m := range proc.Mmaps {
						_ = m.File
					}
					_ = s.FindParent(proc)
					_, _ = s.FindInstance(identityOf(proc))
				}
			}
		})
	}
	for i := range uint64(2000) {
		pid := uint32(i%15) + 2
		proc := newProc(pid, pid-1, i+2, i, "/bin/app")
		s.Fork(proc)
		s.AddThread(proc, uint32(i), pstypes.Thread{}, i)
		proc = s.SetMmap(proc, mmapAt(i, "/lib/a.so"), i)
		proc = s.SetMmap(proc, mmapAt(i+1, "/lib/b.so"), i)
		proc = s.SetMmap(proc, mmapAt(i, ""), i)
		proc = proc.Clone()
		proc.SetCwd("/tmp", i+2)
		proc.SetCredentials(pstypes.Credentials{RealUID: uint32(i)})
		proc.Threads.Update(uint32(i), pstypes.Thread{Credentials: proc.Credentials})
		proc.SetSession(uint32(i), uint32(i))
		s.Put(proc)
		s.RemoveThread(proc, uint32(i), i)
		if i%3 == 0 {
			s.Exec(newProc(pid, 1, i+2, i+1, "/bin/other"))
		}
		if i%5 == 0 {
			s.Exit(Identity{PID: pid, StartBootTime: i + 2, ExecID: i})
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
	id := Identity{PID: 500, StartBootTime: 1, ExecID: 1}
	b.ReportAllocs()
	for b.Loop() {
		if _, ok := s.FindInstance(id); !ok {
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
		s.Fork(&pstypes.PS{PID: 10, Ppid: 1, ParentStartBootTime: 1, StartBootTime: start, ExecID: 1, Exe: "/bin/sh"})
		s.Exec(&pstypes.PS{PID: 10, Ppid: 1, ParentStartBootTime: 1, StartBootTime: start, ExecID: 2, Exe: "/bin/ls"})
		s.Exit(Identity{PID: 10, StartBootTime: start, ExecID: 2})
	}
}

func BenchmarkSetMmap(b *testing.B) {
	for name, file := range map[string]string{"map": "/lib/a.so", "unmap": ""} {
		b.Run(name, func(b *testing.B) {
			s := NewSnapshotter()
			fresh := newProc(10, 1, 1, 1, "/bin/app")
			for page := range uint64(32) {
				fresh.Mmaps = append(fresh.Mmaps, mmapAt(2*page, "/lib/b.so"))
			}
			proc := fresh
			s.Put(proc)
			page := uint64(0)
			b.ReportAllocs()
			for b.Loop() {
				if page = (page + 1) % 32; page == 0 {
					proc = fresh.Clone()
					s.Put(proc)
				}
				where := 2 * page
				if file != "" {
					where++
				}
				proc = s.SetMmap(proc, mmapAt(where, file), page)
			}
		})
	}
}
