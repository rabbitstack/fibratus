//go:build linux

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
	"expvar"
	"maps"
	"slices"
	"sync"
	"time"

	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

const (
	// maxProcesses bounds the number of processes kept in the state. Beyond it, new
	// processes are not tracked until others exit.
	maxProcesses = 1 << 17
	// maxMmaps bounds the file mappings retained per process.
	maxMmaps = 1024
	// maxExited bounds the number of exited processes that are remembered.
	maxExited = 1024
	// exitedPeriod is for how long an exited process is remembered.
	exitedPeriod = 10 * time.Second
	// maxThreadChanges bounds the number of changes the thread log remembers.
	maxThreadChanges = 4096
)

// processDrops counts the processes that did not fit into the state.
var processDrops = expvar.NewInt("process.state.drops")

// Snapshotter holds the state of the running processes. They are identified by the
// PID, and the threads are kept under the process they belong to.
//
// The methods that change the state expect to be called from one goroutine, in the
// order the events happened. Any goroutine is free to look up processes in the
// meantime. A state that was handed out never changes, because every change is made
// on a copy that replaces it.
type Snapshotter interface {
	// Fork adds the process that its parent has just created.
	Fork(child *pstypes.PS)
	// Exec replaces the state of the process that has just executed a program.
	Exec(proc *pstypes.PS)
	// Exit removes the process and returns its last state, which is nil if the
	// process is unknown. It reports false if the process has already exited.
	Exit(pid uint32, startBootTime uint64) (*pstypes.PS, bool)

	// AddThread adds the thread that started at the given time, in nanoseconds since
	// boot, to the process.
	AddThread(proc *pstypes.PS, tid uint32, bootTime uint64)
	// RemoveThread removes the thread that ended at the given time from the process.
	RemoveThread(proc *pstypes.PS, tid uint32, bootTime uint64)
	// AddMmap adds the memory mapping to the process and returns the new state.
	AddMmap(proc *pstypes.PS, mmap pstypes.Mmap) *pstypes.PS
	// SetCwd changes the working directory of the process and returns the new state.
	// The time tells when the directory was captured, in nanoseconds since boot.
	SetCwd(proc *pstypes.PS, cwd string, bootTime uint64) *pstypes.PS
	// SetUser changes the user and group of the process and returns the new state.
	SetUser(proc *pstypes.PS, uid, gid uint32) *pstypes.PS

	// Put adds a process whose creation was not observed.
	Put(proc *pstypes.PS)
	// Merge repairs the state with the processes found by the scan, which must not be
	// used afterwards. All events that precede the end of the scan must have been
	// applied, except for the lost ones. It returns the number of processes that were
	// missing, had executed another program, and were gone.
	Merge(scan *Scan) (added, updated, removed int)

	// Find returns the state of the running process with the given identifier.
	Find(pid uint32) (*pstypes.PS, bool)
	// FindInstance returns the state of the process that started at the given time.
	// Events can arrive late, so it also finds the processes that exited recently.
	FindInstance(pid uint32, startBootTime uint64) (*pstypes.PS, bool)
	// FindParent returns the state of the parent process, or nil if it is unknown.
	FindParent(proc *pstypes.PS) *pstypes.PS

	// Size returns the number of running processes.
	Size() uint32
	// Close releases the state.
	Close() error
}

// instance identifies a process even if its PID gets reused.
type instance struct {
	pid   uint32
	start uint64
}

func instanceOf(proc *pstypes.PS) instance {
	return instance{pid: proc.PID, start: proc.StartBootTime}
}

type snapshotter struct {
	mu     sync.RWMutex // guards procs and exited
	procs  map[uint32]*pstypes.PS
	exited exitedProcs

	// users and threads are owned by the goroutine that changes the state
	users   *UserResolver
	threads threadLog
}

// NewSnapshotter builds an in-memory Linux process snapshotter.
func NewSnapshotter() Snapshotter {
	return &snapshotter{
		procs:  make(map[uint32]*pstypes.PS),
		exited: exitedProcs{procs: make(map[instance]*pstypes.PS)},
		users:  NewUserResolver(),
	}
}

// Fork is called before the child gets to run, so nothing that is known about the
// identifier is more recent. It either belongs to an older process whose exit was
// lost, or a scan found the child before the events caught up with it.
func (s *snapshotter) Fork(child *pstypes.PS) {
	parent := s.FindParent(child)
	child.SetParent(parent)
	// The child runs the program of its parent. A program can overwrite its name,
	// arguments and environment, so the ones from the time of the execution count. They
	// belong to another program if the last execution of the parent was missed.
	if parent != nil && parent.ExecID == child.ExecID {
		child.Name, child.Args, child.Cmdline = parent.Name, parent.Args, parent.Cmdline
		child.Envs = parent.Envs
		child.Mmaps = slices.Clip(parent.Mmaps)
	}
	s.store(child)
}

// Exec keeps the parent, because the kernel may have handed the process over to
// another one since its creation. Neither the threads nor the mappings survive. If a
// secondary thread executes the program, it takes over the identity of the main one,
// even if that has already exited.
func (s *snapshotter) Exec(proc *pstypes.PS) {
	if known, ok := s.Find(proc.PID); ok && instanceOf(known) == instanceOf(proc) {
		proc.Ppid = known.Ppid
		proc.SetParent(known.Parent)
	}
	s.link(proc)
	s.store(proc)
	s.threads.add(threadChange{proc: instanceOf(proc), time: proc.CaptureBootTime, kind: threadsGone})
}

// Exit ignores the repeated reports of threads that exit at the same time and all
// consider themselves the last one of the process.
func (s *snapshotter) Exit(pid uint32, startBootTime uint64) (*pstypes.PS, bool) {
	id := instance{pid: pid, start: startBootTime}
	s.mu.Lock()
	defer s.mu.Unlock()
	if proc, ok := s.exited.procs[id]; ok {
		return proc, false
	}
	proc := s.procs[pid]
	if proc != nil && proc.StartBootTime <= startBootTime {
		// an older process has to be gone too, or its identifier would still be taken
		delete(s.procs, pid)
	}
	if proc != nil && proc.StartBootTime != startBootTime {
		proc = nil
	}
	s.exited.add(id, proc)
	return proc, true
}

func (s *snapshotter) AddThread(proc *pstypes.PS, tid uint32, bootTime uint64) {
	proc.Threads.Add(tid)
	s.threads.add(threadChange{proc: instanceOf(proc), time: bootTime, tid: tid, kind: threadStarted})
}

// RemoveThread has nothing to do for the main thread. The process lives on until the
// last of its threads exits.
func (s *snapshotter) RemoveThread(proc *pstypes.PS, tid uint32, bootTime uint64) {
	proc.Threads.Remove(tid)
	s.threads.add(threadChange{proc: instanceOf(proc), time: bootTime, tid: tid, kind: threadEnded})
}

// AddMmap replaces the mapping at the same address. The removal of mappings isn't
// observed.
func (s *snapshotter) AddMmap(proc *pstypes.PS, mmap pstypes.Mmap) *pstypes.PS {
	i := slices.IndexFunc(proc.Mmaps, func(m pstypes.Mmap) bool { return m.BaseAddress == mmap.BaseAddress })
	if i < 0 && len(proc.Mmaps) >= maxMmaps || i >= 0 && proc.Mmaps[i] == mmap {
		return proc
	}
	return s.change(proc, func(ps *pstypes.PS) {
		if i >= 0 {
			ps.Mmaps = slices.Clone(ps.Mmaps)
			ps.Mmaps[i] = mmap
			return
		}
		// Earlier states share the array, but they don't see what is appended. Only the
		// most recent one is ever appended to.
		ps.Mmaps = append(ps.Mmaps, mmap)
	})
}

func (s *snapshotter) SetCwd(proc *pstypes.PS, cwd string, bootTime uint64) *pstypes.PS {
	return s.change(proc, func(ps *pstypes.PS) { ps.Cwd, ps.CaptureBootTime = cwd, bootTime })
}

func (s *snapshotter) SetUser(proc *pstypes.PS, uid, gid uint32) *pstypes.PS {
	if proc.UID == uid && proc.GID == gid {
		return proc
	}
	return s.change(proc, func(ps *pstypes.PS) { ps.UID, ps.GID = uid, gid })
}

// change replaces the state of the process with a changed copy. The state of a
// process that has exited is final.
func (s *snapshotter) change(proc *pstypes.PS, apply func(*pstypes.PS)) *pstypes.PS {
	if current, _ := s.Find(proc.PID); current != proc {
		return proc
	}
	proc = proc.Clone()
	apply(proc)
	s.store(proc)
	return proc
}

// Put must not bring back a process that has exited, nor replace the one that has
// taken over its identifier.
func (s *snapshotter) Put(proc *pstypes.PS) {
	s.link(proc)
	if !s.isGone(proc) {
		s.store(proc)
	}
}

func (s *snapshotter) Merge(scan *Scan) (added, updated, removed int) {
	changes := s.threads.since(scan.Start)
	// parents come first, so their children can be linked to them
	for _, proc := range scan.sorted() {
		if s.isGone(proc) {
			continue
		}
		if known, ok := s.Find(proc.PID); !ok || instanceOf(known) != instanceOf(proc) {
			added++
		} else {
			if known.ExecID < proc.ExecID {
				updated++
			}
			for _, c := range changes[instanceOf(proc)] {
				c.apply(proc.Threads)
			}
			proc = reconcile(known, proc)
		}
		s.link(proc)
		s.store(proc)
	}
	return added, updated, s.removeMissing(scan)
}

// reconcile combines what is known about a process with what a scan has found. The
// process may have moved on since the scan came across it.
func reconcile(known, found *pstypes.PS) *pstypes.PS {
	proc := known.Clone()
	switch {
	case found.ExecID < known.ExecID:
		return proc
	case found.ExecID == known.ExecID:
		proc.Threads.Assign(found.Threads)
		proc.UID, proc.GID = found.UID, found.GID
	default:
		// An execution was missed. It doesn't change who created the process.
		proc = found.Clone()
		proc.Ppid = known.Ppid
		proc.SetParent(known.Parent)
	}
	latest := known
	if known.Cwd == "" || known.CaptureBootTime < found.CaptureBootTime {
		latest = found
	}
	proc.Cwd, proc.CaptureBootTime = latest.Cwd, latest.CaptureBootTime
	return proc
}

// removeMissing removes the processes that were running before the scan and that it
// didn't find. The ones the sensor can't see are never part of a scan.
func (s *snapshotter) removeMissing(scan *Scan) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	size := len(s.procs)
	maps.DeleteFunc(s.procs, func(pid uint32, proc *pstypes.PS) bool {
		_, found := scan.procs[pid]
		return !found && proc.SensorPID != 0 && proc.CaptureBootTime < scan.Start
	})
	return size - len(s.procs)
}

// link connects the process with its parent, unless it already is.
func (s *snapshotter) link(proc *pstypes.PS) {
	if proc.Parent == nil {
		proc.SetParent(s.FindParent(proc))
	}
}

// store completes the state and makes it the current one of the process.
func (s *snapshotter) store(proc *pstypes.PS) {
	if proc.Threads == nil {
		proc.Threads = pstypes.NewThreads()
	}
	proc.Username = s.users.GetUser(proc.UID)

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.procs[proc.PID]; !ok && len(s.procs) >= maxProcesses {
		processDrops.Add(1)
		return
	}
	s.procs[proc.PID] = proc
}

// isGone reports whether the process has exited recently or a younger one goes by
// its identifier.
func (s *snapshotter) isGone(proc *pstypes.PS) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.exited.procs[instanceOf(proc)]; ok {
		return true
	}
	known, ok := s.procs[proc.PID]
	return ok && known.StartBootTime > proc.StartBootTime
}

func (s *snapshotter) Find(pid uint32) (*pstypes.PS, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	proc, ok := s.procs[pid]
	return proc, ok
}

func (s *snapshotter) FindInstance(pid uint32, startBootTime uint64) (*pstypes.PS, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if proc, ok := s.procs[pid]; ok && proc.StartBootTime == startBootTime {
		return proc, true
	}
	proc := s.exited.procs[instance{pid: pid, start: startBootTime}]
	return proc, proc != nil
}

// FindParent rules out a process that is younger than its child. It was given the
// identifier of the parent after that had exited.
func (s *snapshotter) FindParent(proc *pstypes.PS) *pstypes.PS {
	parent, ok := s.Find(proc.Ppid)
	if !ok || parent.StartBootTime > proc.StartBootTime {
		return nil
	}
	return parent
}

func (s *snapshotter) Size() uint32 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return uint32(len(s.procs))
}

func (s *snapshotter) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.procs)
	s.exited = exitedProcs{procs: make(map[instance]*pstypes.PS)}
	return nil
}

// exitedProcs remembers the processes that exited recently. Their state is nil if
// they were unknown.
type exitedProcs struct {
	procs map[instance]*pstypes.PS
	// exits lists the processes in the order they exited
	exits []exit
}

type exit struct {
	id   instance
	time time.Time
}

// add remembers the process and forgets the ones whose time is up.
func (e *exitedProcs) add(id instance, proc *pstypes.PS) {
	now := time.Now()
	for len(e.exits) > 0 && (len(e.exits) >= maxExited || now.Sub(e.exits[0].time) > exitedPeriod) {
		delete(e.procs, e.exits[0].id)
		e.exits = e.exits[1:]
	}
	e.exits = append(e.exits, exit{id: id, time: now})
	e.procs[id] = proc
}

// threadLog remembers the latest changes of threads. A scan visits the threads one after
// the other while they come and go, so it takes the log to bring its result up to date.
type threadLog struct {
	changes []threadChange // a ring once it is full
	oldest  int
}

type threadChange struct {
	proc instance
	time uint64
	tid  uint32
	kind threadChangeKind
}

type threadChangeKind uint8

const (
	threadStarted threadChangeKind = iota
	threadEnded
	// threadsGone tells that the process has executed a program, which ends all of
	// its threads.
	threadsGone
)

func (c *threadChange) apply(threads *pstypes.Threads) {
	switch c.kind {
	case threadStarted:
		threads.Add(c.tid)
	case threadEnded:
		threads.Remove(c.tid)
	case threadsGone:
		threads.Assign(pstypes.NewThreads())
	}
}

func (l *threadLog) add(c threadChange) {
	if len(l.changes) < maxThreadChanges {
		l.changes = append(l.changes, c)
		return
	}
	l.changes[l.oldest] = c
	l.oldest = (l.oldest + 1) % maxThreadChanges
}

// since returns what has changed from the given time on, in the order it happened.
func (l *threadLog) since(time uint64) map[instance][]threadChange {
	changes := make(map[instance][]threadChange)
	for i := range l.changes {
		c := l.changes[(l.oldest+i)%len(l.changes)]
		if c.time >= time {
			changes[c.proc] = append(changes[c.proc], c)
		}
	}
	return changes
}
