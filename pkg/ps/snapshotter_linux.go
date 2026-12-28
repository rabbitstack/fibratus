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
	"os"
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
	// maxHistory bounds the number of former states that are remembered, both of
	// processes that exited and of processes that executed another program.
	maxHistory = 1024
	// historyPeriod is for how long a former state is remembered.
	historyPeriod = 10 * time.Second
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
	Exit(id Identity) (*pstypes.PS, bool)

	// AddThread adds the thread that started at the given time, in nanoseconds since
	// boot, to the process.
	AddThread(proc *pstypes.PS, tid uint32, thread pstypes.Thread, bootTime uint64)
	// RemoveThread removes the thread that ended at the given time from the process.
	RemoveThread(proc *pstypes.PS, tid uint32, bootTime uint64)
	// WithCredentials returns the state of the process on behalf of a thread that has the
	// given credentials. It doesn't change the process.
	WithCredentials(proc *pstypes.PS, creds pstypes.Credentials) *pstypes.PS
	// AddMmap adds the memory mapping to the process and returns the new state.
	AddMmap(proc *pstypes.PS, mmap pstypes.Mmap) *pstypes.PS
	// RemoveMmaps removes the memory mappings inside the region from the process and
	// returns the new state.
	RemoveMmaps(proc *pstypes.PS, addr, size uint64) *pstypes.PS

	// Put stores the state of a process, either because its creation was not observed
	// or because it has changed. It reports false if the process has exited since.
	Put(proc *pstypes.PS) bool
	// Merge repairs the state with the processes found by the scan, which must not be
	// used afterwards. All events that precede the end of the scan must have been
	// applied, except for the lost ones. It returns the number of processes that were
	// missing, had executed another program, and were gone.
	Merge(scan *Scan) (added, updated, removed int)

	// Find returns the state of the running process with the given identifier.
	Find(pid uint32) (*pstypes.PS, bool)
	// FindInstance returns the state of the process while it was running the program.
	// Events can arrive late, so it also finds the processes that exited or executed
	// another program recently.
	FindInstance(id Identity) (*pstypes.PS, bool)
	// FindParent returns the state of the parent process, or nil if it is unknown.
	FindParent(proc *pstypes.PS) *pstypes.PS

	// Size returns the number of running processes.
	Size() uint32
	// Close releases the state.
	Close() error
}

// Identity tells which process an event is about, and what it was running back then.
type Identity struct {
	PID uint32
	// StartBootTime tells the process apart from others that went by the same PID.
	StartBootTime uint64
	// ExecID tells the program apart from others that the process has executed. If it
	// is zero, the last one is meant.
	ExecID uint64
}

func identityOf(proc *pstypes.PS) Identity {
	return Identity{PID: proc.PID, StartBootTime: proc.StartBootTime, ExecID: proc.ExecID}
}

// instance identifies a process no matter what it is running.
type instance struct {
	pid   uint32
	start uint64
}

func instanceOf(proc *pstypes.PS) instance { return identityOf(proc).instance() }

func (id Identity) instance() instance { return instance{pid: id.PID, start: id.StartBootTime} }

type snapshotter struct {
	mu    sync.RWMutex // guards the fields below
	procs map[uint32]*pstypes.PS
	// exited holds the last states of processes. They are nil if the process was
	// unknown.
	exited history[instance]
	// replaced holds the last states of processes before they executed another program
	replaced history[Identity]

	// users and threads are owned by the goroutine that changes the state
	users   *UserResolver
	threads threadLog
}

// NewSnapshotter builds an in-memory Linux process snapshotter.
func NewSnapshotter() Snapshotter {
	return &snapshotter{
		procs:    make(map[uint32]*pstypes.PS),
		exited:   newHistory[instance](),
		replaced: newHistory[Identity](),
		users:    NewUserResolver(),
	}
}

// Fork is called before the child gets to run, so nothing that is known about the
// identifier is more recent. It either belongs to an older process whose exit was
// lost, or a scan found the child before the events caught up with it.
func (s *snapshotter) Fork(child *pstypes.PS) {
	parent := s.creatorOf(child)
	// The child runs the program of its parent. A program can overwrite its name,
	// arguments and environment, so the ones from the time of the execution count.
	child.Name, child.Args, child.Cmdline = parent.Name, parent.Args, parent.Cmdline
	keepProgram(child, parent)
	child.Mmaps = slices.Clip(parent.Mmaps)
	child.SetParent(parent)
	s.store(child)
}

// creatorOf returns the state of the parent at the time it created the process. If the
// parent or its last execution was missed, the child tells what it was running.
func (s *snapshotter) creatorOf(child *pstypes.PS) *pstypes.PS {
	id := Identity{PID: child.Ppid, StartBootTime: child.ParentStartBootTime, ExecID: child.ExecID}
	if proc, ok := s.FindInstance(id); ok && !proc.IsPartial() {
		return proc
	}
	known := s.FindParent(child)
	if known == nil {
		known = &pstypes.PS{}
	}
	creator := child.Clone()
	creator.PID, creator.StartBootTime = id.PID, id.StartBootTime
	creator.StartTime = child.StartTime.Add(-time.Duration(child.StartBootTime - id.StartBootTime))
	creator.Username = s.username(creator)
	creator.Threads = known.Threads
	keepParent(creator, known)
	return creator
}

// Exec keeps the parent, because the kernel may have handed the process over to
// another one since its creation. Neither the threads nor the mappings survive. If a
// secondary thread executes the program, it takes over the identity of the main one,
// even if that has already exited.
func (s *snapshotter) Exec(proc *pstypes.PS) {
	if known, ok := s.Find(proc.PID); ok && instanceOf(known) == instanceOf(proc) {
		keepParent(proc, known)
	}
	s.link(proc)
	s.store(proc)
	s.threads.add(threadChange{proc: instanceOf(proc), time: proc.CaptureBootTime, kind: threadsGone})
}

// Exit ignores the repeated reports of threads that exit at the same time and all
// consider themselves the last one of the process.
func (s *snapshotter) Exit(id Identity) (*pstypes.PS, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	last := s.find(id)
	if _, ok := s.exited.states[id.instance()]; ok {
		return last, false
	}
	proc := s.procs[id.PID]
	if proc != nil && proc.StartBootTime <= id.StartBootTime {
		// an older process has to be gone too, or its identifier would still be taken
		delete(s.procs, id.PID)
	}
	if proc != nil && proc.StartBootTime != id.StartBootTime {
		proc = nil
	}
	s.exited.add(id.instance(), proc)
	return last, true
}

func (s *snapshotter) AddThread(proc *pstypes.PS, tid uint32, thread pstypes.Thread, bootTime uint64) {
	proc.Threads.Add(tid, thread)
	s.threads.add(threadChange{proc: instanceOf(proc), time: bootTime, tid: tid, kind: threadStarted})
}

// RemoveThread has nothing to do for the main thread. The process lives on until the
// last of its threads exits.
func (s *snapshotter) RemoveThread(proc *pstypes.PS, tid uint32, bootTime uint64) {
	proc.Threads.Remove(tid)
	s.threads.add(threadChange{proc: instanceOf(proc), time: bootTime, tid: tid, kind: threadEnded})
}

func (s *snapshotter) WithCredentials(proc *pstypes.PS, creds pstypes.Credentials) *pstypes.PS {
	if proc.Credentials == creds {
		return proc
	}
	proc = proc.Clone()
	proc.SetCredentials(creds)
	proc.Username = s.username(proc)
	return proc
}

// AddMmap replaces the mapping at the same address.
func (s *snapshotter) AddMmap(proc *pstypes.PS, mmap pstypes.Mmap) *pstypes.PS {
	i := slices.IndexFunc(proc.Mmaps, func(m pstypes.Mmap) bool { return m.BaseAddress == mmap.BaseAddress })
	if i < 0 && len(proc.Mmaps) >= maxMmaps || i >= 0 && proc.Mmaps[i] == mmap {
		return proc
	}
	// Earlier states share the array, but they don't see what is appended. That is why
	// only the current one may be appended to.
	if current, _ := s.Find(proc.PID); current != proc {
		return proc
	}
	proc = proc.Clone()
	if i < 0 {
		proc.Mmaps = append(proc.Mmaps, mmap)
	} else {
		proc.Mmaps = slices.Clone(proc.Mmaps)
		proc.Mmaps[i] = mmap
	}
	s.store(proc)
	return proc
}

// RemoveMmaps keeps the mappings of which only a part is inside the region.
func (s *snapshotter) RemoveMmaps(proc *pstypes.PS, addr, size uint64) *pstypes.PS {
	page := uint64(os.Getpagesize())
	end := (addr + size + page - 1) &^ (page - 1) // the kernel unmaps entire pages
	inside := func(m pstypes.Mmap) bool {
		base := m.BaseAddress.Uint64()
		return base >= addr && base+m.Size <= end
	}
	if !slices.ContainsFunc(proc.Mmaps, inside) {
		return proc
	}
	if current, _ := s.Find(proc.PID); current != proc {
		return proc
	}
	proc = proc.Clone()
	proc.Mmaps = slices.DeleteFunc(slices.Clone(proc.Mmaps), inside)
	s.store(proc)
	return proc
}

// Put must not bring back a process that has exited, nor replace the one that has
// taken over its identifier.
func (s *snapshotter) Put(proc *pstypes.PS) bool {
	s.link(proc)
	if s.isGone(proc) {
		return false
	}
	s.store(proc)
	return true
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
			if known.ExecID < proc.ExecID || known.IsPartial() {
				updated++
			}
			for _, c := range changes[instanceOf(proc)] {
				c.apply(proc.Threads, known.Threads)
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
	case found.ExecID == known.ExecID && !known.IsPartial():
		proc.Threads.Assign(found.Threads)
		proc.SetCredentials(found.Credentials)
		proc.SetSession(found.PGID, found.SessionID)
		proc.TTY, proc.LoginUID, proc.InContainer = found.TTY, found.LoginUID, found.InContainer
		if known.ExeInode.Ino == 0 {
			keepProgram(proc, found) // the execution was missed
		}
	default:
		// an execution was missed
		proc = found.Clone()
		keepParent(proc, known)
	}
	latest := known
	if known.Cwd == "" || known.CaptureBootTime < found.CaptureBootTime {
		latest = found
	}
	proc.Cwd, proc.CaptureBootTime = latest.Cwd, latest.CaptureBootTime
	return proc
}

// removeMissing removes the processes that were running before the scan and that it
// didn't find, provided that it would have.
func (s *snapshotter) removeMissing(scan *Scan) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	size := len(s.procs)
	maps.DeleteFunc(s.procs, func(pid uint32, proc *pstypes.PS) bool {
		_, found := scan.procs[pid]
		return !found && proc.CaptureBootTime < scan.Start && scan.covers(proc)
	})
	return size - len(s.procs)
}

// keepParent adopts the parent from the known state of the process. Executing a program
// doesn't change who created the process, but the kernel may have handed it over to
// another parent since.
func keepParent(proc, known *pstypes.PS) {
	proc.Ppid, proc.ParentStartBootTime = known.Ppid, known.ParentStartBootTime
	proc.SetParent(known.Parent)
}

// keepProgram adopts what the other state tells about the program that both have in common.
// These are the attributes that the event of a fork leaves out.
func keepProgram(proc, known *pstypes.PS) {
	proc.Envs = known.Envs
	proc.ExecTime, proc.ExeInode = known.ExecTime, known.ExeInode
	proc.IsExeWritable, proc.IsExeMemfd = known.IsExeWritable, known.IsExeMemfd
	proc.Stdin, proc.Stdout, proc.Stderr = known.Stdin, known.Stdout, known.Stderr
}

// link connects the process with its parent, unless it already is.
func (s *snapshotter) link(proc *pstypes.PS) {
	if proc.Parent == nil {
		proc.SetParent(s.FindParent(proc))
	}
}

// store completes the state and makes it the current one of the process. The former
// state is remembered if it belongs to another program.
func (s *snapshotter) store(proc *pstypes.PS) {
	if proc.Threads == nil {
		proc.Threads = pstypes.NewThreads()
	}
	proc.Username = s.username(proc)

	s.mu.Lock()
	defer s.mu.Unlock()
	former, ok := s.procs[proc.PID]
	if !ok && len(s.procs) >= maxProcesses {
		processDrops.Add(1)
		return
	}
	if ok && instanceOf(former) == instanceOf(proc) && former.ExecID != proc.ExecID {
		s.replaced.add(identityOf(former), former)
	}
	s.procs[proc.PID] = proc
}

// username returns the name of the real user. Only the accounts of the host are known, and
// none of them but root is behind the same identifier in a container.
func (s *snapshotter) username(proc *pstypes.PS) string {
	uid := proc.Credentials.RealUID
	if proc.InContainer && uid != 0 {
		return ""
	}
	return s.users.GetUser(uid)
}

// isGone reports whether the process has exited recently or a younger one goes by
// its identifier.
func (s *snapshotter) isGone(proc *pstypes.PS) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if _, ok := s.exited.states[instanceOf(proc)]; ok {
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

func (s *snapshotter) FindInstance(id Identity) (*pstypes.PS, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	proc := s.find(id)
	return proc, proc != nil
}

// find is FindInstance for callers that hold the lock.
func (s *snapshotter) find(id Identity) *pstypes.PS {
	proc := s.procs[id.PID]
	if proc == nil || proc.StartBootTime != id.StartBootTime {
		proc = s.exited.states[id.instance()]
	}
	if id.ExecID != 0 && (proc == nil || proc.ExecID != id.ExecID) {
		proc = s.replaced.states[id]
	}
	return proc
}

// FindParent rules out a process that was given the identifier of the parent after that
// had exited. It is younger than the child in any case.
func (s *snapshotter) FindParent(proc *pstypes.PS) *pstypes.PS {
	parent, ok := s.Find(proc.Ppid)
	if !ok || parent.StartBootTime > proc.StartBootTime {
		return nil
	}
	if proc.ParentStartBootTime != 0 && parent.StartBootTime != proc.ParentStartBootTime {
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
	s.exited = newHistory[instance]()
	s.replaced = newHistory[Identity]()
	return nil
}

// history remembers former states of processes for a while.
type history[K comparable] struct {
	states map[K]*pstypes.PS
	// entries lists the keys in the order they were added
	entries []historyEntry[K]
}

type historyEntry[K comparable] struct {
	key  K
	time time.Time
}

func newHistory[K comparable]() history[K] {
	return history[K]{states: make(map[K]*pstypes.PS)}
}

// add remembers the state and forgets the ones whose time is up.
func (h *history[K]) add(key K, proc *pstypes.PS) {
	now := time.Now()
	for len(h.entries) > 0 && (len(h.entries) >= maxHistory || now.Sub(h.entries[0].time) > historyPeriod) {
		delete(h.states, h.entries[0].key)
		h.entries = h.entries[1:]
	}
	h.entries = append(h.entries, historyEntry[K]{key: key, time: now})
	h.states[key] = proc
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

// apply makes up for the change that the scan didn't get to see. The known threads tell
// what the ones that have started are like by now.
func (c *threadChange) apply(found, known *pstypes.Threads) {
	switch c.kind {
	case threadStarted:
		if thread, ok := known.Get(c.tid); ok {
			found.Add(c.tid, thread)
		}
	case threadEnded:
		found.Remove(c.tid)
	case threadsGone:
		found.Assign(pstypes.NewThreads())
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
