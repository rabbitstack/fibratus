/*
 * Copyright 2019-2020 by Nedim Sabic Sabic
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
	"errors"
	"expvar"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/multierror"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"golang.org/x/sys/windows"

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/handle"
	htypes "github.com/rabbitstack/fibratus/pkg/handle/types"
	"github.com/rabbitstack/fibratus/pkg/pe"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	log "github.com/sirupsen/logrus"
)

// SystemPID designates the pid of the system process that acts as the container for system threads
const SystemPID uint32 = 4

// maxMmaps bounds the memory mappings retained per process.
const maxMmaps = 4096

var (
	// reapPeriod specifies the interval for triggering the housekeeping of dead processes
	reapPeriod = time.Minute * 2

	// dirtyPeriod specifies for how long the state of the terminated process
	// is retained in the dirty map to serve the events that arrive late
	dirtyPeriod = time.Second * 5

	// startSkew is the tolerance applied when comparing event timestamps with the process
	// start time. The start time is read from the OS, while the event timestamp is stamped
	// by the tracing session, so the two clocks may disagree slightly.
	startSkew = time.Millisecond * 100

	processLookupFailureCount = expvar.NewInt("process.lookup.failure.count")
	reapedProcesses           = expvar.NewInt("process.reaped")
	processCount              = expvar.NewInt("process.count")
	threadCount               = expvar.NewInt("process.thread.count")
	moduleCount               = expvar.NewInt("process.module.count")
	mmapCount                 = expvar.NewInt("process.mmap.count")
	mmapsDropped              = expvar.NewInt("process.mmap.dropped")
	pebReadErrors             = expvar.NewInt("process.peb.read.errors")
	processEnrichments        = expvar.NewInt("process.enrichments")
)

// Snapshotter is the interface that exposes a set of methods all process snapshotters have to satisfy. It stores the state
// of all running processes in the system including its threads, dynamically loaded libraries, handles/file descriptors
// and other metadata.
//
// The snapshotter is agnostic of the event layout. The events are converted into the process state types by the
// mappers before they are handed to the snapshotter.
type Snapshotter interface {
	// AddProcess appends a new process state to the snapshotter. If the state is derived
	// from the NT kernel logger events, it is enriched with extra metadata such as process' env
	// variables, handles, PE metadata for Windows binaries and so on. The process state that was
	// derived from the internal events only enriches the existing state, or creates the
	// state placeholder, if there is none.
	AddProcess(*pstypes.PS) error

	// RemoveProcess removes the process state from the snapshotter.
	RemoveProcess(pid uint32)

	// AddThread adds the thread to the process identified by the thread pid.
	AddThread(pstypes.Thread)

	// RemoveThread removes the thread from the given process.
	RemoveThread(pid uint32, tid uint32)

	// FindThreadOwner returns the id of the process the thread belongs to. The OS is
	// never queried, since the thread may have already exited.
	FindThreadOwner(tid uint32) (uint32, bool)

	// AddModule adds the module to the specified process.
	AddModule(pid uint32, mod pstypes.Module)

	// RemoveModule removes the module the given process.
	RemoveModule(pid uint32, addr va.Address)

	// AddMmap adds a new memory mapping (data memory-mapped file, image, or pagefile) to the specified process.
	AddMmap(pid uint32, mmap pstypes.Mmap)

	// RemoveMmap removes memory mapping at the given base address.
	RemoveMmap(pid uint32, addr va.Address)

	// Find attempts to retrieve process' state for the specified process identifier. Returns true
	// if the process was find in the state. Otherwise, returns false and constructs a fresh process
	// state by querying the OS via API functions.
	Find(pid uint32) (*pstypes.PS, bool)

	// Contains checks if the process state in present in the snapshotter. Returns true
	// if the process was find in the state.
	Contains(pid uint32) (*pstypes.PS, bool)

	// FindParent returns the state of the parent process, or nil if the snapshotter
	// doesn't have it. The OS is never queried, since the parent has usually exited.
	FindParent(proc *pstypes.PS) *pstypes.PS

	// FindModule traverses loaded modules of all processes in the snapshot and
	// if there is module with the specified base address, it returns its metadata.
	FindModule(addr va.Address) (*pstypes.Module, bool)

	// FindAllModules finds all unique modules across the snapshotter state.
	FindAllModules() map[string]pstypes.Module

	// FindAndPut attempts to retrieve process' state for the specified process identifier.
	// If the snapshotter doesn't have the process, its state is built from the OS and stored,
	// unless there is no such process.
	FindAndPut(pid uint32) *pstypes.PS

	// Put inserts the process state into snapshotter.
	Put(*pstypes.PS)

	// Size returns the total number of process state items.
	Size() uint32

	// Close closes process snapshotter and disposes all allocated resources.
	Close() error
}

type snapshotter struct {
	sync.RWMutex
	procs map[uint32]*pstypes.PS

	// threads maps the thread id to the id of its process.
	threads map[uint32]uint32

	dirty     map[uint32]*pstypes.PS
	dirtyLock sync.RWMutex

	quit      chan struct{}
	closeOnce sync.Once
	config    *config.Config

	hsnap handle.Snapshotter

	users *UserResolver

	capture bool
}

// NewSnapshotter returns a new instance of the process snapshotter.
func NewSnapshotter(hsnap handle.Snapshotter, config *config.Config) Snapshotter {
	s := &snapshotter{
		procs:   make(map[uint32]*pstypes.PS),
		threads: make(map[uint32]uint32),
		dirty:   make(map[uint32]*pstypes.PS),
		quit:    make(chan struct{}),
		config:  config,
		hsnap:   hsnap,
		users:   Users(),
	}

	go s.gcDeadProcesses()

	return s
}

// NewSnapshotterFromCapture restores the snapshotter state from the capture file.
func NewSnapshotterFromCapture(hsnap handle.Snapshotter, config *config.Config) Snapshotter {
	s := &snapshotter{
		procs:   make(map[uint32]*pstypes.PS),
		threads: make(map[uint32]uint32),
		dirty:   make(map[uint32]*pstypes.PS),
		quit:    make(chan struct{}),
		config:  config,
		hsnap:   hsnap,
		users:   Users(),
		capture: true,
	}

	return s
}

func (s *snapshotter) AddProcess(proc *pstypes.PS) error {
	if proc == nil {
		return nil
	}

	if s.capture {
		s.addProcessFromCapture(proc)
		return nil
	}

	s.RLock()
	existing := s.procs[proc.PID]
	s.RUnlock()

	var err error
	if !proc.IsCreatedFromSystemLogger {
		// the process and parent sequence numbers are reported by the internal events
		// starting from the schema version 3. If the number is present, the UUID is
		// derived from it without querying the OS. For the older versions, InitUUID falls
		// back to querying the sequence number from the process object on demand, unless
		// the existing state derived from the system logger already carries the exact UUID
		if proc.SeqNum != 0 || existing == nil || !existing.IsUUIDExact() {
			proc.InitUUID()
		}
		// the internal events carry the process sequence number
		// so the UUID is derived from it without querying the OS
		if proc.SeqNum != 0 {
			proc.InitUUID()
		}
		// the internal events report the token integrity level only starting from the
		// version 3 of the event schema. For the older versions, the process token has
		// to be queried on demand, unless the existing state already carries the level
		if proc.TokenIntegrityLevel == "" && (existing == nil || !existing.HasTokenIntegrityLevel()) {
			err = queryTokenIntegrity(proc)
		}
	} else {
		// the sequence number that came with the internal event is
		// preferred over querying the OS for it, so inherit it before
		// the UUID is derived
		if existing != nil && !existing.IsCreatedFromSystemLogger && existing.Equals(proc, startSkew) {
			proc.InheritSeqNum(existing)
		}
		// the token attributes are queried only if the process state isn't going
		// to be enriched by the internal event that carries them. Older versions
		// of the internal events don't report the integrity level, so the token is
		// also queried if the existing state derived from such an event lacks it.
		// Enrichment is best-effort
		err = s.populateProc(proc, existing == nil || existing.IsCreatedFromSystemLogger || !existing.HasTokenIntegrityLevel())
		// derive the UUID while the process is most likely alive. If it was
		// deferred until the first request, the process could be gone by
		// then, and the less robust variant of the UUID would be computed
		// for the same process instance
		proc.InitUUID()
	}

	s.Lock()
	defer s.Unlock()

	current := s.procs[proc.PID]

	if !proc.IsCreatedFromSystemLogger {
		switch {
		case current == nil:
			// no state yet, so keep the placeholder until the NT kernel logger events show up
			s.procs[proc.PID] = proc
			processCount.Add(1)
		case current.IsCreatedFromSystemLogger:
			// state exists derived from the core kernel events exists so we enrich it
			current.Merge(proc)
			// the sequence number from the internal event wins over the one
			// that may have been queried from the OS
			current.AssignUUID(proc)
		default:
			discountMmaps(current)
			s.procs[proc.PID] = proc
		}
		return err
	}

	switch {
	case current == nil:
		processCount.Add(1)
	case !current.IsCreatedFromSystemLogger:
		// enrich the newly arrived process state with the state previously derived
		// from the internal event
		proc.Merge(current)
		// if the process UUID has been initialized when the internal event arrived,
		// reassign it to the current process state
		proc.AssignUUID(current)
		processEnrichments.Add(1)
	}

	// assign the parent reference
	if proc.Ppid != proc.PID {
		proc.Parent = s.findParentProc(proc)
	}
	if current != nil {
		discountMmaps(current)
	}
	s.procs[proc.PID] = proc

	return err
}

func (s *snapshotter) RemoveProcess(pid uint32) {
	s.Lock()
	defer s.Unlock()

	proc := s.procs[pid]
	if proc == nil {
		return
	}
	delete(s.procs, pid)
	processCount.Add(-1)
	discountMmaps(proc)
	s.removeThreadOwners(proc)

	// move the process to the dirty map. This is required
	// to prevent dropping process state from events when
	// TerminateProcess event is emitted before subsequent
	// events arrive
	s.dirtyLock.Lock()
	s.dirty[pid] = proc
	s.dirtyLock.Unlock()

	// schedule the removal. The pid can be reused in the
	// meantime, so the removal must not drop the dirty
	// state of the process that reused it
	time.AfterFunc(dirtyPeriod, func() {
		s.dirtyLock.Lock()
		defer s.dirtyLock.Unlock()
		if s.dirty[pid] == proc {
			delete(s.dirty, pid)
			log.Debugf("dirty process removed: %s. Dirty procs: %d", proc.Name, len(s.dirty))
		}
	})

	// resets the parent of all child processes
	for _, child := range s.procs {
		if child.Ppid == pid && child.PID != pid {
			child.SetParent(nil)
		}
	}
}

func (s *snapshotter) AddThread(thread pstypes.Thread) {
	s.Lock()
	// the process may not be known yet
	s.threads[thread.Tid] = thread.Pid
	proc := s.procs[thread.Pid]
	s.Unlock()
	// the thread rundown events can be delivered for the thread that
	// was previously added, so count only the threads that are new
	if proc != nil && proc.AddThread(thread) {
		threadCount.Add(1)
	}
}

func (s *snapshotter) RemoveThread(pid uint32, tid uint32) {
	s.Lock()
	s.removeThreadOwner(pid, tid)
	proc := s.procs[pid]
	s.Unlock()
	if proc != nil && proc.RemoveThread(tid) {
		threadCount.Add(-1)
	}
}

func (s *snapshotter) FindThreadOwner(tid uint32) (uint32, bool) {
	s.RLock()
	defer s.RUnlock()
	pid, ok := s.threads[tid]
	return pid, ok
}

// removeThreadOwner drops the owner of the thread, unless another process already
// got the same thread id. The lock must be held.
func (s *snapshotter) removeThreadOwner(pid, tid uint32) {
	if s.threads[tid] == pid {
		delete(s.threads, tid)
	}
}

// removeThreadOwners drops the threads whose exit was never reported before their
// process is gone. The lock must be held.
func (s *snapshotter) removeThreadOwners(proc *pstypes.PS) {
	proc.RLock()
	defer proc.RUnlock()
	for tid := range proc.Threads {
		s.removeThreadOwner(proc.PID, tid)
	}
}

func (s *snapshotter) AddModule(pid uint32, mod pstypes.Module) {
	proc := s.findProc(pid)
	if proc == nil {
		// The security telemetry session can lag behind the kernel session,
		// which already unloaded the modules of the terminated process. They
		// are restored in the dirty state to symbolize its late events. Dirty
		// modules aren't counted, as no unload event is going to follow.
		s.dirtyLock.RLock()
		proc = s.dirty[pid]
		s.dirtyLock.RUnlock()
		if proc != nil {
			proc.AddModule(mod)
		}
		return
	}
	// the module may be already present, e.g. the rundown event
	// is delivered for the module that was previously loaded. The
	// counter is bumped only if the module was really appended
	if proc.AddModule(mod) {
		moduleCount.Add(1)
	}
}

func (s *snapshotter) RemoveModule(pid uint32, addr va.Address) {
	proc := s.findProc(pid)
	if proc != nil && proc.RemoveModule(addr) {
		moduleCount.Add(-1)
	}
}

func (s *snapshotter) FindModule(addr va.Address) (*pstypes.Module, bool) {
	s.RLock()
	defer s.RUnlock()
	for _, proc := range s.procs {
		proc.RLock()

		idx := slices.IndexFunc(proc.Modules, func(mod pstypes.Module) bool {
			return mod.BaseAddress == addr
		})

		if idx >= 0 {
			mod := &proc.Modules[idx]
			proc.RUnlock()
			return mod, true
		}

		proc.RUnlock()
	}
	return nil, false
}

func (s *snapshotter) FindAllModules() map[string]pstypes.Module {
	s.RLock()
	defer s.RUnlock()

	mods := make(map[string]pstypes.Module)

	for _, proc := range s.procs {
		proc.RLock()
		for _, mod := range proc.Modules {
			if _, exists := mods[mod.Name]; !exists {
				mods[mod.Name] = mod
			}
		}
		proc.RUnlock()
	}
	return mods
}

func (s *snapshotter) AddMmap(pid uint32, mmap pstypes.Mmap) {
	proc := s.findProc(pid)
	if proc == nil {
		return
	}
	added, ok := proc.AddMmap(mmap, maxMmaps)
	switch {
	case added:
		mmapCount.Add(1)
	case !ok:
		mmapsDropped.Add(1)
	}
}

func (s *snapshotter) RemoveMmap(pid uint32, addr va.Address) {
	proc := s.findProc(pid)
	if proc != nil && proc.RemoveMmap(addr) {
		mmapCount.Add(-1)
	}
}

// discountMmaps deducts the memory mappings of the process that is gone. The unmap
// events of its address space arrive after the process is removed from the snapshot.
func discountMmaps(proc *pstypes.PS) {
	proc.RLock()
	defer proc.RUnlock()
	mmapCount.Add(-int64(len(proc.Mmaps)))
}

func (s *snapshotter) Close() error {
	s.closeOnce.Do(func() { close(s.quit) })
	return nil
}

func (s *snapshotter) Put(proc *pstypes.PS) {
	if proc != nil {
		s.Lock()
		defer s.Unlock()
		if _, exists := s.procs[proc.PID]; !exists {
			processCount.Add(1)
		}
		s.procs[proc.PID] = proc
	}
}

func (s *snapshotter) FindAndPut(pid uint32) *pstypes.PS {
	proc, ok, err := s.findOrQuery(pid)
	// Any program can ask for processes that don't exist. Storing
	// them would let it grow the snapshot without bounds.
	if !ok && !isMissing(pid, err) {
		s.Put(proc)
	}
	return proc
}

func (s *snapshotter) Contains(pid uint32) (*pstypes.PS, bool) {
	s.RLock()
	defer s.RUnlock()
	proc, exists := s.procs[pid]
	return proc, exists
}

func (s *snapshotter) Find(pid uint32) (*pstypes.PS, bool) {
	proc, ok, _ := s.findOrQuery(pid)
	return proc, ok
}

// findOrQuery does what Find does, and returns the error if the process
// that isn't in the snapshotter can't be opened.
func (s *snapshotter) findOrQuery(pid uint32) (*pstypes.PS, bool, error) {
	s.RLock()
	ps, ok := s.procs[pid]
	s.RUnlock()
	if ok {
		return ps, true, nil
	}
	if s.capture || pid == sys.InvalidProcessID {
		return nil, false, nil
	}

	// check if the process is in dirty map
	s.dirtyLock.RLock()
	ps = s.dirty[pid]
	s.dirtyLock.RUnlock()
	if ps != nil {
		return ps, true, nil
	}

	processLookupFailureCount.Add(1)

	// the OS API query is slow, so it must not run with the lock held
	ps, err := s.getProcSnapshot(pid)
	return ps, false, err
}

// isMissing determines if the process failed to open because it doesn't exist. The
// idle process reports the same error, although it is always running.
func isMissing(pid uint32, err error) bool {
	return pid != 0 && errors.Is(err, windows.ERROR_INVALID_PARAMETER)
}

// findProc returns the state of the live process. The per-process state
// guards its own collections, so the snapshotter lock is held only for
// the lookup.
func (s *snapshotter) findProc(pid uint32) *pstypes.PS {
	s.RLock()
	defer s.RUnlock()
	return s.procs[pid]
}

func (s *snapshotter) FindParent(proc *pstypes.PS) *pstypes.PS {
	s.RLock()
	parent := s.findParentProc(proc)
	s.RUnlock()
	if parent != nil {
		return parent
	}

	s.dirtyLock.RLock()
	defer s.dirtyLock.RUnlock()
	if parent = s.dirty[proc.Ppid]; parent != nil && isParentOf(parent, proc) {
		return parent
	}
	return nil
}

// findParentProc resolves the parent process state. The parent pid may have been
// reused by an unrelated process, so when the parent sequence number is known,
// the candidate is accepted only if it is the same process instance. A terminated
// parent is not linked, which is consistent with orphaning the children when
// the parent process terminates. The caller must hold the snapshotter lock.
func (s *snapshotter) findParentProc(proc *pstypes.PS) *pstypes.PS {
	parent := s.procs[proc.Ppid]
	if parent == nil || !isParentOf(parent, proc) {
		return nil
	}
	return parent
}

// isParentOf rules out the unrelated process that reused the parent pid. The
// candidate is accepted if either sequence number is unknown.
func isParentOf(parent, proc *pstypes.PS) bool {
	return proc.ParentSeqNum == 0 || !parent.IsUUIDExact() || parent.UUID() == proc.ParentUUID()
}

// getProcSnapshot builds the process state by querying the OS API. Returns
// the minimal process state and the error if the process handle can't be opened.
// Otherwise, the process executable, parent id, start time, token information and
// PEB are attached to the process state.
func (s *snapshotter) getProcSnapshot(pid uint32) (*pstypes.PS, error) {
	proc := &pstypes.PS{
		PID:     pid,
		Ppid:    sys.InvalidProcessID,
		Threads: make(map[uint32]pstypes.Thread),
		Modules: make([]pstypes.Module, 0),
		Handles: make([]htypes.Handle, 0),
	}

	process, err := proc.Open()
	if err != nil {
		return proc, err
	}
	defer windows.CloseHandle(process) //nolint:errcheck

	// attempt to resolve fundamental process attributes
	_ = proc.ResolveFlags(process)
	_ = proc.ResolveParentID(process)
	_ = proc.ResolveStartTime(process)
	_ = proc.ResolveExecutable(process)

	// retrieve Portable Executable data
	proc.PE, _ = pe.ParseProcessWithConfig(proc.PID, proc.Exe, s.config.PE)

	// obtain process token user information
	user, err := pstypes.GetTokenUserInformation(process)
	if err == nil {
		proc.SID = user.User.Sid.String()
		proc.Domain, proc.Username = splitDomainUser(s.users.GetUser(proc.SID))
	}

	// obtain process token integrity level
	var sidIntegrityLevel *windows.SID
	sidIntegrityLevel, proc.IsTokenElevated, err = pstypes.GetTokenIntegrityInformation(process)
	if err == nil {
		proc.TokenIntegrityLevel = sys.RidToString(sidIntegrityLevel)
	}

	// populate environment variables, command line, cwd and session id from PEB
	peb, err := ReadPEB(process)
	if err != nil {
		pebReadErrors.Add(1)
		return proc, nil
	}
	proc.Envs = peb.GetEnvs()
	proc.Cmdline = peb.GetCommandLine()
	proc.SessionID = peb.GetSessionID()
	proc.Cwd = peb.GetCurrentWorkingDirectory()

	return proc, nil
}

// queryTokenIntegrity queries the process token for the integrity level and the
// elevation status. It is the fallback for the internal events that don't carry
// the token mandatory label.
func queryTokenIntegrity(proc *pstypes.PS) error {
	process, err := proc.Open()
	if err != nil {
		if errors.Is(err, windows.ERROR_NOT_FOUND) ||
			errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
			errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil
		}
		return err
	}
	defer windows.CloseHandle(process) //nolint:errcheck

	sid, elevated, err := pstypes.GetTokenIntegrityInformation(process)
	if err != nil {
		return err
	}
	proc.TokenIntegrityLevel = sys.RidToString(sid)
	proc.IsTokenElevated = elevated
	return nil
}

// populateProc augments the existing process state derived from the
// NT Kernel Logger provider with extra attributes, including the process
// token integrity level, the current working directory and env variables.
func (s *snapshotter) populateProc(proc *pstypes.PS, inspectToken bool) error {
	var err error
	var errs multierror.MultiError

	// retrieve process handles
	proc.Handles, err = s.hsnap.FindHandles(proc.PID)
	if err != nil {
		errs.Add(err)
	}
	// retrieve Portable Executable data
	proc.PE, err = pe.ParseProcessWithConfig(proc.PID, proc.Exe, s.config.PE)
	if err != nil {
		errs.Add(err)
	}

	process, err := proc.Open()
	if err != nil {
		if errors.Is(err, windows.ERROR_NOT_FOUND) ||
			errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
			errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil
		}
		return errs.Wrap(err)
	}
	defer windows.Close(process)

	// the rundown events of the NT Kernel Logger don't carry the start time
	if proc.StartTime.IsZero() {
		if err := proc.ResolveStartTime(process); err != nil {
			errs.Add(err)
		}
	}

	// query token integrity info if not enriched by internal event
	if inspectToken {
		var sid *windows.SID
		sid, proc.IsTokenElevated, err = pstypes.GetTokenIntegrityInformation(process)
		if err != nil {
			errs.Add(err)
		} else {
			proc.TokenIntegrityLevel = sys.RidToString(sid)
		}
	}

	// try to read the PEB (Process Environment Block) to access
	// environment variables and the current working directory
	var peb *PEB
	peb, err = ReadPEB(process)
	if err != nil {
		pebReadErrors.Add(1)
		return errs.Wrap(err)
	}
	proc.Envs = peb.GetEnvs()
	proc.Cwd = peb.GetCurrentWorkingDirectory()

	return errs.Wrap()
}

func (s *snapshotter) Size() uint32 {
	s.RLock()
	defer s.RUnlock()
	return uint32(len(s.procs))
}

// gcDeadProcesses periodically scans the map of the snapshot's processes and removes
// any terminated processes from it. This guarantees that any leftovers are cleaned-up
// in case we miss process' terminate events.
func (s *snapshotter) gcDeadProcesses() {
	tick := time.NewTicker(reapPeriod)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			s.reap()
		case <-s.quit:
			return
		}
	}
}

func (s *snapshotter) reap() {
	// take the copy of the snapshot, so the OS calls don't
	// run with the lock held and block the event processing
	s.RLock()
	snap := make(map[uint32]*pstypes.PS, len(s.procs))
	maps.Copy(snap, s.procs)
	s.RUnlock()

	log.Debugf("scanning for dead processes on the snapshot of %d items", len(snap))

	dead := make([]uint32, 0)
	for pid := range snap {
		proc, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
		if err != nil {
			if isMissing(pid, err) {
				dead = append(dead, pid)
			}
			continue
		}
		if !sys.IsProcessRunning(proc) {
			dead = append(dead, pid)
		}
		_ = windows.CloseHandle(proc)
	}
	if len(dead) == 0 {
		return
	}

	var reaped int64
	s.Lock()
	defer s.Unlock()
	for _, pid := range dead {
		// the pid might have been reused in the meantime
		// by the new process, so make sure we're about to
		// delete the same state we have inspected
		if proc, ok := s.procs[pid]; ok && proc == snap[pid] {
			delete(s.procs, pid)
			discountMmaps(proc)
			s.removeThreadOwners(proc)
			reaped++
		}
	}

	if reaped > 0 {
		processCount.Add(-reaped)
		reapedProcesses.Add(reaped)
		log.Debugf("%d dead process(es) reaped", reaped)
	}
}

// addProcessFromCapture adds the process state restored from the capture file. There's
// nothing to enrich since the OS state doesn't correspond to the captured state.
func (s *snapshotter) addProcessFromCapture(proc *pstypes.PS) {
	if proc.PID == proc.Ppid || proc.PID == sys.InvalidProcessID {
		return
	}
	s.Lock()
	defer s.Unlock()
	if proc.Ppid != proc.PID {
		proc.Parent = s.procs[proc.Ppid]
	}
	if _, exists := s.procs[proc.PID]; !exists {
		processCount.Add(1)
	}
	s.procs[proc.PID] = proc
}
