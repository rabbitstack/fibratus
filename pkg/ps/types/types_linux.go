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

package types

import (
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/rabbitstack/fibratus/pkg/util/va"
)

// PS encapsulates Linux process state and its allocated resources.
type PS struct {
	sync.RWMutex
	// PID is the thread group identifier. It is also the thread identifier of the main thread.
	PID uint32 `json:"pid"`

	// SensorPID is the identifier of the process in the PID namespace of the
	// sensor. It is the one to use in syscalls, and it only differs from PID if
	// the sensor doesn't run in the initial namespace. It is zero if the process
	// is not visible to the sensor.
	SensorPID uint32 `json:"-"`

	// Ppid is the thread group identifier of the parent process.
	Ppid uint32 `json:"ppid"`

	// Name is the process name.
	Name string `json:"name"`

	// Cmdline is the full process command line.
	Cmdline string `json:"cmdline"`

	// Exe is the full path to the process executable.
	Exe string `json:"exe"`

	// Cwd is the current working directory of the process.
	Cwd string `json:"cwd"`
	// Args contains the process command-line arguments.
	Args []string `json:"args"`

	// StartTime is the wall-clock time when the process started.
	StartTime time.Time `json:"started"`

	// StartBootTime is the process start time measured from system boot.
	StartBootTime uint64 `json:"start_boot_time"`

	// UID is the real user identifier of the process.
	UID uint32 `json:"uid"`

	// GID is the real group identifier of the process.
	GID uint32 `json:"gid"`

	// CapEffective is the effective capability set as of the last fork or exec.
	CapEffective uint64 `json:"cap_effective"`

	// Username is the name associated with UID.
	Username string `json:"username"`

	// Envs contains process environment variables indexed by name.
	Envs map[string]string `json:"envs"`

	// Parent references the parent process state when it is available.
	Parent *PS `json:"parent"`

	// Threads contains the threads that belong to this process.
	Threads map[uint32]Thread `json:"-"`

	// Mmaps contains the process memory mappings, including shared objects.
	Mmaps []Mmap `json:"mmaps"`

	// ExecBootTime is the time of the last program execution measured from system
	// boot. It is zero if no execution was observed.
	ExecBootTime uint64 `json:"-"`
}

// Clone returns a copy of the process state that doesn't share the threads nor
// the memory mappings with the original. The process state is read without
// locking, so scalar fields are changed on a copy that replaces the original.
func (ps *PS) Clone() *PS {
	ps.RLock()
	defer ps.RUnlock()
	return &PS{
		PID:           ps.PID,
		SensorPID:     ps.SensorPID,
		Ppid:          ps.Ppid,
		Name:          ps.Name,
		Cmdline:       ps.Cmdline,
		Exe:           ps.Exe,
		Cwd:           ps.Cwd,
		Args:          ps.Args,
		StartTime:     ps.StartTime,
		StartBootTime: ps.StartBootTime,
		UID:           ps.UID,
		GID:           ps.GID,
		CapEffective:  ps.CapEffective,
		Username:      ps.Username,
		Envs:          ps.Envs,
		Parent:        ps.Parent,
		Threads:       maps.Clone(ps.Threads),
		Mmaps:         slices.Clone(ps.Mmaps),
		ExecBootTime:  ps.ExecBootTime,
	}
}

// UUID returns a stable identifier for this process instance.
func (ps *PS) UUID() uint64 {
	var key [12]byte
	binary.LittleEndian.PutUint32(key[:4], ps.PID)
	binary.LittleEndian.PutUint64(key[4:], ps.StartBootTime)
	h := fnv.New64a()
	_, _ = h.Write(key[:])
	return h.Sum64()
}

// String returns a string representation of the process state.
func (ps *PS) String() string {
	return fmt.Sprintf("Pid: %d\nPpid: %d\nName: %s\nCmdline: %s\nExe: %s", ps.PID, ps.Ppid, ps.Name, ps.Cmdline, ps.Exe)
}

// StringShort returns a compact string representation of the process state.
func (ps *PS) StringShort() string {
	return ps.String()
}

// Ancestors returns process ancestors as image name and process identifier pairs.
func (ps *PS) Ancestors() []string {
	var ancestors []string
	Walk(func(parent *PS) {
		ancestors = append(ancestors, fmt.Sprintf("%s (%d)", parent.Name, parent.PID))
	}, ps)
	return ancestors
}

// Thread stores identifiers for a Linux thread.
type Thread struct {
	// Tid is the thread identifier.
	Tid uint32
	// Pid is the thread group identifier to which the thread belongs.
	Pid uint32
}

// Mmap stores information about a process memory mapping.
type Mmap struct {
	// BaseAddress is the starting virtual address of the mapping.
	BaseAddress va.Address
	// Size is the mapping size in bytes.
	Size uint64
	// Protection is the mapping protection bitmask.
	Protection uint32
	// Type describes the mapping type.
	Type string
	// File is the path backing the mapping, if any.
	File string
}

// ProtectMask returns the mapping protection in mask notation.
func (m *Mmap) ProtectMask() string {
	return ""
}

// maxThreads bounds the threads retained per process.
const maxThreads = 1 << 15

// AddThread adds a thread to the process state. The thread is discarded if the
// process already holds the maximum number of threads.
func (ps *PS) AddThread(thread Thread) {
	ps.Lock()
	defer ps.Unlock()
	if ps.Threads == nil {
		ps.Threads = make(map[uint32]Thread)
	}
	if len(ps.Threads) >= maxThreads {
		return
	}
	ps.Threads[thread.Tid] = thread
}

// SetThreads replaces the threads of the process state.
func (ps *PS) SetThreads(threads map[uint32]Thread) {
	ps.Lock()
	defer ps.Unlock()
	ps.Threads = threads
}

// RemoveThread removes a thread from the process state.
func (ps *PS) RemoveThread(tid uint32) {
	ps.Lock()
	defer ps.Unlock()
	delete(ps.Threads, tid)
}

// AddMmap adds a memory mapping to the process state.
func (ps *PS) AddMmap(mmap Mmap) {
	ps.Lock()
	defer ps.Unlock()
	ps.Mmaps = append(ps.Mmaps, mmap)
}

// PutMmap adds a memory mapping, replacing the one at the same base address.
// The mapping is discarded if the process already holds limit mappings.
func (ps *PS) PutMmap(mmap Mmap, limit int) {
	ps.Lock()
	defer ps.Unlock()
	for i := range ps.Mmaps {
		if ps.Mmaps[i].BaseAddress == mmap.BaseAddress {
			// readers may hold the previous slice
			ps.Mmaps = slices.Clone(ps.Mmaps)
			ps.Mmaps[i] = mmap
			return
		}
	}
	if len(ps.Mmaps) < limit {
		ps.Mmaps = append(ps.Mmaps, mmap)
	}
}

// RemoveMmap removes the memory mapping at the specified address.
func (ps *PS) RemoveMmap(addr va.Address) {
	ps.Lock()
	defer ps.Unlock()
	for i, mmap := range ps.Mmaps {
		if mmap.BaseAddress == addr {
			// readers may hold the previous slice
			ps.Mmaps = slices.Concat(ps.Mmaps[:i], ps.Mmaps[i+1:])
			return
		}
	}
}

// FindMmap returns a copy of the memory mapping at the specified address, or nil
// if there is none.
func (ps *PS) FindMmap(addr va.Address) *Mmap {
	ps.RLock()
	defer ps.RUnlock()
	for _, mmap := range ps.Mmaps {
		if mmap.BaseAddress == addr {
			return &mmap
		}
	}
	return nil
}
