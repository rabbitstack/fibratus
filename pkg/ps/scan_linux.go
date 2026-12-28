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

package ps

import (
	"cmp"
	"maps"
	"slices"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/pkg/event"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

// Scan holds the running processes found by the task iterator, and the executable files in
// their memory found by the mapping iterator.
type Scan struct {
	// Start and End delimit the scan in nanoseconds since boot. A process that is
	// not part of the scan wasn't running anymore when it started, or not yet.
	Start, End uint64
	// Complete tells that the scan covers all processes. It doesn't if the sensor runs in
	// a PID namespace of its own, because it only finds the processes in there.
	Complete bool
	// HasMmaps tells that the scan covers the memory mappings. If it doesn't, nobody keeps
	// track of them, and the ones that are known are outdated.
	HasMmaps bool

	mapper  *Mapper
	procs   map[uint32]*pstypes.PS
	threads map[instance]*pstypes.Threads

	// these serve the decoding of the mappings
	evt     event.Event
	decoder event.ParamDecoder
}

// NewScan creates an empty scan. The mapper converts the records of the iterator.
func NewScan(mapper *Mapper) *Scan {
	return &Scan{
		mapper:  mapper,
		procs:   make(map[uint32]*pstypes.PS),
		threads: make(map[instance]*pstypes.Threads),
	}
}

// Add adds the process or thread described by the record of the task iterator. The
// iterator visits them in the order of their identifiers, so a thread may well come
// before its process.
func (s *Scan) Add(rec *ebpf.EventRecord) error {
	id := instance{pid: rec.Header.PID, start: rec.Task.StartBootTime}
	if s.threads[id] == nil {
		s.threads[id] = pstypes.NewThreads()
	}
	if rec.Header.TID != rec.Header.PID {
		s.threads[id].Add(rec.Header.TID, pstypes.Thread{Credentials: credentials(&rec.Task)})
	}

	if rec.Header.Type != ebpf.RecordProcess {
		return nil
	}
	proc, err := s.mapper.Proc(rec)
	if err != nil {
		return err
	}
	proc.Threads = s.threads[id]
	s.procs[proc.PID] = proc
	return nil
}

// AddMmap adds the memory mapping described by the record of the mapping iterator to its
// process, which must have been added before. The mappings of a process whose main thread has
// exited are reported once per remaining thread.
func (s *Scan) AddMmap(rec *ebpf.EventRecord) error {
	proc := s.procs[rec.Header.PID]
	if proc == nil || proc.StartBootTime != rec.Task.StartBootTime || proc.ExecID != rec.Task.ExecID {
		return nil // it has started or executed a program since, so there are events about it
	}
	s.evt.Reset()
	if err := s.evt.Parse(rec, &s.decoder, s.mapper.clock); err != nil {
		return err
	}
	proc.Mmaps = overwrite(proc.Mmaps, s.mapper.Mmap(&s.evt))
	return nil
}

// covers reports whether the scan would have found the process if it were running. The
// descendants of a process can't leave its PID namespace, so they are in sight if it is.
func (s *Scan) covers(proc *pstypes.PS) bool {
	if s.Complete {
		return true
	}
	for p := proc.Parent; p != nil; p = p.Parent {
		if found, ok := s.procs[p.PID]; ok && instanceOf(found) == instanceOf(p) {
			return true
		}
	}
	return false
}

// sorted returns the processes ordered by age. A parent is always older than its
// children.
func (s *Scan) sorted() []*pstypes.PS {
	return slices.SortedFunc(maps.Values(s.procs), func(a, b *pstypes.PS) int {
		return cmp.Compare(a.StartBootTime, b.StartBootTime)
	})
}
