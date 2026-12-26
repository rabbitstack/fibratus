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

package probe

import (
	"fmt"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/probes"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// snapshot is the result of a scan of the running processes.
type snapshot struct {
	procs map[uint32]*pstypes.PS
	// start and end delimit the scan, in nanoseconds since boot. Processes that
	// ran during the entire scan are guaranteed to be part of it.
	start, end uint64
}

// add stores the process or thread described by the task iterator record.
func (s *snapshot) add(rec *ebpf.EventRecord, mapper *ps.Mapper) error {
	proc := s.procs[rec.Header.PID]

	if rec.Header.Type == ebpf.RecordProcess {
		p, err := mapper.Proc(rec)
		if err != nil {
			return err
		}
		if proc != nil {
			// threads visited so far
			p.Threads = proc.Threads
		}
		s.procs[p.PID] = p
		proc = p
	}

	if rec.Header.TID == rec.Header.PID {
		return nil
	}
	if proc == nil {
		// threads follow their process, unless its identifier was assigned to
		// a new process while the scan was going on
		return nil
	}
	proc.AddThread(mapper.Thread(rec))
	return nil
}

// scan captures the state of the running processes. It is safe to call while
// events are being processed.
func (p *Probe) scan() (*snapshot, error) {
	snap := &snapshot{procs: make(map[uint32]*pstypes.PS), start: bootTime()}
	err := p.manager.RunIterator(probes.TaskIterator, func(rec *ebpf.EventRecord) error { return snap.add(rec, p.mapper) })
	if err != nil {
		return nil, err
	}
	snap.end = bootTime()
	return snap, nil
}

// seed initializes the process state. It must be called before events flow.
func (p *Probe) seed(snap *snapshot) {
	for _, proc := range snap.procs {
		p.psnap.Put(proc)
	}
	// parents may have been captured after their children
	for _, proc := range snap.procs {
		p.link(proc)
	}
}

// resync scans the running processes to repair the state after events were
// lost. The result is merged by the sink, which owns the state.
func (p *Probe) resync() {
	snap, err := p.scan()
	if err != nil {
		p.report(fmt.Errorf("resynchronizing process state: %w", err))
		return
	}
	p.repair.Store(snap)
}

// merge repairs the process state from the scan. All events that precede the
// end of the scan must have been handled, except for those that were lost.
func (p *Probe) merge(snap *snapshot) {
	var added, updated int

	for pid, proc := range snap.procs {
		known := p.find(pid)
		switch {
		case known == nil:
			if p.recentExits.has(exitKey{pid: pid, start: proc.StartBootTime}) {
				continue
			}
			added++
		case known.StartBootTime > proc.StartBootTime:
			// the identifier was reused after the scan
			continue
		case known.StartBootTime == proc.StartBootTime:
			if known.Exe == proc.Exe || known.ExecBootTime >= snap.start {
				known.SetThreads(proc.Threads)
				continue
			}
			// An exec was missed. It doesn't change who created the process.
			if known.Parent != nil {
				proc.Ppid, proc.Parent = known.Ppid, known.Parent
			}
			updated++
		default:
			updated++
		}
		p.psnap.Put(proc)
	}

	for _, proc := range snap.procs {
		if proc.Parent == nil && p.find(proc.PID) == proc {
			p.link(proc)
		}
	}

	// processes that started before the scan and were not found are gone
	removed := p.psnap.Purge(func(proc *pstypes.PS) bool {
		_, running := snap.procs[proc.PID]
		return !running && proc.StartBootTime < snap.start
	})

	stateResyncs.Add(1)
	log.Infof("process state resynchronized: added=%d updated=%d removed=%d", added, updated, removed)
}

func bootTime() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0
	}
	return uint64(ts.Nano())
}
