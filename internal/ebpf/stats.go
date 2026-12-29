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

package ebpf

import "fmt"

const (
	// statsMap is the name of the map that holds the counters of the programs.
	statsMap = "stats"
	// approverStatsMap is the name of the map that holds the counters of the
	// approvers by event type.
	approverStatsMap = "approver_stats"
)

// Stats tells what userspace didn't get to see. The counters only ever grow.
type Stats struct {
	// RingbufFull counts the records lost because the reader fell behind. A part
	// of the ring buffer is reserved for the records the process state depends on,
	// so the other ones are the first to go.
	RingbufFull uint64
	// ArenaBusy counts the records lost because there was no memory left to
	// assemble them.
	ArenaBusy uint64
	// StateLost tells how many of the lost records described the creation, the
	// execution or the end of a process.
	StateLost uint64
	// Skipped counts the runs that the kernel skipped, because another task was
	// preempted in the middle of the same program. The programs keep that window as
	// short as they can, see c/helpers/preempt.h. Most of these runs would have been
	// for a syscall nobody is interested in, so they don't count as lost records.
	Skipped uint64
	// CallstackFailed counts the times that a callstack couldn't be collected, or a part
	// of it. The event is reported nevertheless.
	CallstackFailed uint64
}

// counters mirrors struct stats in c/maps/maps.h.
type counters struct {
	RingbufFull     uint64
	ArenaBusy       uint64
	StateLost       uint64
	CallstackFailed uint64
}

// ApproverStats tells what became of the events of a type that has approvers. The
// counters only ever grow. It mirrors struct approver_stats in c/maps/maps.h.
type ApproverStats struct {
	Checked  uint64 // events that were checked
	Rejected uint64 // events that no approver was in favor of, so they were dropped
}

// Lost returns the number of lost records.
func (s Stats) Lost() uint64 { return s.RingbufFull + s.ArenaBusy }

// Stats reads the counters that the programs and the kernel maintain.
func (m *Manager) Stats() (Stats, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	table, err := m.getMap(statsMap)
	if err != nil {
		return Stats{}, err
	}
	var perCPU []counters
	if err := table.Lookup(uint32(0), &perCPU); err != nil {
		return Stats{}, fmt.Errorf("reading eBPF counters: %w", err)
	}
	var stats Stats
	for _, c := range perCPU {
		stats.RingbufFull += c.RingbufFull
		stats.ArenaBusy += c.ArenaBusy
		stats.StateLost += c.StateLost
		stats.CallstackFailed += c.CallstackFailed
	}
	for name, prog := range m.coll.Programs {
		s, err := prog.Stats()
		if err != nil {
			return Stats{}, fmt.Errorf("reading statistics of eBPF function %s: %w", name, err)
		}
		stats.Skipped += s.RecursionMisses
	}
	return stats, nil
}

// ApproverStats reads the counters of the approvers of the event type.
func (m *Manager) ApproverStats(eventType uint16) (ApproverStats, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	table, err := m.getMap(approverStatsMap)
	if err != nil {
		return ApproverStats{}, err
	}
	var perCPU []ApproverStats
	if err := table.Lookup(uint32(eventType), &perCPU); err != nil {
		return ApproverStats{}, fmt.Errorf("reading approver counters: %w", err)
	}
	var stats ApproverStats
	for _, c := range perCPU {
		stats.Checked += c.Checked
		stats.Rejected += c.Rejected
	}
	return stats, nil
}
