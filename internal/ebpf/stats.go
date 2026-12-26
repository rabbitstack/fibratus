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

// statsMap is the name of the map that holds the counters of the programs.
const statsMap = "stats_map"

// Stats holds the counters maintained by the programs. They only ever grow.
type Stats struct {
	// Events counts the records the programs attempted to deliver.
	Events uint64
	// RingbufDrops counts the records lost because the ring buffer was full.
	RingbufDrops uint64
	// ArenaBusy counts the records lost because there was no memory left to
	// assemble them.
	ArenaBusy uint64
	// CompatSyscalls counts the 32-bit and x32 syscalls, which are not decoded.
	CompatSyscalls uint64
}

// Drops returns the number of lost records.
func (s Stats) Drops() uint64 { return s.RingbufDrops + s.ArenaBusy }

// kernelStats mirrors struct stats in c/maps/maps.h.
type kernelStats struct {
	Events    [maxRecord]uint64
	Drops     [maxRecord]uint64
	ArenaBusy uint64
	Compat    uint64
}

// Stats reads the counters of the programs.
func (m *Manager) Stats() (Stats, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	table, err := m.getMap(statsMap)
	if err != nil {
		return Stats{}, err
	}
	var perCPU []kernelStats
	if err := table.Lookup(uint32(0), &perCPU); err != nil {
		return Stats{}, fmt.Errorf("reading eBPF counters: %w", err)
	}
	var s Stats
	for i := range perCPU {
		cpu := &perCPU[i]
		for typ := range cpu.Events {
			s.Events += cpu.Events[typ]
			s.RingbufDrops += cpu.Drops[typ]
		}
		s.ArenaBusy += cpu.ArenaBusy
		s.CompatSyscalls += cpu.Compat
	}
	return s, nil
}
