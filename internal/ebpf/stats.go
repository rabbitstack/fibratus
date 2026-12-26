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
const statsMap = "stats"

// Stats holds the counters of the records that didn't make it to userspace. They
// only ever grow. The fields mirror struct stats in c/maps/maps.h.
type Stats struct {
	// RingbufFull counts the records lost because the reader fell behind.
	RingbufFull uint64
	// ArenaBusy counts the records lost because there was no memory left to
	// assemble them.
	ArenaBusy uint64
	// StateLost tells how many of the lost records described the creation, the
	// execution or the end of a process.
	StateLost uint64
}

// Lost returns the number of lost records.
func (s Stats) Lost() uint64 { return s.RingbufFull + s.ArenaBusy }

// Stats reads the counters of the programs.
func (m *Manager) Stats() (Stats, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	table, err := m.getMap(statsMap)
	if err != nil {
		return Stats{}, err
	}
	var perCPU []Stats
	if err := table.Lookup(uint32(0), &perCPU); err != nil {
		return Stats{}, fmt.Errorf("reading eBPF counters: %w", err)
	}
	var sum Stats
	for _, s := range perCPU {
		sum.RingbufFull += s.RingbufFull
		sum.ArenaBusy += s.ArenaBusy
		sum.StateLost += s.StateLost
	}
	return sum, nil
}
