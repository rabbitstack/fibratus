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

// Package approvertest tells what the eBPF programs decide, without running them.
package approvertest

import (
	"sort"

	"github.com/rabbitstack/fibratus/internal/ebpf/approver"
)

// Event holds the attributes of an event: numbers as int64, flags as uint64, and strings.
type Event map[approver.Attribute]any

// Approves mirrors the checks in c/helpers/approver.h. The attributes that the event
// lacks are not checked.
func Approves(t *approver.Table, typ uint16, evt Event) bool {
	filter := &t.Filters[typ]
	approvers := filter.Approvers
	if approvers == 0 {
		return true
	}
	for attr, v := range evt {
		index := filter.Tables[attr]
		if index == 0 {
			continue
		}
		switch v := v.(type) {
		case int64:
			ranges := &t.Numbers[index]
			i := sort.Search(len(ranges), func(i int) bool { return ranges[i].Start > v })
			approvers &= ranges[i-1].Approvers
		case uint64:
			if v>>32 != 0 {
				continue
			}
			var accepted uint64
			for i, bits := range t.Flags[index] {
				accepted |= bits[uint8(v>>(8*i))]
			}
			approvers &= accepted
		case string:
			approvers &= find(t, &t.Strings[index], v)
		}
	}
	return approvers != 0
}

// find returns the approvers whose patterns match the string.
func find(t *approver.Table, a *approver.Automaton, s string) uint64 {
	state, approvers, open := a.Start, a.Approvers, a.Open
	for i := range len(s) {
		state = t.Cells[state&approver.StateCell+uint32(a.Classes[s[i]])]
		if state&approver.StateOutput == 0 {
			continue
		}
		out := &t.Outputs[t.Cells[state&approver.StateCell]]
		for j := range approvers {
			approvers[j] |= out.Approvers[j]
		}
		for j := range open {
			open[j] |= open[j] & out.Pieces[j] << 1
		}
	}
	if state&approver.StateOutput != 0 {
		out := &t.Outputs[t.Cells[state&approver.StateCell]]
		for j := range approvers {
			approvers[j] |= out.End[j]
		}
		for j := range open {
			open[j] |= open[j] & out.Tails[j] << 1
		}
	}
	for i, patterns := range a.Patterns {
		if open[i/64]&a.Complete[i/64]>>(i%64)&1 == 0 {
			continue
		}
		for j := range approvers {
			approvers[j] |= patterns[j]
		}
	}
	return approvers[0] & approvers[1]
}
