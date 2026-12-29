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

package probes

import (
	"fmt"
	"maps"
	"slices"

	cebpf "github.com/cilium/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/approver"
	"golang.org/x/sys/unix"
)

const (
	// policiesMap holds the policy of every event type.
	policiesMap = "policies"
	// approversMap holds the map with the table the programs evaluate the approvers
	// with.
	approversMap = "approvers"
)

// policy tells the programs what to do with the events of a type. It mirrors enum
// event_policy in the C source.
type policy uint8

const (
	// policyDrop discards the events before anything about them is collected.
	policyDrop policy = iota
	// policyState only reports what the process state depends on. The attempts that
	// failed don't change it.
	policyState
	// policyPass reports the events.
	policyPass
	// policyFilter reports the events that an approver is in favor of.
	policyFilter

	// policyCallstack is set on top of the policy if the events come with a callstack.
	policyCallstack policy = 0x80
)

// stateTypes are the types of the events the process state depends on. They mirror
// is_state_event in the C source.
var stateTypes = []uint16{unix.SYS_CLONE, unix.SYS_EXECVE, unix.SYS_EXIT, unix.SYS_EXIT_GROUP, unix.SYS_CHDIR}

// Enable makes the programs report the events of the given types that any of their
// approvers is in favor of, or all events of a type without approvers. All other
// events are dropped in the kernel, except for the ones the process state depends on.
// It is up to the caller to tell these apart from the events it has asked for. The
// events of the types in callstacks come with a callstack if they can have one.
// The manager has to be initialized. If it is already running, the programs that
// aren't needed anymore are detached.
func Enable(m *ebpf.Manager, events map[uint16][]approver.Approver, callstacks ...uint16) error {
	policies, err := m.GetMap(policiesMap)
	if err != nil {
		return err
	}
	table, err := approver.Compile(events)
	if err != nil {
		return err
	}
	// The table goes first, because the new policies rely on it. The types it has no
	// approvers for pass the filter, so the old policies do no harm until then.
	err = m.ReplaceInnerMap(approversMap, 0, func(inner *cebpf.Map) error {
		return inner.Put(uint32(0), table)
	})
	if err != nil {
		return fmt.Errorf("setting approvers: %w", err)
	}
	for typ := range selectors {
		_, enabled := events[typ]
		p := policyOf(typ, enabled, table.IsFiltered(typ))
		if slices.Contains(callstacks, typ) {
			p |= policyCallstack
		}
		if err := policies.Put(uint32(typ), p); err != nil {
			return fmt.Errorf("setting policy of event type %d: %w", typ, err)
		}
	}
	return m.UpdateActivatedProbes(selectorsOf(slices.Collect(maps.Keys(events))...))
}

// policyOf returns the policy of the type.
func policyOf(typ uint16, enabled, filtered bool) policy {
	switch {
	case enabled && filtered:
		return policyFilter
	case enabled:
		return policyPass
	case slices.Contains(stateTypes, typ):
		return policyState
	default:
		return policyDrop
	}
}
