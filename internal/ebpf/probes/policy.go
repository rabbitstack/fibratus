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
	"slices"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"golang.org/x/sys/unix"
)

// policiesMap holds the policy of every event type.
const policiesMap = "policies"

// policy tells the programs what to do with the events of a type. It mirrors enum
// event_policy in the C source.
type policy uint8

const (
	// policyDrop discards the events before anything about them is collected.
	policyDrop policy = iota
	// policyState reports the events with ebpf.FlagState. They keep the process state
	// current, but are of no interest otherwise.
	policyState
	// policyPass reports the events.
	policyPass
)

// stateTypes are the types of the events the process state depends on. They mirror
// is_state_event in the C source.
var stateTypes = []uint16{unix.SYS_CLONE, unix.SYS_EXECVE, unix.SYS_EXIT, unix.SYS_EXIT_GROUP, unix.SYS_CHDIR}

// Enable makes the programs report the events of the given types. All other events
// are dropped in the kernel, except for the ones the process state depends on. The
// manager has to be initialized. If it is already running, the programs that aren't
// needed anymore are detached.
func Enable(m *ebpf.Manager, eventTypes ...uint16) error {
	policies, err := m.GetMap(policiesMap)
	if err != nil {
		return err
	}
	for typ := range selectors {
		if err := policies.Put(uint32(typ), policyOf(typ, eventTypes)); err != nil {
			return fmt.Errorf("setting policy of event type %d: %w", typ, err)
		}
	}
	return m.UpdateActivatedProbes(selectorsOf(eventTypes...))
}

// policyOf returns the policy of the type if the given ones are enabled.
func policyOf(typ uint16, enabled []uint16) policy {
	switch {
	case slices.Contains(enabled, typ):
		return policyPass
	case slices.Contains(stateTypes, typ):
		return policyState
	default:
		return policyDrop
	}
}
