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

	"github.com/rabbitstack/fibratus/internal/ebpf"
)

// pidFilterMap holds the processes whose activity isn't reported.
const pidFilterMap = "pid_filter"

// FilterPID makes the programs ignore what the process does until it exits or executes
// another program. The PID is the one in the initial PID namespace, and must belong to a
// running process. The events the process state depends on are still reported, so it is
// up to the caller to ignore these.
func FilterPID(m *ebpf.Manager, pid uint32) error {
	filter, err := m.GetMap(pidFilterMap)
	if err != nil {
		return err
	}
	if err := filter.Put(pid, uint8(1)); err != nil {
		return fmt.Errorf("filtering process %d: %w", pid, err)
	}
	return nil
}
