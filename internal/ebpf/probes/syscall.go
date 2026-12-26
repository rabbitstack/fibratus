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

import "github.com/rabbitstack/fibratus/internal/ebpf"

const (
	// syscallExitTable is the program array indexed by the syscall number.
	syscallExitTable = "syscall_exit_tail_table"
	// syscallExitDispatcher runs on the exit of every syscall and jumps to the
	// program found in the table.
	syscallExitDispatcher = "sys_exit_dispatch"
)

// onSyscallExit returns the probe that runs the function when the syscall
// returns. The name of the syscall tells apart the probes that share a function.
func onSyscallExit(name string, nr uint32, fn string) *ebpf.Probe {
	return &ebpf.Probe{
		ProbeIdentificationPair: ebpf.ProbeIdentificationPair{UID: name, EBPFFuncName: fn},
		TailCalls:               []ebpf.TailCallRoute{{ProgArrayName: syscallExitTable, Key: nr}},
	}
}

func dispatcherProbes() []*ebpf.Probe {
	return []*ebpf.Probe{hook(syscallExitDispatcher)}
}
