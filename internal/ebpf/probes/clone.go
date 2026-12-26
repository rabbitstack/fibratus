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
	"github.com/rabbitstack/fibratus/internal/ebpf"
	"golang.org/x/sys/unix"
)

// cloneProbes returns the probes that observe the creation of processes and
// threads. The tracepoint reports the tasks that were created, and the syscalls
// report the failures.
func cloneProbes() []*ebpf.Probe {
	return []*ebpf.Probe{
		hook("sched_process_fork"),
		onSyscallExit("clone", unix.SYS_CLONE),
		onSyscallExit("clone3", unix.SYS_CLONE3),
		onSyscallExit("fork", unix.SYS_FORK),
		onSyscallExit("vfork", unix.SYS_VFORK),
	}
}

func cloneSelectors() []ebpf.ProbesSelector {
	return []ebpf.ProbesSelector{allOf("sched_process_fork", "sys_clone", "sys_clone3", "sys_fork", "sys_vfork")}
}
