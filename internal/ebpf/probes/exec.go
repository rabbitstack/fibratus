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

// execProbes returns the probes that observe the execution of programs. The
// tracepoint reports the programs that were started, and the syscalls report the
// failures. The hook collects the callstack while the former program is still there.
// It is attached first, or else the first executions would lack the callstack.
func execProbes() []*ebpf.Probe {
	return []*ebpf.Probe{
		hook("security_bprm_creds_for_exec"),
		hook("sched_process_exec"),
		onSyscallExit("execve", unix.SYS_EXECVE),
		onSyscallExit("execveat", unix.SYS_EXECVEAT),
	}
}

func execSelectors() []ebpf.ProbesSelector {
	return []ebpf.ProbesSelector{
		allOf("sched_process_exec", "sys_execve", "sys_execveat"),
		bestEffort("security_bprm_creds_for_exec"),
	}
}
