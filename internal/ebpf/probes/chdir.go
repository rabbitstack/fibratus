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

func chdirProbes() []*ebpf.Probe {
	return []*ebpf.Probe{
		onSyscallExit("chdir", unix.SYS_CHDIR),
		onSyscallExit("fchdir", unix.SYS_FCHDIR),
		onSyscallExit("setns", unix.SYS_SETNS),
		onSyscallExit("pivot_root", unix.SYS_PIVOT_ROOT),
	}
}

func chdirSelectors() []ebpf.ProbesSelector {
	return []ebpf.ProbesSelector{allOf("sys_chdir", "sys_fchdir", "sys_setns", "sys_pivot_root")}
}
