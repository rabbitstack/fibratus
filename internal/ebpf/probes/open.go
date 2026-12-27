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

// openProbes returns the probes of the open, openat and openat2 syscalls.
func openProbes() []*ebpf.Probe {
	return []*ebpf.Probe{
		onSyscallExit("open", unix.SYS_OPEN),
		onSyscallExit("openat", unix.SYS_OPENAT),
		onSyscallExit("openat2", unix.SYS_OPENAT2),
	}
}

// openSelectors includes the creat syscall, which opens files as well.
func openSelectors() []ebpf.ProbesSelector {
	return []ebpf.ProbesSelector{allOf("sys_open", "sys_creat", "sys_openat", "sys_openat2")}
}
