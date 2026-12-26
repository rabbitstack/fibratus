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

// mountProbes returns the probes of the mount and move_mount syscalls. The hooks
// supply the paths that the kernel has resolved, and what the newer interface
// has prepared beforehand.
func mountProbes() []*ebpf.Probe {
	return []*ebpf.Probe{
		onSyscallExit("mount", unix.SYS_MOUNT),
		onSyscallExit("move_mount", unix.SYS_MOVE_MOUNT),
		hook("security_sb_mount"),
		hook("security_move_mount"),
		hook("kern_path"),
	}
}

func mountSelectors() []ebpf.ProbesSelector {
	return []ebpf.ProbesSelector{
		allOf("sys_mount", "sys_move_mount"),
		bestEffort("security_sb_mount", "security_move_mount", "kern_path"),
	}
}
