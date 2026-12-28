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

// deleteModuleProbes returns the probes of the delete_module syscall. The hook supplies
// the name of the module the kernel has removed.
func deleteModuleProbes() []*ebpf.Probe {
	return []*ebpf.Probe{
		onSyscallExit("delete_module", unix.SYS_DELETE_MODULE),
		hook("module_free"),
	}
}

func deleteModuleSelectors() []ebpf.ProbesSelector {
	return []ebpf.ProbesSelector{
		allOf("sys_delete_module"),
		bestEffort("module_free"),
	}
}
