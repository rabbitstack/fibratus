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

// initModuleProbes returns the probes of the init_module and finit_module
// syscalls. The hooks supply the file the kernel reads the module from, and the
// name it finds inside.
func initModuleProbes() []*ebpf.Probe {
	return []*ebpf.Probe{
		onSyscallExit("init_module", unix.SYS_INIT_MODULE),
		onSyscallExit("finit_module", unix.SYS_FINIT_MODULE),
		hook("security_kernel_read_file"),
		hook("module_load"),
	}
}

func initModuleSelectors() []ebpf.ProbesSelector {
	return []ebpf.ProbesSelector{
		allOf("sys_init_module", "sys_finit_module"),
		bestEffort("security_kernel_read_file", "module_load"),
	}
}
