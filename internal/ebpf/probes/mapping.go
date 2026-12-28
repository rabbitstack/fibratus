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
	"slices"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"golang.org/x/sys/unix"
)

// Mapping is the type of the records that tell which executable files are in the memory of
// a process. Several syscalls and the kernel itself put them there. It mirrors EVT_MAPPING
// in the C source.
const Mapping uint16 = 1025

// MmapIterator describes the executable files in the memory of all running processes. It is
// only attached while the mappings are enabled.
var MmapIterator = pair("iter_task_vma")

func mappingProbes() []*ebpf.Probe {
	return []*ebpf.Probe{
		hook(MmapIterator.EBPFFuncName),
		hook("uprobe_mmap"),
		hook("uprobe_munmap"),
		hook("perf_event_mmap"),
		onSyscallExit("mremap", unix.SYS_MREMAP),
	}
}

// mappingSelectors includes the probes of mprotect, because they know whether the memory
// was executable before.
func mappingSelectors() []ebpf.ProbesSelector {
	return slices.Concat([]ebpf.ProbesSelector{
		allOf(MmapIterator.EBPFFuncName, "sys_mremap"),
		bestEffort("uprobe_mmap", "uprobe_munmap", "perf_event_mmap"),
	}, mprotectSelectors())
}
