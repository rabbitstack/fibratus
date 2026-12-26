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

func killProbes() []*ebpf.Probe {
	return []*ebpf.Probe{
		onSyscallExit("kill", unix.SYS_KILL),
		onSyscallExit("tkill", unix.SYS_TKILL),
		onSyscallExit("tgkill", unix.SYS_TGKILL),
	}
}

func killSelectors() []ebpf.ProbesSelector {
	return []ebpf.ProbesSelector{allOf("sys_kill", "sys_tkill", "sys_tgkill")}
}
