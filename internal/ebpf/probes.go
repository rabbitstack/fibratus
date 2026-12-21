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

package ebpf

import (
	"fmt"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// probeKind determines how a program is hooked into the kernel. To support
// another kind of hook, such as kprobes, fentry or LSM programs, add it here and
// handle it in probe.attach.
type probeKind uint8

const (
	// tracingProbe is attached to a BTF-enabled tracepoint. The program section
	// names the tracepoint.
	tracingProbe probeKind = iota
	// syscallProbe is not attached on its own. The dispatcher tail calls it when
	// one of its syscalls returns.
	syscallProbe
	// iteratorProbe runs on demand, when its output is read.
	iteratorProbe
)

// probe describes an eBPF program and how to put it to work.
type probe struct {
	program string
	kind    probeKind
	// syscalls lists the syscalls served by the syscall probe. The probe is only
	// loaded if at least one of them is enabled.
	syscalls []uint32
}

const (
	dispatcherProgram = "sys_exit_dispatch"
	iteratorProgram   = "iter_task"
)

// probes lists all instrumentation points. Tracing probes are always active,
// as the process state depends on them.
var probes = []probe{
	{program: "sched_process_fork", kind: tracingProbe},
	{program: "sched_process_exec", kind: tracingProbe},
	{program: "sched_process_exit", kind: tracingProbe},
	{program: dispatcherProgram, kind: tracingProbe},
	{program: iteratorProgram, kind: iteratorProbe},

	{program: "sys_clone", kind: syscallProbe, syscalls: []uint32{unix.SYS_CLONE, unix.SYS_CLONE3, unix.SYS_FORK, unix.SYS_VFORK}},
	{program: "sys_execve", kind: syscallProbe, syscalls: []uint32{unix.SYS_EXECVE}},
	{program: "sys_execveat", kind: syscallProbe, syscalls: []uint32{unix.SYS_EXECVEAT}},
	{program: "sys_chdir", kind: syscallProbe, syscalls: []uint32{unix.SYS_CHDIR, unix.SYS_FCHDIR}},
	{program: "sys_open", kind: syscallProbe, syscalls: []uint32{unix.SYS_OPEN}},
	{program: "sys_creat", kind: syscallProbe, syscalls: []uint32{unix.SYS_CREAT}},
	{program: "sys_openat", kind: syscallProbe, syscalls: []uint32{unix.SYS_OPENAT}},
	{program: "sys_openat2", kind: syscallProbe, syscalls: []uint32{unix.SYS_OPENAT2}},
	{program: "sys_unlink", kind: syscallProbe, syscalls: []uint32{unix.SYS_UNLINK}},
	{program: "sys_unlinkat", kind: syscallProbe, syscalls: []uint32{unix.SYS_UNLINKAT}},
	{program: "sys_rename", kind: syscallProbe, syscalls: []uint32{unix.SYS_RENAME}},
	{program: "sys_renameat", kind: syscallProbe, syscalls: []uint32{unix.SYS_RENAMEAT}},
	{program: "sys_renameat2", kind: syscallProbe, syscalls: []uint32{unix.SYS_RENAMEAT2}},
	{program: "sys_connect", kind: syscallProbe, syscalls: []uint32{unix.SYS_CONNECT}},
	{program: "sys_accept", kind: syscallProbe, syscalls: []uint32{unix.SYS_ACCEPT}},
	{program: "sys_accept4", kind: syscallProbe, syscalls: []uint32{unix.SYS_ACCEPT4}},
	{program: "sys_mmap", kind: syscallProbe, syscalls: []uint32{unix.SYS_MMAP}},
	{program: "sys_process_vm", kind: syscallProbe, syscalls: []uint32{unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV}},
	{program: "sys_kill", kind: syscallProbe, syscalls: []uint32{unix.SYS_KILL, unix.SYS_TKILL}},
	{program: "sys_tgkill", kind: syscallProbe, syscalls: []uint32{unix.SYS_TGKILL}},
	{program: "sys_ptrace", kind: syscallProbe, syscalls: []uint32{unix.SYS_PTRACE}},
	{program: "sys_prctl", kind: syscallProbe, syscalls: []uint32{unix.SYS_PRCTL}},
}

// selectProbes returns the probes needed to observe the given syscalls. The
// syscall probes only list the syscalls that are requested.
func selectProbes(syscalls []uint32) []probe {
	var selected []probe
	for _, p := range probes {
		if p.kind == syscallProbe {
			p.syscalls = slices.DeleteFunc(slices.Clone(p.syscalls), func(nr uint32) bool {
				return !slices.Contains(syscalls, nr)
			})
			if len(p.syscalls) == 0 {
				continue
			}
		}
		selected = append(selected, p)
	}
	return selected
}

// attach hooks the program into the kernel. The returned link is nil if the
// kind of the probe doesn't have one.
func (p *probe) attach(coll *ebpf.Collection) (link.Link, error) {
	prog := coll.Programs[p.program]
	if prog == nil {
		return nil, fmt.Errorf("missing eBPF program %s", p.program)
	}
	switch p.kind {
	case tracingProbe:
		lnk, err := link.AttachTracing(link.TracingOptions{Program: prog})
		if err != nil {
			return nil, fmt.Errorf("attaching %s: %w", p.program, err)
		}
		return lnk, nil
	case syscallProbe:
		table := coll.Maps[syscallTableMap]
		for _, nr := range p.syscalls {
			if err := table.Put(nr, prog); err != nil {
				return nil, fmt.Errorf("installing %s for syscall %d: %w", p.program, nr, err)
			}
		}
	}
	return nil, nil
}
