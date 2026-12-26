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

// Package probes declares the eBPF programs of Fibratus, the hooks they attach
// to and the maps they share. Adding an instrumentation point takes a program in
// internal/ebpf/c and a probe in here.
package probes

import (
	"fmt"
	"slices"
	"strings"

	cebpf "github.com/cilium/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/kernel"
	"golang.org/x/sys/unix"
)

const (
	// EventsRingBuffer is the ring buffer that carries the records of all
	// programs.
	EventsRingBuffer = "events"
	// ReportSensor is the boolean constant that makes the programs report what
	// the sensor itself does. Its processes are always reported.
	ReportSensor = "report_sensor"

	arenasMap = "arenas"

	// arenasPerCPU mirrors ARENAS_PER_CPU in the C source. The iterator has one
	// more arena.
	arenasPerCPU = 2
)

// All returns the probes that make up the instrumentation. The probes keep track
// of their attachment, so every call returns new ones.
func All() []*ebpf.Probe {
	return slices.Concat(
		dispatcherProbes(),
		iteratorProbes(),
		acceptProbes(),
		chdirProbes(),
		cloneProbes(),
		connectProbes(),
		execProbes(),
		exitProbes(),
		killProbes(),
		mmapProbes(),
		openProbes(),
		prctlProbes(),
		processVMProbes(),
		ptraceProbes(),
		renameProbes(),
		unlinkProbes(),
	)
}

// selectors holds the selectors of the probes that report an event type. The
// types are the numbers of the syscalls the events are named after.
var selectors = map[uint16]func() []ebpf.ProbesSelector{
	unix.SYS_ACCEPT:            acceptSelectors,
	unix.SYS_CHDIR:             chdirSelectors,
	unix.SYS_CLONE:             cloneSelectors,
	unix.SYS_CONNECT:           connectSelectors,
	unix.SYS_EXECVE:            execSelectors,
	unix.SYS_EXIT:              exitSelectors,
	unix.SYS_EXIT_GROUP:        exitSelectors,
	unix.SYS_KILL:              killSelectors,
	unix.SYS_MMAP:              mmapSelectors,
	unix.SYS_OPENAT:            openSelectors,
	unix.SYS_PRCTL:             prctlSelectors,
	unix.SYS_PROCESS_VM_READV:  processVMReadSelectors,
	unix.SYS_PROCESS_VM_WRITEV: processVMWriteSelectors,
	unix.SYS_PTRACE:            ptraceSelectors,
	unix.SYS_RENAME:            renameSelectors,
	unix.SYS_UNLINK:            unlinkSelectors,
}

// Selectors returns the selectors of the probes that report the given event
// types. The probes that keep the process state current are always part of them.
func Selectors(eventTypes ...uint16) []ebpf.ProbesSelector {
	s := lifecycleSelectors()
	for _, typ := range eventTypes {
		if fn := selectors[typ]; fn != nil {
			s = append(s, fn()...)
		}
	}
	return s
}

// lifecycleSelectors returns the selectors of the probes the process state
// depends on.
func lifecycleSelectors() []ebpf.ProbesSelector {
	return append([]ebpf.ProbesSelector{
		allOf(syscallExitDispatcher, TaskIterator.EBPFFuncName),
		allOf("sched_process_fork", "sched_process_exec", "sched_process_exit"),
	}, chdirSelectors()...)
}

// MapSpecEditors returns the editors of the maps whose size depends on the host.
func MapSpecEditors() (map[string]ebpf.MapSpecEditor, error) {
	cpus, err := cebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("counting processors: %w", err)
	}
	return map[string]ebpf.MapSpecEditor{
		arenasMap: func(spec *cebpf.MapSpec) { spec.MaxEntries = uint32(1 + cpus*arenasPerCPU) },
	}, nil
}

// ExcludedFunctions returns the eBPF functions that hook a function the kernel
// was built without. Attempting to load them would fail.
func ExcludedFunctions() ([]string, error) {
	var hooks []string
	for _, p := range All() {
		// the hooks go by the name of the kernel function
		if strings.HasPrefix(p.EBPFFuncName, "security_") {
			hooks = append(hooks, p.EBPFFuncName)
		}
	}
	return kernel.MissingFunctions(hooks...)
}

// pair returns the identification pair of a function that has a single probe.
func pair(fn string) ebpf.ProbeIdentificationPair {
	return ebpf.ProbeIdentificationPair{EBPFFuncName: fn}
}

// hook returns the probe that attaches the function to the hook named by its
// section.
func hook(fn string) *ebpf.Probe {
	return &ebpf.Probe{ProbeIdentificationPair: pair(fn)}
}

// allOf selects the probes of the given functions, all of which must be running.
func allOf(fns ...string) ebpf.ProbesSelector {
	return &ebpf.AllOf{Selectors: probeSelectors(fns)}
}

// bestEffort selects the probes of the given functions if the kernel has their
// hooks.
func bestEffort(fns ...string) ebpf.ProbesSelector {
	return &ebpf.BestEffort{Selectors: probeSelectors(fns)}
}

func probeSelectors(fns []string) []ebpf.ProbesSelector {
	s := make([]ebpf.ProbesSelector, 0, len(fns))
	for _, fn := range fns {
		s = append(s, &ebpf.ProbeSelector{ProbeIdentificationPair: pair(fn)})
	}
	return s
}
