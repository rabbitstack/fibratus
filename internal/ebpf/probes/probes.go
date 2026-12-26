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

	cebpf "github.com/cilium/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf"
)

const (
	// EventsRingBuffer is the ring buffer that carries the records of all
	// programs.
	EventsRingBuffer = "ringbuf"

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

// Selectors returns the selectors of the probes that observe the given syscalls.
// The probes the process state depends on are always part of them.
func Selectors(syscalls []uint32) []ebpf.ProbesSelector {
	selectors := []ebpf.ProbesSelector{lifecycle()}
	for _, p := range All() {
		for _, r := range p.TailCalls {
			if r.ProgArrayName == syscallExitTable && slices.Contains(syscalls, r.Key) {
				selectors = append(selectors, &ebpf.ProbeSelector{ProbeIdentificationPair: p.ProbeIdentificationPair})
			}
		}
	}
	return selectors
}

// lifecycle selects the probes that keep the process state current.
func lifecycle() ebpf.ProbesSelector {
	return &ebpf.AllOf{Selectors: []ebpf.ProbesSelector{
		&ebpf.ProbeSelector{ProbeIdentificationPair: pair("sched_process_fork")},
		&ebpf.ProbeSelector{ProbeIdentificationPair: pair("sched_process_exec")},
		&ebpf.ProbeSelector{ProbeIdentificationPair: pair("sched_process_exit")},
		&ebpf.ProbeSelector{ProbeIdentificationPair: pair(syscallExitDispatcher)},
		&ebpf.ProbeSelector{ProbeIdentificationPair: TaskIterator},
	}}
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

// pair returns the identification pair of a function that has a single probe.
func pair(fn string) ebpf.ProbeIdentificationPair {
	return ebpf.ProbeIdentificationPair{EBPFFuncName: fn}
}

// hook returns the probe that attaches the function to the hook named by its
// section.
func hook(fn string) *ebpf.Probe {
	return &ebpf.Probe{ProbeIdentificationPair: pair(fn)}
}
