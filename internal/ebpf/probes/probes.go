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
	"maps"
	"slices"

	cebpf "github.com/cilium/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/kernel"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const (
	// EventsRingBuffer is the ring buffer that carries the records of all
	// programs.
	EventsRingBuffer = "events"

	arenasMap = "arenas"

	// arenasPerCPU mirrors ARENAS_PER_CPU in the C source. The iterator has one
	// more arena.
	arenasPerCPU = 2
)

// preemptKfuncs are the kernel functions that keep the programs from being preempted.
var preemptKfuncs = []string{
	"bpf_preempt_disable",
	"bpf_preempt_enable",
	"bpf_local_irq_save",
	"bpf_local_irq_restore",
}

// All returns the probes that make up the instrumentation. The probes keep track
// of their attachment, so every call returns new ones.
func All() []*ebpf.Probe {
	return slices.Concat(
		dispatcherProbes(),
		iteratorProbes(),
		selfTestProbes(),
		mappingProbes(), // a program maps its files as soon as its execution was reported
		acceptProbes(),
		bindProbes(),
		bpfProbes(),
		capsetProbes(),
		chdirProbes(),
		chmodProbes(),
		chownProbes(),
		chrootProbes(),
		cloneProbes(),
		connectProbes(),
		creatProbes(),
		deleteModuleProbes(),
		dnsProbes(),
		dupProbes(),
		execProbes(),
		exitProbes(),
		fchmodProbes(),
		fchownProbes(),
		fcntlProbes(),
		initModuleProbes(),
		keyctlProbes(),
		killProbes(),
		memfdCreateProbes(),
		mkdirProbes(),
		mmapProbes(),
		mountProbes(),
		mprotectProbes(),
		munmapProbes(),
		openProbes(),
		pipeProbes(),
		prctlProbes(),
		processVMProbes(),
		ptraceProbes(),
		renameProbes(),
		seccompProbes(),
		setgidProbes(),
		setresuidProbes(),
		setsidProbes(),
		setuidProbes(),
		symlinkProbes(),
		unlinkProbes(),
		rmdirProbes(), // its hook also serves the unlinkat probe
	)
}

// selectors holds the selectors of the probes that report an event type. Most
// types are the numbers of the syscalls the events are named after.
var selectors = map[uint16]func() []ebpf.ProbesSelector{
	DNS:                        dnsSelectors,
	Mapping:                    mappingSelectors,
	unix.SYS_ACCEPT:            acceptSelectors,
	unix.SYS_BIND:              bindSelectors,
	unix.SYS_BPF:               bpfSelectors,
	unix.SYS_CAPSET:            capsetSelectors,
	unix.SYS_CHDIR:             chdirSelectors,
	unix.SYS_CHMOD:             chmodSelectors,
	unix.SYS_CHOWN:             chownSelectors,
	unix.SYS_CHROOT:            chrootSelectors,
	unix.SYS_CLONE:             cloneSelectors,
	unix.SYS_CONNECT:           connectSelectors,
	unix.SYS_DELETE_MODULE:     deleteModuleSelectors,
	unix.SYS_DUP:               dupSelectors,
	unix.SYS_EXECVE:            execSelectors,
	unix.SYS_EXIT:              exitSelectors,
	unix.SYS_EXIT_GROUP:        exitSelectors,
	unix.SYS_INIT_MODULE:       initModuleSelectors,
	unix.SYS_KEYCTL:            keyctlSelectors,
	unix.SYS_KILL:              killSelectors,
	unix.SYS_MEMFD_CREATE:      memfdCreateSelectors,
	unix.SYS_MKDIR:             mkdirSelectors,
	unix.SYS_MMAP:              mmapSelectors,
	unix.SYS_MOUNT:             mountSelectors,
	unix.SYS_MPROTECT:          mprotectSelectors,
	unix.SYS_MUNMAP:            munmapSelectors,
	unix.SYS_OPENAT:            openSelectors,
	unix.SYS_PIPE:              pipeSelectors,
	unix.SYS_PRCTL:             prctlSelectors,
	unix.SYS_PROCESS_VM_READV:  processVMReadSelectors,
	unix.SYS_PROCESS_VM_WRITEV: processVMWriteSelectors,
	unix.SYS_PTRACE:            ptraceSelectors,
	unix.SYS_RENAME:            renameSelectors,
	unix.SYS_RMDIR:             rmdirSelectors,
	unix.SYS_SECCOMP:           seccompSelectors,
	unix.SYS_SETGID:            setgidSelectors,
	unix.SYS_SETSID:            setsidSelectors,
	unix.SYS_SETUID:            setuidSelectors,
	unix.SYS_SYMLINK:           symlinkSelectors,
	unix.SYS_UNLINK:            unlinkSelectors,
}

// selectorsOf returns the selectors of the probes that report the given event
// types. The probes that keep the process state current are always part of them.
func selectorsOf(eventTypes ...uint16) []ebpf.ProbesSelector {
	s := lifecycleSelectors()
	for _, typ := range eventTypes {
		if fn := selectors[typ]; fn != nil {
			s = append(s, fn()...)
		}
	}
	return s
}

// lifecycleSelectors returns the selectors of the probes the process state
// depends on, and of the one that tells whether the kernel runs the hooks.
func lifecycleSelectors() []ebpf.ProbesSelector {
	return append([]ebpf.ProbesSelector{
		allOf(syscallExitDispatcher, TaskIterator.EBPFFuncName, SelfTest.EBPFFuncName),
		allOf("sched_process_fork", "sched_process_exec", "sched_process_exit"),
	}, chdirSelectors()...)
}

// Options returns the options of the manager that depend on the host. The control group
// is the one the programs that observe packets attach to. If it is empty, they are not
// loaded, since that takes a privilege the other ones can do without.
func Options(cgroup string) (ebpf.Options, error) {
	opts := ebpf.Options{CGroupPath: cgroup}
	var err error
	if opts.MapSpecEditors, err = mapSpecEditors(); err != nil {
		return opts, err
	}
	if opts.ExcludedFunctions, err = excludedFunctions(); err != nil {
		return opts, err
	}
	if len(opts.ExcludedFunctions) > 0 {
		log.Warnf("kernel %s lacks the hooks of the eBPF functions %v", kernel.Host(), opts.ExcludedFunctions)
	}
	if cgroup == "" {
		opts.ExcludedFunctions = append(opts.ExcludedFunctions, dnsHooks...)
	}
	opts.ExcludedKfuncs, err = excludedKfuncs()
	return opts, err
}

// mapSpecEditors returns the editors of the maps whose size depends on the host.
func mapSpecEditors() (map[string]ebpf.MapSpecEditor, error) {
	cpus, err := cebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("counting processors: %w", err)
	}
	return map[string]ebpf.MapSpecEditor{
		arenasMap: func(spec *cebpf.MapSpec) { spec.MaxEntries = uint32(1 + cpus*arenasPerCPU) },
	}, nil
}

// excludedFunctions returns the eBPF functions whose hook the kernel was built
// without. Attempting to load them would fail. Only the functions that the
// selectors can do without are considered.
func excludedFunctions() ([]string, error) {
	optional := make(map[string]struct{})
	for _, fn := range selectors {
		for _, s := range fn() {
			if _, ok := s.(*ebpf.BestEffort); !ok {
				continue
			}
			for _, id := range s.Pairs() {
				optional[id.EBPFFuncName] = struct{}{}
			}
		}
	}
	// the functions go by the name of the hook
	return kernel.MissingSymbols(slices.Sorted(maps.Keys(optional))...)
}

// excludedKfuncs returns the functions that control preemption if the kernel lacks
// any of them, because they only work together. The verifier of Linux 6.14 also
// rejects calls of global functions as long as preemption is disabled. The later ones
// keep track of the functions that may sleep instead.
func excludedKfuncs() ([]string, error) {
	missing, err := kernel.MissingSymbols(preemptKfuncs...)
	if err != nil {
		return nil, err
	}
	allowsCalls, err := kernel.HasStructMember("bpf_subprog_info", "might_sleep")
	if err != nil {
		return nil, err
	}
	if len(missing) == 0 && allowsCalls {
		return nil, nil
	}
	return preemptKfuncs, nil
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
