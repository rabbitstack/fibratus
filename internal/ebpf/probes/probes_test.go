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
	"bytes"
	"maps"
	"slices"
	"testing"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/bytecode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func loadObject(t *testing.T) *cebpf.CollectionSpec {
	t.Helper()
	spec, err := cebpf.LoadCollectionSpecFromReader(bytes.NewReader(bytecode.Probe))
	require.NoError(t, err)
	return spec
}

func TestProbesMatchObject(t *testing.T) {
	spec := loadObject(t)

	functions := make(map[string]bool)
	pairs := make(map[ebpf.ProbeIdentificationPair]bool)
	routes := make(map[ebpf.TailCallRoute]string)
	for _, p := range All() {
		id := p.ProbeIdentificationPair
		assert.Contains(t, spec.Programs, p.EBPFFuncName)
		assert.False(t, pairs[id], "probe %s is declared twice", id)
		pairs[id], functions[p.EBPFFuncName] = true, true
		for _, r := range p.TailCalls {
			assert.Empty(t, routes[r], "%s and %s share a route", id, routes[r])
			routes[r] = id.String()
			table := spec.Maps[r.ProgArrayName]
			require.NotNil(t, table, r.ProgArrayName)
			assert.Less(t, r.Key, table.MaxEntries, id.String())
		}
	}
	for name := range spec.Programs {
		assert.True(t, functions[name], "no probe runs the function %s", name)
	}
	assert.Contains(t, spec.Maps, EventsRingBuffer)
	assert.Contains(t, spec.Maps, pidFilterMap)
	assert.True(t, pairs[TaskIterator])
}

// The kernel skips a program for whoever preempts it, see c/helpers/preempt.h. Programs
// that sleep or jump to another one are unable to disable preemption, and the ones
// attached to a control group are never skipped.
func TestProgramsDisablePreemption(t *testing.T) {
	for name, prog := range loadObject(t).Programs {
		exempt := prog.Flags&unix.BPF_F_SLEEPABLE != 0 || slices.Contains(dnsHooks, name)
		called := make(map[string]bool)
		for _, ins := range prog.Instructions {
			switch {
			case ins.IsKfuncCall():
				called[ins.Reference()] = true
			case ins.IsBuiltinCall() && ins.Constant == int64(asm.FnTailCall):
				exempt = true
			}
		}
		if exempt && len(called) == 0 {
			continue
		}
		// the programs don't load on older kernels if they call any others
		assert.ElementsMatch(t, preemptKfuncs, slices.Collect(maps.Keys(called)), name)
	}
}

func TestSelectors(t *testing.T) {
	pairs := func(types ...uint16) []ebpf.ProbeIdentificationPair {
		var pairs []ebpf.ProbeIdentificationPair
		for _, s := range selectorsOf(types...) {
			pairs = append(pairs, s.Pairs()...)
		}
		return pairs
	}

	lifecycle := pairs()
	assert.ElementsMatch(t, []ebpf.ProbeIdentificationPair{
		TaskIterator, SelfTest, pair("sys_exit_dispatch"), pair("sys_chdir"), pair("sys_fchdir"),
		pair("sys_setns"), pair("sys_pivot_root"),
		pair("sched_process_fork"), pair("sched_process_exec"), pair("sched_process_exit"),
	}, lifecycle)
	assert.Equal(t, append(lifecycle, pair("sys_unlink"), pair("sys_unlinkat"), pair("security_path_unlink")),
		pairs(unix.SYS_UNLINK))
	assert.Contains(t, pairs(unix.SYS_RMDIR), pair("sys_unlinkat"))
	assert.Equal(t, lifecycle, pairs(unix.SYS_READ), "there is no event for the syscall")

	// The selectors have to refer to the declared probes, and reach all of them except
	// for the one that runs on demand.
	selected := map[ebpf.ProbeIdentificationPair]bool{ExpireLookups: true}
	for typ := range selectors {
		for _, id := range pairs(typ) {
			selected[id] = true
		}
	}
	declared := make(map[ebpf.ProbeIdentificationPair]bool)
	for _, p := range All() {
		declared[p.ProbeIdentificationPair] = true
	}
	assert.Equal(t, declared, selected)
}

func TestMapSpecEditors(t *testing.T) {
	spec := loadObject(t)
	editors, err := mapSpecEditors()
	require.NoError(t, err)
	for name, edit := range editors {
		require.Contains(t, spec.Maps, name)
		edit(spec.Maps[name])
	}
	assert.Equal(t, uint32(1+cebpf.MustPossibleCPU()*arenasPerCPU), spec.Maps[arenasMap].MaxEntries)
}
