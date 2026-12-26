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
	"testing"

	cebpf "github.com/cilium/ebpf"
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
	assert.True(t, pairs[TaskIterator])
}

func TestSelectors(t *testing.T) {
	declared := make(map[ebpf.ProbeIdentificationPair]bool)
	for _, p := range All() {
		declared[p.ProbeIdentificationPair] = true
	}
	pairs := func(syscalls ...uint32) []ebpf.ProbeIdentificationPair {
		var pairs []ebpf.ProbeIdentificationPair
		for _, s := range Selectors(syscalls) {
			pairs = append(pairs, s.Pairs()...)
		}
		for _, id := range pairs {
			assert.True(t, declared[id], "unknown probe %s", id)
		}
		return pairs
	}

	lifecycle := pairs()
	assert.Contains(t, lifecycle, TaskIterator)
	assert.Contains(t, lifecycle, pair("sched_process_fork"))
	selected := pairs(unix.SYS_OPENAT, unix.SYS_TKILL)
	assert.Equal(t, append(lifecycle,
		ebpf.ProbeIdentificationPair{UID: "tkill", EBPFFuncName: "sys_kill"},
		ebpf.ProbeIdentificationPair{UID: "openat", EBPFFuncName: "sys_openat"}), selected)
}

func TestMapSpecEditors(t *testing.T) {
	spec := loadObject(t)
	editors, err := MapSpecEditors()
	require.NoError(t, err)
	for name, edit := range editors {
		require.Contains(t, spec.Maps, name)
		edit(spec.Maps[name])
	}
	assert.Equal(t, uint32(1+cebpf.MustPossibleCPU()*arenasPerCPU), spec.Maps[arenasMap].MaxEntries)
}
