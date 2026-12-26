//go:build integration && linux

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
	"errors"
	"os"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// countingProgram returns a program that counts its runs in the table and exits
// with the given code.
func countingProgram(typ ebpf.ProgramType, attachType ebpf.AttachType, section, attachTo string, ret int32) *ebpf.ProgramSpec {
	return &ebpf.ProgramSpec{
		Type:        typ,
		AttachType:  attachType,
		SectionName: section,
		AttachTo:    attachTo,
		License:     "GPL",
		Instructions: asm.Instructions{
			asm.StoreImm(asm.R10, -4, 0, asm.Word),
			asm.LoadMapPtr(asm.R1, 0).WithReference("table"),
			asm.Mov.Reg(asm.R2, asm.R10),
			asm.Add.Imm(asm.R2, -4),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "exit"),
			asm.Mov.Imm(asm.R1, 1),
			asm.AddAtomic.Mem(asm.R0, asm.R1, asm.DWord, 0),
			asm.Mov.Imm(asm.R0, ret).WithSymbol("exit"),
			asm.Return(),
		},
	}
}

func startManager(t *testing.T, m *Manager, spec *ebpf.CollectionSpec, opts Options) {
	t.Helper()
	require.NoError(t, m.init(spec, opts))
	t.Cleanup(func() { assert.NoError(t, m.Close()) })
	require.NoError(t, m.Start())
}

func count(t *testing.T, m *Manager) uint64 {
	t.Helper()
	table, err := m.GetMap("table")
	require.NoError(t, err)
	var n uint64
	require.NoError(t, table.Lookup(uint32(0), &n))
	return n
}

func TestManagerStartFailure(t *testing.T) {
	spec := func() *ebpf.CollectionSpec {
		s := testSpec("good")
		s.Programs["bad"] = countingProgram(ebpf.Kprobe, 0, "kprobe/no_such_function", "no_such_function", 0)
		return s
	}
	m := &Manager{Probes: []*Probe{
		{ProbeIdentificationPair: pair("", "good")},
		{ProbeIdentificationPair: pair("", "bad")},
	}}
	good, bad := one("", "good"), one("", "bad")

	require.NoError(t, m.init(spec(), Options{ActivatedProbes: []ProbesSelector{good, bad}}))
	require.ErrorIs(t, m.init(spec(), Options{}), ErrAlreadyInitialized)
	require.ErrorContains(t, m.Start(), "probe bad is not running")
	assert.False(t, m.IsRunning(pair("", "good")), "a failed start releases everything")
	require.ErrorIs(t, m.Start(), ErrNotInitialized)

	// the manager can be reused and tolerates the failure of optional probes
	startManager(t, m, spec(), Options{ActivatedProbes: []ProbesSelector{good, &BestEffort{Selectors: []ProbesSelector{bad}}}})
	assert.True(t, m.IsRunning(pair("", "good")))
	assert.False(t, m.IsRunning(pair("", "bad")))
	require.NoError(t, m.Start(), "starting twice has no effect")
}

func TestManagerMaps(t *testing.T) {
	m := &Manager{}
	editors := map[string]MapSpecEditor{"table": func(spec *ebpf.MapSpec) { spec.MaxEntries = 42 }}
	startManager(t, m, testSpec(), Options{MapSpecEditors: editors})

	table, err := m.GetMap("table")
	require.NoError(t, err)
	assert.Equal(t, uint32(42), table.MaxEntries())
	_, err = m.GetMap("missing")
	require.ErrorContains(t, err, "unknown eBPF map")
}

func TestReplaceInnerMap(t *testing.T) {
	spec := testSpec()
	spec.Maps["outer"] = &ebpf.MapSpec{
		Type: ebpf.ArrayOfMaps, KeySize: 4, ValueSize: 4, MaxEntries: 2, InnerMap: spec.Maps["table"].Copy(),
	}
	m := &Manager{}
	startManager(t, m, spec, Options{})
	outer, err := m.GetMap("outer")
	require.NoError(t, err)

	fill := func(value uint64) func(*ebpf.Map) error {
		return func(inner *ebpf.Map) error { return inner.Put(uint32(0), value) }
	}
	content := func(key uint32) (value uint64) {
		var inner *ebpf.Map
		require.NoError(t, outer.Lookup(key, &inner))
		defer inner.Close()
		require.NoError(t, inner.Lookup(uint32(0), &value))
		return value
	}
	installed := func(key uint32) ebpf.MapID {
		var id ebpf.MapID
		require.NoError(t, outer.Lookup(key, &id))
		return id
	}
	exists := func(id ebpf.MapID) bool {
		inner, err := ebpf.NewMapFromID(id)
		if err != nil {
			require.ErrorIs(t, err, os.ErrNotExist)
			return false
		}
		return assert.NoError(t, inner.Close())
	}

	require.NoError(t, m.ReplaceInnerMap("outer", 0, fill(1)))
	require.NoError(t, m.ReplaceInnerMap("outer", 1, fill(2)))
	assert.Equal(t, []uint64{1, 2}, []uint64{content(0), content(1)})

	first := installed(0)
	errFill := errors.New("no content")
	require.ErrorIs(t, m.ReplaceInnerMap("outer", 0, func(*ebpf.Map) error { return errFill }), errFill)
	require.Error(t, m.ReplaceInnerMap("outer", 2, fill(3)), "there is no such slot")
	assert.Equal(t, first, installed(0))

	require.NoError(t, m.ReplaceInnerMap("outer", 0, fill(4)))
	assert.Equal(t, []uint64{4, 2}, []uint64{content(0), content(1)})
	assert.False(t, exists(first), "the old map is released")

	// Programs may still use a map that has just left its slot, and old kernels don't
	// wait for them.
	second := installed(0)
	require.NoError(t, outer.Delete(uint32(0)))
	assert.True(t, exists(second), "the manager keeps the map until it is replaced")
	require.NoError(t, m.ReplaceInnerMap("outer", 0, fill(5)))
	assert.False(t, exists(second))

	last := installed(0)
	require.ErrorContains(t, m.ReplaceInnerMap("missing", 0, fill(6)), "unknown eBPF map")
	require.ErrorContains(t, m.ReplaceInnerMap("table", 0, fill(6)), "doesn't hold other maps")
	require.NoError(t, m.Close())
	assert.Eventually(t, func() bool { return !exists(last) }, 5*time.Second, 10*time.Millisecond)
}

func TestRunProgram(t *testing.T) {
	spec, m := testSpec(), &Manager{}
	for name, ret := range map[string]int32{"good": 0, "bad": -1, "excluded": 0} {
		spec.Programs[name] = countingProgram(ebpf.Syscall, 0, "syscall", "", ret)
		spec.Programs[name].Flags = unix.BPF_F_SLEEPABLE
		m.Probes = append(m.Probes, &Probe{ProbeIdentificationPair: pair("", name)})
	}
	require.NoError(t, m.init(spec, Options{ExcludedFunctions: []string{"excluded"}}))
	t.Cleanup(func() { assert.NoError(t, m.Close()) })

	require.NoError(t, m.RunProgram(pair("", "good")))
	require.NoError(t, m.RunProgram(pair("", "good")))
	assert.Equal(t, uint64(2), count(t, m))

	require.ErrorContains(t, m.RunProgram(pair("", "bad")), "exit code -1")
	require.ErrorIs(t, m.RunProgram(pair("", "excluded")), ErrExcluded)
	require.ErrorContains(t, m.RunProgram(pair("", "missing")), "unknown probe")
}

// Deleting an entry from the hash map runs the program, which does the same. The kernel
// doesn't run it again from within itself.
func TestStatsCountSkippedRuns(t *testing.T) {
	spec := testSpec()
	spec.Maps[statsMap] = &ebpf.MapSpec{
		Type: ebpf.PerCPUArray, KeySize: 4, ValueSize: uint32(unsafe.Sizeof(counters{})), MaxEntries: 1,
	}
	spec.Maps["hash"] = &ebpf.MapSpec{Type: ebpf.Hash, KeySize: 4, ValueSize: 4, MaxEntries: 1}
	spec.Programs["recursive"] = &ebpf.ProgramSpec{
		Type:        ebpf.Tracing,
		AttachType:  ebpf.AttachTraceFEntry,
		SectionName: "fentry/htab_map_delete_elem",
		AttachTo:    "htab_map_delete_elem",
		License:     "GPL",
		Instructions: asm.Instructions{
			asm.StoreImm(asm.R10, -4, 0, asm.Word),
			asm.LoadMapPtr(asm.R1, 0).WithReference("hash"),
			asm.Mov.Reg(asm.R2, asm.R10),
			asm.Add.Imm(asm.R2, -4),
			asm.FnMapDeleteElem.Call(),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	}
	m := &Manager{Probes: []*Probe{{ProbeIdentificationPair: pair("", "recursive")}}}
	startManager(t, m, spec, Options{ActivatedProbes: []ProbesSelector{one("", "recursive")}})

	before, err := m.Stats()
	require.NoError(t, err)
	hash, err := m.GetMap("hash")
	require.NoError(t, err)
	require.ErrorIs(t, hash.Delete(uint32(0)), ebpf.ErrKeyNotExist)
	after, err := m.Stats()
	require.NoError(t, err)
	assert.Greater(t, after.Skipped, before.Skipped)
	assert.Zero(t, after.Lost())
}
