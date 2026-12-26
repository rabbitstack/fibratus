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
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestProbeAttach covers every kind of hook a section can name.
func TestProbeAttach(t *testing.T) {
	syscall := func(*testing.T) { unix.Getppid() }
	tests := map[string]struct {
		program *ebpf.ProgramSpec
		symbol  string
		trigger func(t *testing.T)
	}{
		"tp_btf": {
			program: countingProgram(ebpf.Tracing, ebpf.AttachTraceRawTp, "tp_btf/sys_enter", "sys_enter", 0),
			trigger: syscall,
		},
		"raw_tp": {
			program: countingProgram(ebpf.RawTracepoint, 0, "raw_tp/sys_enter", "sys_enter", 0),
			trigger: syscall,
		},
		"tracepoint": {
			program: countingProgram(ebpf.TracePoint, 0, "tracepoint/raw_syscalls/sys_enter", "raw_syscalls/sys_enter", 0),
			trigger: syscall,
		},
		"fentry": {
			program: countingProgram(ebpf.Tracing, ebpf.AttachTraceFEntry, "fentry/security_task_kill", "security_task_kill", 0),
			trigger: func(t *testing.T) { require.NoError(t, unix.Kill(os.Getpid(), 0)) },
		},
		"fexit": {
			program: countingProgram(ebpf.Tracing, ebpf.AttachTraceFExit, "fexit/security_task_kill", "security_task_kill", 0),
			trigger: func(t *testing.T) { require.NoError(t, unix.Kill(os.Getpid(), 0)) },
		},
		"kprobe": {
			program: countingProgram(ebpf.Kprobe, 0, "kprobe/__x64_sys_getppid", "__x64_sys_getppid", 0),
			trigger: syscall,
		},
		"kprobe with function": {
			program: countingProgram(ebpf.Kprobe, 0, "kprobe/", "", 0),
			symbol:  "__x64_sys_getppid",
			trigger: syscall,
		},
		"kretprobe": {
			program: countingProgram(ebpf.Kprobe, 0, "kretprobe/__x64_sys_getppid", "__x64_sys_getppid", 0),
			trigger: syscall,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			spec := testSpec()
			spec.Programs["prog"] = tt.program
			id := pair("", "prog")
			m := &Manager{Probes: []*Probe{{ProbeIdentificationPair: id, HookFuncName: tt.symbol}}}
			startManager(t, m, spec, Options{ActivatedProbes: []ProbesSelector{one("", "prog")}})

			assert.True(t, m.IsRunning(id))
			tt.trigger(t)
			assert.Positive(t, count(t, m))

			require.NoError(t, m.UpdateActivatedProbes(nil))
			assert.False(t, m.IsRunning(id))
			before := count(t, m)
			tt.trigger(t)
			assert.Equal(t, before, count(t, m))
		})
	}
}

// The LSM hooks only run if the bpf module is part of the lsm= boot parameter,
// so the test only covers the attachment.
func TestProbeAttachLSM(t *testing.T) {
	spec := testSpec()
	spec.Programs["prog"] = countingProgram(ebpf.LSM, ebpf.AttachLSMMac, "lsm/task_kill", "task_kill", 0)
	m := &Manager{Probes: []*Probe{{ProbeIdentificationPair: pair("", "prog")}}}
	startManager(t, m, spec, Options{ActivatedProbes: []ProbesSelector{one("", "prog")}})
	assert.True(t, m.IsRunning(pair("", "prog")))
}

func TestProbeAttachCGroup(t *testing.T) {
	newCgroup := func() string {
		path, err := os.MkdirTemp("/sys/fs/cgroup", "fibratus-manager-test")
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, os.Remove(path)) })
		return path
	}
	attached := func(path string) (ids []ebpf.ProgramID) {
		dir, err := os.Open(path)
		require.NoError(t, err)
		defer dir.Close()
		result, err := link.QueryPrograms(link.QueryOptions{Target: int(dir.Fd()), Attach: ebpf.AttachCGroupInetEgress})
		require.NoError(t, err)
		for _, p := range result.Programs {
			ids = append(ids, p.ID)
		}
		return ids
	}

	spec := testSpec()
	// one lets the packet through
	spec.Programs["prog"] = countingProgram(ebpf.CGroupSKB, ebpf.AttachCGroupInetEgress, "cgroup_skb/egress", "", 1)
	usual, own := newCgroup(), newCgroup()
	m := &Manager{Probes: []*Probe{
		{ProbeIdentificationPair: pair("usual", "prog")},
		{ProbeIdentificationPair: pair("own", "prog"), CGroupPath: own},
	}}
	startManager(t, m, spec, Options{ActivatedProbes: []ProbesSelector{one("usual", "prog")}, CGroupPath: usual})
	assert.Len(t, attached(usual), 1)
	assert.Empty(t, attached(own))

	require.NoError(t, m.UpdateActivatedProbes([]ProbesSelector{one("own", "prog")}))
	assert.Empty(t, attached(usual))
	assert.Len(t, attached(own), 1)
}

func TestTailCallRoutes(t *testing.T) {
	const slots = 8
	spec := testSpec()
	spec.Maps["routes"] = &ebpf.MapSpec{Type: ebpf.ProgramArray, KeySize: 4, ValueSize: 4, MaxEntries: slots}
	spec.Programs["dispatch"] = &ebpf.ProgramSpec{
		Type:        ebpf.RawTracepoint,
		SectionName: "raw_tp/sys_enter",
		AttachTo:    "sys_enter",
		License:     "GPL",
		Instructions: asm.Instructions{
			asm.LoadMapPtr(asm.R2, 0).WithReference("routes"),
			asm.Mov.Imm(asm.R3, 5),
			asm.FnTailCall.Call(),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	}
	spec.Programs["target"] = countingProgram(ebpf.RawTracepoint, 0, "raw_tp/sys_enter", "sys_enter", 0)

	route := func(key uint32) []TailCallRoute { return []TailCallRoute{{ProgArrayName: "routes", Key: key}} }
	m := &Manager{Probes: []*Probe{
		{ProbeIdentificationPair: pair("", "dispatch")},
		{ProbeIdentificationPair: pair("hit", "target"), TailCalls: route(5)},
		{ProbeIdentificationPair: pair("miss", "target"), TailCalls: route(6)},
		{ProbeIdentificationPair: pair("out of range", "target"), TailCalls: append(route(7), route(slots)...)},
		{ProbeIdentificationPair: pair("no array", "target"), TailCalls: []TailCallRoute{{ProgArrayName: "nope"}}},
	}}
	dispatch, hit, miss := one("", "dispatch"), one("hit", "target"), one("miss", "target")

	startManager(t, m, spec, Options{ActivatedProbes: []ProbesSelector{dispatch, miss}})
	unix.Getppid()
	assert.Zero(t, count(t, m), "nothing is routed to the slot of the dispatcher")

	require.NoError(t, m.UpdateActivatedProbes([]ProbesSelector{dispatch, hit}))
	unix.Getppid()
	assert.Positive(t, count(t, m))

	err := m.UpdateActivatedProbes([]ProbesSelector{one("out of range", "target"), one("no array", "target")})
	require.ErrorContains(t, err, "installing route 8 of routes")
	require.ErrorContains(t, err, "unknown program array nope")
	routes, err := m.GetMap("routes")
	require.NoError(t, err)
	var id uint32
	for key := range uint32(slots) {
		require.ErrorIs(t, routes.Lookup(key, &id), ebpf.ErrKeyNotExist, "slot %d", key)
	}
}
