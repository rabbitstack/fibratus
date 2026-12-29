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
	"bytes"
	"slices"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/rabbitstack/fibratus/internal/ebpf/bytecode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func pair(uid, fn string) ProbeIdentificationPair {
	return ProbeIdentificationPair{UID: uid, EBPFFuncName: fn}
}

func one(uid, fn string) ProbesSelector { return &ProbeSelector{pair(uid, fn)} }

// testSpec returns an object with the given programs and a map.
func testSpec(programs ...string) *ebpf.CollectionSpec {
	spec := &ebpf.CollectionSpec{
		Maps:      map[string]*ebpf.MapSpec{"table": {Type: ebpf.Array, KeySize: 4, ValueSize: 8, MaxEntries: 1}},
		Programs:  make(map[string]*ebpf.ProgramSpec),
		Variables: make(map[string]*ebpf.VariableSpec),
	}
	for _, name := range programs {
		spec.Programs[name] = &ebpf.ProgramSpec{
			Type:         ebpf.RawTracepoint,
			SectionName:  "raw_tp/sys_enter",
			AttachTo:     "sys_enter",
			License:      "GPL",
			Instructions: asm.Instructions{asm.Mov.Imm(asm.R0, 0), asm.Return()},
		}
	}
	return spec
}

func TestManagerEdit(t *testing.T) {
	probes := func(ids ...ProbeIdentificationPair) *Manager {
		m := &Manager{}
		for _, id := range ids {
			m.Probes = append(m.Probes, &Probe{ProbeIdentificationPair: id})
		}
		return m
	}

	t.Run("programs without a probe are dropped", func(t *testing.T) {
		m, spec := probes(pair("", "used")), testSpec("used", "unused")
		require.NoError(t, m.edit(spec, Options{}))
		assert.Contains(t, spec.Programs, "used")
		assert.NotContains(t, spec.Programs, "unused")
	})
	t.Run("excluded functions are dropped", func(t *testing.T) {
		m, spec := probes(pair("", "used"), pair("a", "excluded"), pair("b", "excluded")), testSpec("used", "excluded")
		require.NoError(t, m.edit(spec, Options{ExcludedFunctions: []string{"excluded"}}))
		assert.Contains(t, spec.Programs, "used")
		assert.NotContains(t, spec.Programs, "excluded")
	})
	t.Run("excluded kernel functions are not called", func(t *testing.T) {
		m, spec := probes(pair("", "used")), testSpec("used")
		call := func(kfunc string) asm.Instruction {
			ins := asm.Instruction{OpCode: asm.OpCode(asm.JumpClass).SetJumpOp(asm.Call), Src: asm.PseudoKfuncCall}
			return ins.WithReference(kfunc)
		}
		fn := &btf.Func{Name: "used", Type: &btf.FuncProto{Return: &btf.Void{}}}
		spec.Programs["used"].Instructions = asm.Instructions{
			btf.WithFuncMetadata(call("missing"), fn).WithSymbol("used").WithSource(asm.Comment("line 1")),
			call("present"),
			asm.Mov.Reg(asm.R1, asm.R0),
			asm.Return(),
		}
		require.NoError(t, m.edit(spec, Options{ExcludedKfuncs: []string{"missing"}}))

		got := spec.Programs["used"].Instructions
		assert.Equal(t, asm.Mov.Imm(asm.R0, 0).OpCode, got[0].OpCode)
		assert.Equal(t, asm.R0, got[0].Dst)
		assert.Empty(t, got[0].Reference())
		assert.Equal(t, "used", got[0].Symbol())
		assert.Equal(t, fn, btf.FuncMetadata(&got[0]))
		assert.Equal(t, asm.Comment("line 1"), got[0].Source())
		assert.True(t, got[1].IsKfuncCall())
		assert.Len(t, got, 4)
	})
	t.Run("maps are edited", func(t *testing.T) {
		m, spec := probes(), testSpec()
		editors := map[string]MapSpecEditor{"table": func(ms *ebpf.MapSpec) { ms.MaxEntries = 42 }}
		require.NoError(t, m.edit(spec, Options{MapSpecEditors: editors}))
		assert.Equal(t, uint32(42), spec.Maps["table"].MaxEntries)
	})

	failures := map[string]struct {
		manager *Manager
		opts    Options
		message string
	}{
		"unknown function": {probes(pair("", "missing")), Options{}, "unknown eBPF function"},
		"duplicate probe":  {probes(pair("a", "used"), pair("a", "used")), Options{}, "declared twice"},
		"unknown map":      {probes(), Options{MapSpecEditors: map[string]MapSpecEditor{"nope": nil}}, "unknown eBPF map"},
	}
	for name, tt := range failures {
		t.Run(name, func(t *testing.T) {
			require.ErrorContains(t, tt.manager.edit(testSpec("used"), tt.opts), tt.message)
		})
	}
}

func TestManagerBeforeInit(t *testing.T) {
	m := &Manager{Probes: []*Probe{{ProbeIdentificationPair: pair("", "iter")}}}
	require.ErrorIs(t, m.Start(), ErrNotInitialized)
	require.ErrorIs(t, m.UpdateActivatedProbes(nil), ErrNotInitialized)
	_, err := m.GetMap("table")
	require.ErrorIs(t, err, ErrNotInitialized)
	require.ErrorIs(t, m.ReplaceInnerMap("table", 0, nil), ErrNotInitialized)
	_, err = m.Stats()
	require.ErrorIs(t, err, ErrNotInitialized)
	require.ErrorIs(t, m.RunProgram(pair("", "iter")), ErrNotInitialized)
	require.ErrorContains(t, m.RunIterator(pair("", "iter"), nil), "not an attached iterator")
	require.ErrorContains(t, m.RunIterator(pair("", "other"), nil), "unknown probe")
	require.NoError(t, m.Close())

	rb := &RingBuffer{Name: "events"}
	require.ErrorIs(t, rb.Start(), ErrNotInitialized)
	require.NoError(t, rb.Stop())
	require.ErrorContains(t, rb.init(nil), "unknown ring buffer")
	require.ErrorContains(t, rb.init(&ebpf.Map{}), "no record handler")
}

// The programs and userspace have to agree on the layout byte by byte. The type
// information in the object tells what the programs were compiled with.
func TestLayoutMatchesObject(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bytecode.Probe))
	require.NoError(t, err)

	offsets := func(name string) (uint32, map[string]uint32) {
		var s *btf.Struct
		require.NoError(t, spec.Types.TypeByName(name, &s))
		m := make(map[string]uint32, len(s.Members))
		for _, f := range s.Members {
			m[f.Name] = f.Offset.Bytes()
		}
		return s.Size, m
	}

	size, hdr := offsets("event_hdr")
	assert.Equal(t, uint32(headerSize), size)
	assert.Equal(t, map[string]uint32{
		"ts": 0, "ret": 8, "pid": 16, "tid": 20, "ppid": 24, "len": 28, "task_info": 30,
		"type": 32, "syscall": 34, "cpu": 36, "flags": 38,
	}, hdr)

	size, task := offsets("task_ctx")
	assert.Equal(t, uint32(taskSize), size)
	assert.Equal(t, map[string]uint32{
		"start_boottime": 0, "exec_id": 8, "cap_effective": 16, "uid": 24, "gid": 28, "euid": 32, "egid": 36,
		"suid": 40, "sgid": 44, "pgid": 48, "sid": 52, "comm": 56,
	}, task)

	size, region := offsets("stack_region")
	assert.Equal(t, uint32(unsafe.Sizeof(StackRegion{})), size)
	assert.Equal(t, map[string]uint32{"start": 0, "end": 8, "offset": 16, "ino": 24, "ctime": 32, "dev": 40, "flags": 44}, region)

	var stack *btf.Struct
	require.NoError(t, spec.Types.TypeByName("callstack", &stack))
	i := slices.IndexFunc(stack.Members, func(m btf.Member) bool { return m.Name == "ips" })
	require.GreaterOrEqual(t, i, 0)
	assert.Equal(t, uint32(MaxFrames), btf.UnderlyingType(stack.Members[i].Type).(*btf.Array).Nelems)

	size, stats := offsets("stats")
	assert.Equal(t, uint32(unsafe.Sizeof(counters{})), size)
	assert.Equal(t, map[string]uint32{
		"ringbuf_full":     uint32(unsafe.Offsetof(counters{}.RingbufFull)),
		"arena_busy":       uint32(unsafe.Offsetof(counters{}.ArenaBusy)),
		"state_lost":       uint32(unsafe.Offsetof(counters{}.StateLost)),
		"callstack_failed": uint32(unsafe.Offsetof(counters{}.CallstackFailed)),
	}, stats)
	assert.Contains(t, spec.Maps, statsMap)

	var enum *btf.Enum
	require.NoError(t, spec.Types.TypeByName("event_type", &enum))
	types := make(map[string]uint16, len(enum.Values))
	for _, v := range enum.Values {
		types[v.Name] = uint16(v.Value)
	}
	assert.Equal(t, RecordProcess, types["EVT_TASK_PROCESS"])
	assert.Equal(t, RecordThread, types["EVT_TASK_THREAD"])
}
