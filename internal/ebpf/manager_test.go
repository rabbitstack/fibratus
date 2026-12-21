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
	"errors"
	"io"
	"testing"
	"testing/iotest"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/rabbitstack/fibratus/internal/ebpf/bytecode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func loadObject(t *testing.T) *ebpf.CollectionSpec {
	t.Helper()
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bytecode.Probe))
	require.NoError(t, err)
	return spec
}

// The programs and userspace have to agree on the layout byte by byte. The type
// information in the object tells what the programs were compiled with.
func TestWireLayoutMatchesObject(t *testing.T) {
	spec := loadObject(t)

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
		"ts": 0, "ret": 8, "pid": 16, "tid": 20, "type": 24, "cpu": 28, "flags": 32, "len": 36,
	}, hdr)

	size, task := offsets("task_ctx")
	assert.Equal(t, uint32(taskSize), size)
	assert.Equal(t, map[string]uint32{
		"cgroup_id": 0, "start_boottime": 8, "ppid": 16, "uid": 20, "gid": 24,
		"euid": 28, "egid": 32, "comm": 36, "loginuid": 52,
	}, task)

	size, _ = offsets("stats")
	assert.Equal(t, uint32(unsafe.Sizeof(kernelStats{})), size)

	var types *btf.Enum
	require.NoError(t, spec.Types.TypeByName("custom_event_type", &types))
	values := make(map[string]uint32)
	for _, v := range types.Values {
		values[v.Name] = uint32(v.Value)
	}
	assert.Equal(t, map[string]uint32{
		"EVT_PROC_EXIT": RecordProcessExit, "EVT_THREAD_EXIT": RecordThreadExit,
		"EVT_FORK": RecordFork, "EVT_EXEC": RecordExec,
		"EVT_TASK_PROC": RecordProcess, "EVT_TASK_THREAD": RecordThread, "EVT_MAX": maxRecord,
	}, values)
}

func TestProbesMatchObject(t *testing.T) {
	spec := loadObject(t)

	assert.Len(t, spec.Programs, len(probes), "a program is missing from the probes table")
	seen := make(map[uint32]string)
	for _, p := range probes {
		assert.Contains(t, spec.Programs, p.program)
		assert.Equal(t, p.kind == syscallProbe, len(p.syscalls) > 0, p.program)
		for _, nr := range p.syscalls {
			assert.Empty(t, seen[nr], "syscall %d is served twice", nr)
			assert.Less(t, nr, uint32(maxSyscall))
			seen[nr] = p.program
		}
	}
	assert.Equal(t, uint32(maxSyscall), spec.Maps[syscallTableMap].MaxEntries)
}

// Loading only what is needed keeps the overhead of unused telemetry away from
// the monitored workload.
func TestSelectProbes(t *testing.T) {
	find := func(probes []probe, program string) *probe {
		for i := range probes {
			if probes[i].program == program {
				return &probes[i]
			}
		}
		return nil
	}

	selected := selectProbes([]uint32{unix.SYS_OPENAT, unix.SYS_TKILL})
	assert.NotNil(t, find(selected, dispatcherProgram))
	assert.NotNil(t, find(selected, iteratorProgram))
	assert.NotNil(t, find(selected, "sched_process_fork"))
	assert.NotNil(t, find(selected, "sys_openat"))
	assert.Nil(t, find(selected, "sys_mmap"))
	require.NotNil(t, find(selected, "sys_kill"))
	assert.Equal(t, []uint32{unix.SYS_TKILL}, find(selected, "sys_kill").syscalls)
	// the table itself must stay intact
	assert.Equal(t, []uint32{unix.SYS_KILL, unix.SYS_TKILL}, find(probes, "sys_kill").syscalls)

	spec, err := loadSpec(selected)
	require.NoError(t, err)
	assert.Len(t, spec.Programs, len(selected))
	assert.NotContains(t, spec.Programs, "sys_mmap")
	assert.Equal(t, uint32(1+ebpf.MustPossibleCPU()*arenasPerCPU), spec.Maps[arenasMap].MaxEntries)
}

func rawRecord(pid uint32, params int) []byte {
	b := make([]byte, headerSize+taskSize+params)
	b[16], b[17] = byte(pid), byte(pid>>8)
	b[36], b[37] = byte(len(b)), byte(len(b)>>8)
	return b
}

func TestReadRecords(t *testing.T) {
	var stream []byte
	for i := range uint32(300) {
		stream = append(stream, rawRecord(i, int(i)*7)...)
	}

	readers := map[string]io.Reader{
		"whole":     bytes.NewReader(stream),
		"halves":    iotest.HalfReader(bytes.NewReader(stream)),
		"one byte":  iotest.OneByteReader(bytes.NewReader(stream)),
		"early eof": iotest.DataErrReader(bytes.NewReader(stream)),
	}
	for name, r := range readers {
		t.Run(name, func(t *testing.T) {
			var next uint32
			require.NoError(t, readRecords(r, func(rec *EventRecord) error {
				assert.Equal(t, next, rec.Header.PID)
				next++
				return nil
			}))
			assert.Equal(t, uint32(300), next)
		})
	}

	t.Run("callback error", func(t *testing.T) {
		boom := errors.New("boom")
		require.ErrorIs(t, readRecords(bytes.NewReader(stream), func(*EventRecord) error { return boom }), boom)
	})
	t.Run("trailing bytes", func(t *testing.T) {
		err := readRecords(bytes.NewReader(stream[:len(stream)-1]), func(*EventRecord) error { return nil })
		require.ErrorIs(t, err, ErrShortRecord)
	})
	t.Run("malformed length", func(t *testing.T) {
		b := rawRecord(1, 0)
		b[36] = 1
		require.Error(t, readRecords(bytes.NewReader(b), func(*EventRecord) error { return nil }))
	})
}

func TestManagerNotStarted(t *testing.T) {
	m := NewManager(ManagerOptions{})
	require.ErrorIs(t, m.Open(), ErrNotStarted)
	require.ErrorIs(t, m.Snapshot(nil), ErrNotStarted)
	_, err := m.Stats()
	require.ErrorIs(t, err, ErrNotStarted)
	require.ErrorContains(t, m.Start(nil), "RecordHandler")
	m.Process()
	require.NoError(t, m.Stop())
}

func TestClock(t *testing.T) {
	c := NewClock()
	var ts unix.Timespec
	require.NoError(t, unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts))
	assert.WithinDuration(t, time.Now(), c.Time(uint64(ts.Nano())), time.Second)
	assert.True(t, c.Time(0).IsZero())
}
