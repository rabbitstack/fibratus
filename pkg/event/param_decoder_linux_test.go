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

package event

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/sys/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func sampleExecveRecord() *ebpf.EventRecord {
	r := &ebpf.EventRecord{
		Type: uint32(Execve), PID: 4242, TID: 4242, TGID: 4242, PPID: 1,
		UID: 1000, GID: 1000, SyscallID: 59, StartBootTime: 123456789, TimestampNs: 111,
	}
	copy(r.CommBuf[:], "bash")
	copy(r.FilenameBuf[:], "/bin/bash")
	return r
}

func parse(t *testing.T, r *ebpf.EventRecord) *Event {
	t.Helper()
	e := &Event{}
	require.NoError(t, e.Parse(r, NewParamDecoder()))
	return e
}

func parseExecve(t *testing.T) *Event { return parse(t, sampleExecveRecord()) }

func TestParseGolden(t *testing.T) {
	evt := parse(t, sampleExecveRecord())
	got := struct {
		Name   string            `json:"name"`
		PID    uint32            `json:"pid"`
		Tid    uint32            `json:"tid"`
		Seq    uint64            `json:"seq"`
		Params map[string]string `json:"params"`
	}{Name: evt.Name(), PID: evt.PID, Tid: evt.Tid, Seq: 7, Params: map[string]string{}}
	for _, par := range evt.Params.WithoutNulls() {
		got.Params[par.Name()] = evt.GetParamAsString(par.Name())
	}
	buf, err := json.MarshalIndent(got, "", "  ")
	require.NoError(t, err)
	want, err := os.ReadFile(filepath.Join("_fixtures", "execve.json"))
	require.NoError(t, err)
	assert.JSONEq(t, string(want), string(buf))
}

func TestParseRejectsInternalAndUnknownRecords(t *testing.T) {
	for _, typ := range []uint32{ebpf.RecordSnapshot, ebpf.RecordThreadExit, ebpf.RecordStateCaptured, uint32(MaxEvent), 1<<16 + uint32(Execve)} {
		e := &Event{}
		assert.Errorf(t, e.Parse(&ebpf.EventRecord{Type: typ}, NewParamDecoder()), "type %d", typ)
	}
}

// The kernel stamps records with the monotonic clock, which must be rebased
// onto the wall clock.
func TestParseTimestampIsWallClock(t *testing.T) {
	var ts unix.Timespec
	require.NoError(t, unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts))
	r := sampleExecveRecord()
	r.TimestampNs = uint64(ts.Nano())
	assert.WithinDuration(t, time.Now(), parse(t, r).Timestamp, time.Second)
}

func TestStartTime(t *testing.T) {
	d := NewParamDecoder()
	var ts unix.Timespec
	require.NoError(t, unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts))
	assert.WithinDuration(t, time.Now(), d.StartTime(uint64(ts.Nano())), time.Second)
	assert.True(t, d.StartTime(0).IsZero())
	assert.True(t, d.Timestamp(0).IsZero())
}

func TestParseReusedEventDoesNotLeakParams(t *testing.T) {
	e := parse(t, sampleExecveRecord())
	e.Reset()
	require.NoError(t, e.Parse(&ebpf.EventRecord{Type: uint32(Prctl), PID: 3, TID: 3, Arg0: 15}, NewParamDecoder()))
	assert.False(t, e.Params.Contains(params.Exe))
	assert.Equal(t, GetTypeInfo(Prctl).ParamCount(), e.Params.Size())
}

func TestParseCloneThreadSemantics(t *testing.T) {
	thread := parse(t, &ebpf.EventRecord{Type: uint32(Clone), PID: 99, TID: 100, Flags: unix.CLONE_THREAD, Retval: 99})
	assert.True(t, thread.IsCreateThread())

	proc := parse(t, &ebpf.EventRecord{Type: uint32(Clone), PID: 99, TID: 99, Retval: 99})
	assert.True(t, proc.IsCreateProcess())

	// kernel-created threads carry no clone flags
	worker := parse(t, &ebpf.EventRecord{Type: uint32(Clone), PID: 99, TID: 101, Retval: 99})
	assert.True(t, worker.IsCreateThread())
	assert.False(t, worker.IsCreateProcess())

	// a failed clone is reported by the calling thread
	failed := parse(t, &ebpf.EventRecord{Type: uint32(Clone), PID: 99, TID: 101, Retval: -11})
	assert.True(t, failed.IsCreateProcess())
}

func TestParseNegativeRetval(t *testing.T) {
	evt := parse(t, &ebpf.EventRecord{Type: uint32(Openat), PID: 1, TID: 1, Retval: -2})
	assert.Equal(t, "-2", evt.GetParamAsString(params.Retval))
	assert.False(t, evt.Params.Contains(params.FD))
}

// The first argument of kill is a pid_t whose sign selects the scope of the
// signal, so it must survive the conversion to an event parameter.
func TestParseSignedTargets(t *testing.T) {
	tests := []struct {
		name string
		rec  ebpf.EventRecord
		want int64
	}{
		{"kill process", ebpf.EventRecord{Type: uint32(Kill), Arg0: 4242}, 4242},
		{"kill every process", ebpf.EventRecord{Type: uint32(Kill), Arg0: uint64(^uint32(0))}, -1},
		{"kill process group", ebpf.EventRecord{Type: uint32(Kill), Arg0: uint64(uint32(0xFFFFEF6E))}, -4242},
		{"ptrace", ebpf.EventRecord{Type: uint32(Ptrace), Arg0: 16, Arg1: 4242}, 4242},
		{"process_vm_readv", ebpf.EventRecord{Type: uint32(ProcessVMRead), Arg0: 4242}, 4242},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			evt := parse(t, &tt.rec)
			assert.Equal(t, tt.want, evt.Params.GetInt64ByName(params.TargetProcessID))
		})
	}
}

func TestParseAnonymousMmapDescriptor(t *testing.T) {
	evt := parse(t, &ebpf.EventRecord{Type: uint32(Mmap), Arg3: uint64(uint32(0xFFFFFFFF))})
	assert.Equal(t, int64(-1), evt.Params.GetInt64ByName(params.FD))
}

// Every parameter produced by the decoder has to be declared by the event
// schema, otherwise it is appended dynamically and defeats the preallocation.
func TestParseMatchesSchema(t *testing.T) {
	for _, typ := range AllTypes() {
		r := &ebpf.EventRecord{Type: uint32(typ)}
		r.AuxBuf[0] = unix.AF_INET
		evt := parse(t, r)
		assert.Equalf(t, GetTypeInfo(typ).ParamCount(), evt.Params.Size(), "%s appended parameters", typ)
	}
}

func TestParseSockaddr(t *testing.T) {
	inet := []byte{unix.AF_INET, 0, 0x00, 0x50, 10, 1, 2, 3}
	family, ip, port, path := parseSockaddr(inet)
	assert.Equal(t, uint16(unix.AF_INET), family)
	assert.Equal(t, "10.1.2.3", ip.String())
	assert.Equal(t, uint16(80), port)
	assert.Empty(t, path)

	inet6 := make([]byte, 28)
	inet6[0], inet6[3], inet6[23] = unix.AF_INET6, 53, 1
	_, ip, port, _ = parseSockaddr(inet6)
	assert.Equal(t, "::1", ip.String())
	assert.Equal(t, uint16(53), port)

	un := make([]byte, 256)
	un[0] = unix.AF_UNIX
	copy(un[2:], "/run/fibratus.sock")
	_, ip, _, path = parseSockaddr(un)
	assert.Nil(t, ip)
	assert.Equal(t, "/run/fibratus.sock", path)

	abstract := make([]byte, 256)
	abstract[0] = unix.AF_UNIX
	copy(abstract[3:], "fibratus")
	_, _, _, path = parseSockaddr(abstract)
	assert.Equal(t, "@fibratus", path)

	_, ip, _, path = parseSockaddr([]byte{1})
	assert.Nil(t, ip)
	assert.Empty(t, path)
}

func BenchmarkParse(b *testing.B) {
	r, d, e := sampleExecveRecord(), NewParamDecoder(), &Event{}
	b.ReportAllocs()
	for b.Loop() {
		e.Reset()
		_ = e.Parse(r, d)
	}
}
