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

package ps

import (
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/ebpftest"
	"github.com/rabbitstack/fibratus/pkg/event"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func imageRecord(typ uint16, pars ...any) ebpftest.Record {
	return ebpftest.Record{
		Header: ebpf.Header{Type: typ, PID: 10, TID: 10, PPID: 1, Timestamp: 99},
		Task:   ebpf.Task{UID: 1000, GID: 1001, StartBootTime: uint64(time.Second)},
		Comm:   "ls",
		Params: pars,
		Image: &ebpftest.Image{
			Exe:          "/bin/ls",
			Args:         []string{"ls", "-l", "a b"},
			Cwd:          "/root",
			CapEffective: 1 << 21,
			SensorPID:    7,
			Envs:         []string{"HOME=/root", "EMPTY=", "bogus", "HOME=/evil", "A=b=c"},
		},
	}
}

func TestMapperProc(t *testing.T) {
	clock := ebpf.NewClock()
	m := NewMapper(clock)

	tests := map[string]struct {
		rec  ebpftest.Record
		exec uint64
	}{
		"snapshot": {imageRecord(ebpf.RecordProcess), 0},
		"exec":     {imageRecord(uint16(event.Execve)), 99},
		"fork":     {imageRecord(uint16(event.Clone), uint64(unix.SIGCHLD)), 0},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			proc, err := m.Proc(tt.rec.Decode(t))
			require.NoError(t, err)
			assert.Equal(t, &pstypes.PS{
				PID: 10, Ppid: 1, Name: "ls", Exe: "/bin/ls", Cwd: "/root", Cmdline: "ls -l a b",
				Args:          []string{"ls", "-l", "a b"},
				Envs:          map[string]string{"HOME": "/root", "EMPTY": "", "A": "b=c"},
				UID:           1000,
				GID:           1001,
				CapEffective:  1 << 21,
				SensorPID:     7,
				StartBootTime: uint64(time.Second),
				StartTime:     clock.Time(uint64(time.Second)),
				ExecBootTime:  tt.exec,
				Threads:       map[uint32]pstypes.Thread{},
			}, proc)
		})
	}
}

func TestMapperRejectsRecordsWithoutImage(t *testing.T) {
	m := NewMapper(ebpf.NewClock())

	thread := imageRecord(uint16(event.Clone), uint64(unix.CLONE_THREAD))
	thread.Image = nil
	_, err := m.Proc(thread.Decode(t))
	require.ErrorContains(t, err, "no image")

	short := thread.Decode(t)
	short.Header.Image = ebpf.ParamsOffset
	_, err = m.Proc(short)
	require.ErrorIs(t, err, event.ErrShortBuffer)

	short.Header.Image = short.Header.Len + 1
	_, err = m.Proc(short)
	require.ErrorIs(t, err, event.ErrShortBuffer)
}

func TestMapperThread(t *testing.T) {
	rec := ebpftest.Record{Header: ebpf.Header{Type: ebpf.RecordThread, PID: 10, TID: 11}}
	assert.Equal(t, pstypes.Thread{Pid: 10, Tid: 11}, NewMapper(ebpf.NewClock()).Thread(rec.Decode(t)))
}

func BenchmarkMapperProc(b *testing.B) {
	m := NewMapper(ebpf.NewClock())
	rec := imageRecord(uint16(event.Execve)).Decode(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := m.Proc(rec); err != nil {
			b.Fatal(err)
		}
	}
}
