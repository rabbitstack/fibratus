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
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func imageRecord(typ uint32, prefix ...any) ebpftest.Record {
	return ebpftest.Record{
		Header: ebpf.Header{Type: typ, PID: 10, TID: 10, Timestamp: 99},
		Task:   ebpf.Task{PPID: 1, UID: 1000, GID: 1001, StartBootTime: uint64(time.Second)},
		Comm:   "ls",
		Params: append(prefix, ebpftest.Image("/bin/ls", "/root", []string{"ls", "-l", "a b"},
			[]string{"HOME=/root", "EMPTY=", "bogus", "HOME=/evil", "A=b=c"})...),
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
		"exec":     {imageRecord(ebpf.RecordExec), 99},
		"fork":     {imageRecord(ebpf.RecordFork, uint64(17), uint32(56)), 0},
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
				StartBootTime: uint64(time.Second),
				StartTime:     clock.Time(uint64(time.Second)),
				ExecBootTime:  tt.exec,
				Threads:       map[uint32]pstypes.Thread{},
			}, proc)
		})
	}
}

func TestMapperRejectsOtherRecords(t *testing.T) {
	m := NewMapper(ebpf.NewClock())

	thread := imageRecord(ebpf.RecordFork, uint64(17), uint32(56))
	thread.Header.TID++
	_, err := m.Proc(thread.Decode(t))
	require.ErrorContains(t, err, "thread")

	_, err = m.Proc(imageRecord(unix.SYS_OPENAT).Decode(t))
	require.ErrorContains(t, err, "no process image")

	short := imageRecord(ebpf.RecordExec)
	short.Params = short.Params[:3]
	_, err = m.Proc(short.Decode(t))
	require.ErrorIs(t, err, ebpf.ErrShortParams)
}

func TestMapperThread(t *testing.T) {
	rec := ebpftest.Record{Header: ebpf.Header{Type: ebpf.RecordThread, PID: 10, TID: 11}}
	assert.Equal(t, pstypes.Thread{Pid: 10, Tid: 11}, NewMapper(ebpf.NewClock()).Thread(rec.Decode(t)))
}

func BenchmarkMapperProc(b *testing.B) {
	m := NewMapper(ebpf.NewClock())
	rec := imageRecord(ebpf.RecordExec).Decode(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := m.Proc(rec); err != nil {
			b.Fatal(err)
		}
	}
}
