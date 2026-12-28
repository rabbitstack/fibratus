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
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/ebpftest"
	"github.com/rabbitstack/fibratus/pkg/event"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func scanRecord(typ uint16, pid, tid uint32, start uint64) ebpftest.Record {
	rec := taskRecord(typ)
	rec.Header.PID, rec.Header.TID = pid, tid
	rec.Task.StartBootTime = start
	if typ == ebpf.RecordThread {
		rec.TaskInfo = nil
	}
	return rec
}

// layout lists the mapped files and the pages they take up.
func layout(mmaps []pstypes.Mmap) string {
	var files []string
	for _, m := range mmaps {
		first, end := region(m)
		files = append(files, fmt.Sprintf("%s:%d-%d", m.File, first/4096, end/4096-1))
	}
	return strings.Join(files, " ")
}

func TestScan(t *testing.T) {
	scan := NewScan(NewMapper(ebpf.NewClock()))
	for _, rec := range []ebpftest.Record{
		scanRecord(ebpf.RecordThread, 10, 9, 5),    // visited ahead of its process
		scanRecord(ebpf.RecordThread, 10, 8, 4),    // of an older process that had the same identifier
		scanRecord(ebpf.RecordProcess, 10, 10, 5),  //
		scanRecord(ebpf.RecordThread, 10, 11, 5),   //
		scanRecord(ebpf.RecordProcess, 20, 21, 6),  // the main thread has exited
		scanRecord(ebpf.RecordProcess, 20, 22, 6),  //
		scanRecord(ebpf.RecordThread, 30, 31, 7),   // the process is gone by the time it is visited
		scanRecord(ebpf.RecordProcess, 40, 40, 40), //
	} {
		require.NoError(t, scan.Add(rec.Decode(t)))
	}

	require.Len(t, scan.procs, 3)
	assert.Equal(t, "/bin/ls", scan.procs[10].Exe)
	assert.Equal(t, 2, scan.procs[10].Threads.Len())
	for _, tid := range []uint32{9, 11} {
		thread, ok := scan.procs[10].Threads.Get(tid)
		assert.True(t, ok)
		assert.Equal(t, sampleCredentials, thread.Credentials)
	}
	assert.Equal(t, "/bin/ls", scan.procs[20].Exe)
	assert.Equal(t, 2, scan.procs[20].Threads.Len())
	assert.Zero(t, scan.procs[40].Threads.Len())
}

func TestScanMmaps(t *testing.T) {
	scan := NewScan(NewMapper(ebpf.NewClock()))
	for pid, start := range map[uint32]uint64{10: 5, 20: 6, 30: 7} {
		rec := scanRecord(ebpf.RecordProcess, pid, pid, start)
		rec.Task.ExecID = 1
		require.NoError(t, scan.Add(rec.Decode(t)))
	}
	executed := mappingRecord(10, 10, 5, 7, 7, "of the next program")
	executed.Task.ExecID++
	for _, rec := range []ebpftest.Record{
		mappingRecord(10, 10, 5, 1, 2, "app"),
		mappingRecord(10, 10, 5, 4, 4, "a"),
		// the main thread has exited, and the memory changes between the visits of the others
		mappingRecord(20, 21, 6, 1, 2, "app"),
		mappingRecord(20, 21, 6, 4, 4, "a"),
		mappingRecord(20, 22, 6, 1, 2, "app"),
		mappingRecord(20, 22, 6, 4, 5, "b"),
		mappingRecord(10, 10, 4, 6, 6, "of an older process"),
		mappingRecord(40, 40, 8, 6, 6, "of an unknown process"),
		executed,
	} {
		require.NoError(t, scan.AddMmap(rec.Decode(t)))
	}
	assert.Equal(t, "app:1-2 a:4-4", layout(scan.procs[10].Mmaps))
	assert.Equal(t, "app:1-2 b:4-5", layout(scan.procs[20].Mmaps))
	assert.Nil(t, scan.procs[30].Mmaps)
}

func TestScanRejectsMalformedRecord(t *testing.T) {
	scan := NewScan(NewMapper(ebpf.NewClock()))
	rec := scanRecord(ebpf.RecordProcess, 10, 10, uint64(time.Second))
	malformed := rec.Decode(t)
	malformed.Header.TaskInfo = malformed.Header.Len
	require.ErrorIs(t, scan.Add(malformed), event.ErrShortBuffer)

	require.NoError(t, scan.Add(rec.Decode(t)))
	mapping := mappingRecord(10, 10, uint64(time.Second), 1, 1, "app")
	mapping.Task, mapping.Params = rec.Task, mapping.Params[:3]
	require.ErrorIs(t, scan.AddMmap(mapping.Decode(t)), event.ErrShortBuffer)
}
