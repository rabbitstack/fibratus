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

func TestScanRejectsMalformedRecord(t *testing.T) {
	rec := scanRecord(ebpf.RecordProcess, 10, 10, uint64(time.Second)).Decode(t)
	rec.Header.TaskInfo = rec.Header.Len
	require.ErrorIs(t, NewScan(NewMapper(ebpf.NewClock())).Add(rec), event.ErrShortBuffer)
}
