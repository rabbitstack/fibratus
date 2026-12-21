//go:build linux && !integration

/*
 * Copyright 2026 by Mostafa Moradian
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

	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSnapshotterFindPut(t *testing.T) {
	s := NewSnapshotter()
	ps := &pstypes.PS{PID: 100, Name: "bash", StartBootTime: 1234}
	s.Put(ps)

	got, ok := s.Find(100)
	require.True(t, ok)
	assert.Equal(t, "bash", got.Name)
	assert.Equal(t, uint32(1), s.Size())

	require.NoError(t, s.AddProcess(&pstypes.PS{PID: 200, Name: "sh"}))
	assert.Equal(t, uint32(2), s.Size())

	require.NoError(t, s.RemoveProcess(100))
	_, ok = s.Find(100)
	assert.False(t, ok)
}

func TestSnapshotterAddRemoveThread(t *testing.T) {
	s := NewSnapshotter()
	s.Put(&pstypes.PS{PID: 100, Name: "bash", Threads: make(map[uint32]pstypes.Thread)})

	require.NoError(t, s.AddThread(pstypes.Thread{Pid: 100, Tid: 101}))
	ps, _ := s.Find(100)
	assert.Contains(t, ps.Threads, uint32(101))

	// threads of unknown processes are ignored
	require.NoError(t, s.AddThread(pstypes.Thread{Pid: 999, Tid: 1}))
	assert.Equal(t, uint32(1), s.Size())

	require.NoError(t, s.RemoveThread(100, 101))
	assert.NotContains(t, ps.Threads, uint32(101))
}

func TestSnapshotterAddRemoveMmap(t *testing.T) {
	s := NewSnapshotter()
	s.Put(&pstypes.PS{PID: 100, Name: "bash"})

	require.NoError(t, s.AddMmap(100, pstypes.Mmap{BaseAddress: 0x7000, Size: 4096}))
	ps, _ := s.Find(100)
	assert.Len(t, ps.Mmaps, 1)

	require.NoError(t, s.AddMmap(999, pstypes.Mmap{BaseAddress: 0x8000}))
	assert.Len(t, ps.Mmaps, 1)

	require.NoError(t, s.RemoveMmap(100, 0x7000))
	assert.Len(t, ps.Mmaps, 0)
}

func TestSnapshotterPurge(t *testing.T) {
	s := NewSnapshotter()
	for pid := range uint32(10) {
		s.Put(&pstypes.PS{PID: pid})
	}
	assert.Equal(t, 5, s.Purge(func(ps *pstypes.PS) bool { return ps.PID%2 == 0 }))
	assert.Equal(t, uint32(5), s.Size())
	_, ok := s.Find(4)
	assert.False(t, ok)
}

func TestSnapshotterIsBounded(t *testing.T) {
	s := NewSnapshotter()
	for pid := range uint32(maxProcesses + 1) {
		s.Put(&pstypes.PS{PID: pid})
	}
	assert.Equal(t, uint32(maxProcesses), s.Size())
	_, ok := s.Find(maxProcesses)
	assert.False(t, ok)

	// known processes can still be updated
	s.Put(&pstypes.PS{PID: 1, Name: "updated"})
	ps, _ := s.Find(1)
	assert.Equal(t, "updated", ps.Name)
}

// The state is replaced rather than mutated, so a copy must not share anything
// that is guarded by the lock of the original.
func TestCloneProcess(t *testing.T) {
	ps := &pstypes.PS{PID: 1, Name: "a", Cwd: "/", Threads: map[uint32]pstypes.Thread{2: {Tid: 2, Pid: 1}}, Mmaps: []pstypes.Mmap{{Size: 1}}}
	clone := ps.Clone()
	assert.Equal(t, ps, clone)

	clone.RemoveThread(2)
	clone.Mmaps[0].Size = 2
	assert.Len(t, ps.Threads, 1)
	assert.Equal(t, uint64(1), ps.Mmaps[0].Size)
}
