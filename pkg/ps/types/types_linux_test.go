//go:build linux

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

package types

import (
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPSUUID(t *testing.T) {
	process := &PS{PID: 42, StartBootTime: 100}
	reusedPID := &PS{PID: 42, StartBootTime: 200}

	require.Equal(t, process.UUID(), process.UUID())
	require.NotEqual(t, process.UUID(), reusedPID.UUID())
}

// A daemon can keep forking and exiting forever. The nearest ancestors are the ones
// to keep, and the states that others hold on to must stay as they are.
func TestSetParentBoundsAncestors(t *testing.T) {
	ancestorsOf := func(ps *PS) []uint32 {
		var pids []uint32
		Walk(func(ps *PS) { pids = append(pids, ps.PID) }, ps)
		return pids
	}

	var (
		procs []*PS
		want  [][]uint32
		prev  *PS
	)
	for pid := range uint32(maxAncestors * 5) {
		ps := &PS{PID: pid}
		ps.SetParent(prev)
		ancestors := ancestorsOf(ps)

		require.LessOrEqual(t, len(ancestors), maxAncestors)
		require.GreaterOrEqual(t, len(ancestors), min(int(pid), maxAncestors/2))
		for i, ancestor := range ancestors {
			require.Equal(t, pid-uint32(i)-1, ancestor)
		}
		procs, want, prev = append(procs, ps), append(want, ancestors), ps
	}
	for i, ps := range procs {
		require.Equal(t, want[i], ancestorsOf(ps), "process %d was altered", i)
	}

	prev.SetParent(nil)
	assert.Empty(t, prev.Ancestors())
	child := &PS{}
	child.SetParent(prev)
	assert.Len(t, child.Ancestors(), 1)
}

func TestThreads(t *testing.T) {
	threads := NewThreads(2, 3)
	threads.Add(3)
	assert.Equal(t, 2, threads.Len())
	assert.True(t, threads.Contains(2))

	threads.Remove(2)
	threads.Remove(9)
	assert.Equal(t, 1, threads.Len())
	assert.False(t, threads.Contains(2))

	for tid := range uint32(maxThreads + 10) {
		threads.Add(tid)
	}
	assert.Equal(t, maxThreads, threads.Len())
}

func TestAssignThreads(t *testing.T) {
	threads := NewThreads(1, 2)
	threads.Assign(NewThreads(3))
	assert.Equal(t, 1, threads.Len())
	assert.True(t, threads.Contains(3))
	threads.Assign(NewThreads())
	threads.Add(4)
	assert.Equal(t, 1, threads.Len())
}

func TestNilThreads(t *testing.T) {
	var threads *Threads
	threads.Add(1)
	threads.Remove(1)
	assert.False(t, threads.Contains(1))
	assert.Zero(t, threads.Len())
}

func TestThreadsConcurrency(t *testing.T) {
	threads := NewThreads()
	var wg sync.WaitGroup
	for i := range uint32(4) {
		wg.Go(func() {
			for tid := i * 1000; tid < (i+1)*1000; tid++ {
				threads.Add(tid)
				_ = threads.Len()
				if tid%2 == 0 {
					threads.Remove(tid)
				}
				_ = threads.Contains(tid)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, 2000, threads.Len())
}
