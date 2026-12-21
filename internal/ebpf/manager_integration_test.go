//go:build linux && integration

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
	"os/exec"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// record is a copy of a raw record that outlives the handler.
type record struct {
	EventRecord
	comm string
}

// capture is a running manager delivering copies of the records on a channel.
type capture struct {
	manager *Manager
	records chan record
	errs    chan error
	done    chan struct{}
}

func startCapture(t *testing.T, syscalls ...uint32) *capture {
	t.Helper()
	c := &capture{
		records: make(chan record, 1<<16),
		errs:    make(chan error, 64),
		done:    make(chan struct{}),
	}
	c.manager = NewManager(ManagerOptions{
		ErrChan: c.errs,
		RecordHandler: func(rec *EventRecord) error {
			r := record{EventRecord: *rec, comm: rec.Task.Comm()}
			r.params = slices.Clone(rec.params)
			select {
			case c.records <- r:
			default:
			}
			return nil
		},
	})
	require.NoError(t, c.manager.Start(syscalls))
	go func() {
		defer close(c.done)
		c.manager.Process()
	}()
	t.Cleanup(func() { assert.NoError(t, c.manager.Stop()) })
	require.NoError(t, c.manager.Open())
	return c
}

// await returns the first record satisfying the predicate.
func (c *capture) await(t *testing.T, what string, match func(record) bool) record {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case rec := <-c.records:
			if match(rec) {
				return rec
			}
		case err := <-c.errs:
			t.Fatalf("event manager error: %v", err)
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// TestPrerequisitesAreMet asserts the host satisfies the runtime contract
// instead of skipping when it does not. A runner that silently loses a feature
// would otherwise report a green suite that never loaded a program.
func TestPrerequisitesAreMet(t *testing.T) {
	t.Logf("kernel=%s", kernelRelease())
	require.NoError(t, checkFeatures())
}

func TestSnapshotDescribesProcesses(t *testing.T) {
	c := startCapture(t)

	for range 3 {
		var self *Image
		threads := 0
		require.NoError(t, c.manager.Snapshot(func(rec *EventRecord) error {
			if rec.Header.PID != uint32(os.Getpid()) {
				return nil
			}
			if rec.Header.Type == RecordThread {
				threads++
				return nil
			}
			assert.Equal(t, RecordProcess, rec.Header.Type)
			assert.Equal(t, uint32(os.Getppid()), rec.Task.PPID)
			cur := rec.Params()
			img := cur.Image()
			self = &img
			return cur.Err()
		}))
		require.NotNil(t, self, "the test process is missing from the snapshot")
		assert.Positive(t, threads)
		assert.Equal(t, os.Args, self.Args)
		assert.Equal(t, os.Environ(), self.Envs)
		wd, err := os.Getwd()
		require.NoError(t, err)
		assert.Equal(t, wd, self.Cwd)
		exe, err := os.Executable()
		require.NoError(t, err)
		assert.Equal(t, exe, self.Exe)
	}
}

func TestLiveProcessRecords(t *testing.T) {
	c := startCapture(t)

	cmd := exec.Command("true", "arg")
	require.NoError(t, cmd.Run())
	pid := uint32(cmd.Process.Pid)

	is := func(typ uint32) func(record) bool {
		return func(rec record) bool { return rec.Header.Type == typ && rec.Header.PID == pid }
	}
	fork := c.await(t, "fork", is(RecordFork))
	execve := c.await(t, "exec", is(RecordExec))
	exit := c.await(t, "exit", is(RecordProcessExit))

	cur := execve.Params()
	img := cur.Image()
	require.NoError(t, cur.Err())
	assert.Equal(t, []string{"true", "arg"}, img.Args)
	assert.Equal(t, "true", execve.comm)
	assert.NotZero(t, fork.Task.StartBootTime)
	assert.Equal(t, fork.Task.StartBootTime, execve.Task.StartBootTime)
	assert.Equal(t, fork.Task.StartBootTime, exit.Task.StartBootTime)
	assert.LessOrEqual(t, fork.Header.Timestamp, execve.Header.Timestamp)
	assert.LessOrEqual(t, execve.Header.Timestamp, exit.Header.Timestamp)
}

func TestOnlyRequestedSyscallsAreInstrumented(t *testing.T) {
	c := startCapture(t, unix.SYS_KILL)

	f, err := os.Open("/etc/hostname")
	if err == nil {
		f.Close()
	}
	require.NoError(t, unix.Kill(os.Getpid(), 0))

	c.await(t, "kill", func(rec record) bool {
		assert.NotEqual(t, uint32(unix.SYS_OPENAT), rec.Header.Type)
		return rec.Header.Type == unix.SYS_KILL && rec.Header.PID == uint32(os.Getpid())
	})
	stats, err := c.manager.Stats()
	require.NoError(t, err)
	assert.Positive(t, stats.Events)
	assert.Zero(t, stats.Drops())
}

// Close has to hand over the records still sitting in the ring buffer.
func TestCloseDrainsRingBuffer(t *testing.T) {
	c := startCapture(t)

	cmd := exec.Command("true")
	require.NoError(t, cmd.Run())
	require.NoError(t, c.manager.Close())

	select {
	case <-c.done:
	default:
		t.Fatal("Process is still running after Close")
	}
	var sawExit bool
	for len(c.records) > 0 {
		rec := <-c.records
		sawExit = sawExit || (rec.Header.Type == RecordProcessExit && rec.Header.PID == uint32(cmd.Process.Pid))
	}
	assert.True(t, sawExit)
	require.NoError(t, c.manager.Close())
}
