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

package probes

import (
	"bytes"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/bytecode"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// record is what the tests need to know about a raw record.
type record struct {
	ebpf.Header
	start uint64
	comm  string
	args  []string
}

// capture runs the programs and delivers what they report on a channel.
type capture struct {
	manager *ebpf.Manager
	records chan record
	errs    chan error
}

func startCapture(t *testing.T, syscalls ...uint32) *capture {
	t.Helper()
	c := &capture{records: make(chan record, 1<<16), errs: make(chan error, 64)}
	c.manager = &ebpf.Manager{
		Probes: All(),
		RingBuffers: []*ebpf.RingBuffer{{
			Name: EventsRingBuffer,
			RingBufferOptions: ebpf.RingBufferOptions{
				RecordHandler: func(rec *ebpf.EventRecord) error {
					r := record{Header: rec.Header, start: rec.Task.StartBootTime, comm: rec.Task.Comm()}
					if rec.Header.Type == ebpf.RecordExec {
						cur := rec.Params()
						r.args = cur.Image().Args
					}
					c.records <- r
					return nil
				},
				ErrChan: c.errs,
			},
		}},
	}
	editors, err := MapSpecEditors()
	require.NoError(t, err)
	require.NoError(t, c.manager.Init(bytes.NewReader(bytecode.Probe), ebpf.Options{
		ActivatedProbes: Selectors(syscalls),
		MapSpecEditors:  editors,
	}))
	t.Cleanup(func() { assert.NoError(t, c.manager.Close()) })
	require.NoError(t, c.manager.Start())
	return c
}

// await returns the first record that satisfies the predicate.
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
			t.Fatalf("reading records: %v", err)
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

func TestTaskIterator(t *testing.T) {
	c := startCapture(t)

	// every run has to start over
	for range 3 {
		var self *ebpf.Image
		var header ebpf.Header
		threads := 0
		require.NoError(t, c.manager.RunIterator(TaskIterator, func(rec *ebpf.EventRecord) error {
			switch rec.Header.Type {
			case ebpf.RecordProcess:
				cur := rec.Params()
				if img := cur.Image(); assert.NoError(t, cur.Err()) && assert.ObjectsAreEqual(os.Args, img.Args) {
					self, header = &img, rec.Header
				}
			case ebpf.RecordThread:
				if self != nil && rec.Header.PID == header.PID {
					threads++
				}
			}
			return nil
		}))
		require.NotNil(t, self, "the test process is missing")
		assert.Equal(t, header.PID, header.TID)
		assert.Positive(t, threads)
		assert.Equal(t, os.Environ(), self.Envs)
		wd, err := os.Getwd()
		require.NoError(t, err)
		assert.Equal(t, wd, self.Cwd)
		exe, err := os.Executable()
		require.NoError(t, err)
		assert.Equal(t, exe, self.Exe)
	}
}

func TestProcessLifecycle(t *testing.T) {
	c := startCapture(t)

	marker := strconv.FormatInt(time.Now().UnixNano(), 10)
	require.NoError(t, exec.Command("true", marker).Run())

	// The process is recognised by its arguments, since the identifiers in the
	// records belong to the initial namespace. Its fork has gone by at this
	// point, hence the records are kept.
	var seen []record
	execve := c.await(t, "exec", func(rec record) bool {
		seen = append(seen, rec)
		return rec.Type == ebpf.RecordExec && len(rec.args) == 2 && rec.args[1] == marker
	})
	exit := c.await(t, "exit", func(rec record) bool {
		return rec.Type == ebpf.RecordProcessExit && rec.PID == execve.PID
	})
	var fork record
	for _, rec := range seen {
		if rec.Type == ebpf.RecordFork && rec.PID == execve.PID && rec.TID == execve.PID {
			fork = rec
		}
	}

	assert.Equal(t, "true", execve.comm)
	assert.NotZero(t, execve.start)
	assert.Equal(t, execve.start, fork.start)
	assert.Equal(t, execve.start, exit.start)
	assert.LessOrEqual(t, fork.Timestamp, execve.Timestamp)
	assert.LessOrEqual(t, execve.Timestamp, exit.Timestamp)
}

func TestOnlySelectedSyscallsAreObserved(t *testing.T) {
	c := startCapture(t, unix.SYS_KILL)

	open := func() {
		f, err := os.Open(os.DevNull)
		require.NoError(t, err)
		require.NoError(t, f.Close())
	}
	kill := func() { require.NoError(t, unix.Kill(os.Getpid(), 0)) }
	expect := func(typ, other uint32) {
		rec := c.await(t, "syscall", func(rec record) bool {
			assert.NotEqual(t, other, rec.Type)
			return rec.Type == typ
		})
		assert.Equal(t, rec.Type, typ)
	}

	open()
	kill()
	expect(unix.SYS_KILL, unix.SYS_OPENAT)

	require.NoError(t, c.manager.UpdateActivatedProbes(Selectors([]uint32{unix.SYS_OPENAT})))
	kill()
	open()
	expect(unix.SYS_OPENAT, unix.SYS_KILL)

	stats, err := c.manager.Stats()
	require.NoError(t, err)
	assert.Positive(t, stats.Events)
	assert.Zero(t, stats.Drops())
}

// Close has to hand over the records that are still in the ring buffer.
func TestCloseDrainsRingBuffer(t *testing.T) {
	c := startCapture(t)

	marker := strconv.FormatInt(time.Now().UnixNano(), 10)
	require.NoError(t, exec.Command("true", marker).Run())
	require.NoError(t, c.manager.Close())
	close(c.records)

	var pid uint32
	var exited bool
	for rec := range c.records {
		if len(rec.args) == 2 && rec.args[1] == marker {
			pid = rec.PID
		}
		exited = exited || (rec.Type == ebpf.RecordProcessExit && rec.PID == pid && pid != 0)
	}
	assert.True(t, exited)
	require.NoError(t, c.manager.Close())
}
