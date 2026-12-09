//go:build linux && integration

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

package ebpf

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/filter"
	sysebpf "github.com/rabbitstack/fibratus/pkg/sys/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// capture is a running manager delivering copies of the records on a channel.
type capture struct {
	manager *Manager
	records chan sysebpf.EventRecord
	errs    chan error
	done    chan struct{}
}

func startCapture(t *testing.T, plan *filter.ApproverPlan, types ...event.Type) *capture {
	t.Helper()
	c := &capture{
		records: make(chan sysebpf.EventRecord, 1<<16),
		errs:    make(chan error, 64),
		done:    make(chan struct{}),
	}
	c.manager = NewManager(RingBufferOptions{
		ErrChan: c.errs,
		RecordHandler: func(rec *sysebpf.EventRecord) error {
			select {
			case c.records <- *rec:
			default:
			}
			return nil
		},
	})
	require.NoError(t, c.manager.Start(types))
	require.NoError(t, c.manager.SetApprovers(plan))
	go func() {
		defer close(c.done)
		c.manager.Process()
	}()
	t.Cleanup(func() { assert.NoError(t, c.manager.Stop()) })
	require.NoError(t, c.manager.Open())
	return c
}

func (c *capture) stats(t *testing.T) Stats {
	t.Helper()
	stats, err := c.manager.Stats()
	require.NoError(t, err)
	return stats
}

// await returns the first record satisfying the predicate.
func (c *capture) await(t *testing.T, what string, match func(sysebpf.EventRecord) bool) sysebpf.EventRecord {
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

// Every snapshot record has to be delivered before the completion marker.
func TestCaptureStateReportsCompletion(t *testing.T) {
	c := startCapture(t, nil, event.Execve, event.Exit, event.Clone)
	require.NoError(t, c.manager.CaptureState())

	var sawSelf bool
	c.await(t, "state capture completion", func(rec sysebpf.EventRecord) bool {
		if rec.Type == sysebpf.RecordSnapshot && rec.ProcessID() == uint32(os.Getpid()) {
			sawSelf = true
		}
		return rec.Type == sysebpf.RecordStateCaptured
	})
	assert.True(t, sawSelf, "the test process is missing from the snapshot")
}

func TestLiveProcessRecords(t *testing.T) {
	c := startCapture(t, nil, event.Execve, event.Exit, event.Clone)

	cmd := exec.Command("true")
	require.NoError(t, cmd.Run())
	pid := uint32(cmd.Process.Pid)

	is := func(typ event.Type) func(sysebpf.EventRecord) bool {
		return func(rec sysebpf.EventRecord) bool { return rec.Type == uint32(typ) && rec.ProcessID() == pid }
	}
	clone := c.await(t, "clone", is(event.Clone))
	execve := c.await(t, "execve", is(event.Execve))
	exit := c.await(t, "exit", is(event.Exit))

	assert.Equal(t, cmd.Path, execve.Filename())
	assert.NotZero(t, clone.StartBootTime)
	assert.Equal(t, clone.StartBootTime, execve.StartBootTime)
	assert.Equal(t, clone.StartBootTime, exit.StartBootTime)
	assert.LessOrEqual(t, clone.TimestampNs, execve.TimestampNs)
	assert.LessOrEqual(t, execve.TimestampNs, exit.TimestampNs)
}

// Close has to hand over the records still sitting in the ring buffer.
func TestCloseDrainsRingBuffer(t *testing.T) {
	c := startCapture(t, nil, event.Execve, event.Exit, event.Clone)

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
		sawExit = sawExit || (rec.Type == uint32(event.Exit) && rec.ProcessID() == uint32(cmd.Process.Pid))
	}
	assert.True(t, sawExit)
	require.NoError(t, c.manager.Close())
}

// TestPrerequisitesAreMet asserts the host satisfies the runtime contract
// instead of skipping when it does not. A runner that silently loses runtime
// BTF, or drops below the kernel floor, would otherwise report a green suite
// that never loaded a program. It runs the same gate Open does, so the arch
// check is covered too.
func TestPrerequisitesAreMet(t *testing.T) {
	report, err := checkRuntimeSupport()
	if report != nil {
		t.Logf("kernel=%s (ok=%v, floor=%s) btf=%s (ok=%v) ringbuf=%v ringbuf_helper=%v tracing=%v iter=%v",
			report.KernelRelease, report.KernelOK, MinKernelVersion,
			report.BTFPath, report.BTFOK,
			report.RingbufOK, report.RingbufHelper, report.TracingOK, report.IterOK)
	}
	require.NoError(t, err, "host does not meet the Linux eBPF runtime contract")
	require.NotNil(t, report)
	require.True(t, report.KernelOK)
	require.True(t, report.BTFOK)
	require.True(t, report.RingbufOK)
	require.True(t, report.TracingOK)
	require.True(t, report.IterOK)
}
