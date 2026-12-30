//go:build !integration

/*
 * Copyright 2026 by Mostafa Moradian
 * https://www.fibratus.io
 * All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 *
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

package probe

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

const (
	killPID        = 4242
	testStartNs    = uint64(1_234_500_000_000)
	testStartTicks = testStartNs / nsecPerTick
	killPidfd      = 7
)

// killRecorder captures what the killer attempted, so tests never signal a real process.
type killRecorder struct {
	opened   []uint32
	signaled []int
	signals  []unix.Signal
	closed   []int
}

func (r *killRecorder) killer(ticks func(pid uint32) (uint64, error)) *processKiller {
	return &processKiller{
		open: func(pid uint32) (int, error) {
			r.opened = append(r.opened, pid)
			return killPidfd, nil
		},
		readStartTicks: ticks,
		signal: func(fd int, sig unix.Signal) error {
			r.signaled = append(r.signaled, fd)
			r.signals = append(r.signals, sig)
			return nil
		},
		closeFD: func(fd int) error {
			r.closed = append(r.closed, fd)
			return nil
		},
	}
}

func constTicks(ticks uint64) func(uint32) (uint64, error) {
	return func(uint32) (uint64, error) { return ticks, nil }
}

func killEvent(pid uint32, startNs uint64) *event.Event {
	return &event.Event{
		Type: event.Execve,
		PID:  pid,
		PS: &pstypes.PS{
			PID:           pid,
			Name:          "malware",
			StartBootTime: startNs,
		},
		Params: event.ParamsOf(
			event.NewParam(params.ProcessID, params.PID, params.U32(pid)),
			event.NewParam(params.StartBootTime, params.Uint64, params.U64(startNs)),
		),
	}
}

func TestParseProcStatStartTicks(t *testing.T) {
	stat := []byte("1 (systemd) S 0 1 1 0 -1 4194560 123 0 0 0 1 1 0 0 20 0 1 0 12345 123456 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n")
	ticks, err := parseProcStatStartTicks(stat)
	require.NoError(t, err)
	assert.Equal(t, uint64(12345), ticks)

	// comm may contain spaces and parentheses
	spaced := []byte("4242 (my (odd) process) S 1 4242 4242 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 99 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n")
	ticks, err = parseProcStatStartTicks(spaced)
	require.NoError(t, err)
	assert.Equal(t, uint64(99), ticks)

	_, err = parseProcStatStartTicks([]byte("1 systemd S 0 1"))
	require.Error(t, err)
	_, err = parseProcStatStartTicks([]byte("1 (systemd) S 0"))
	require.Error(t, err)
}

func FuzzParseProcStatStartTicks(f *testing.F) {
	f.Add([]byte("1 (systemd) S 0 1 1 0 -1 4194560 123 0 0 0 1 1 0 0 20 0 1 0 12345 123456 1 0"))
	f.Add([]byte("4242 (a) b) S"))
	f.Fuzz(func(t *testing.T, stat []byte) {
		_, _ = parseProcStatStartTicks(stat)
	})
}

func TestReadProcStartTicks(t *testing.T) {
	ticks, err := readProcStartTicks(uint32(os.Getpid()))
	require.NoError(t, err)
	assert.Greater(t, ticks, uint64(0))

	_, err = readProcStartTicks(uint32(1 << 30))
	require.Error(t, err)
	assert.True(t, isGone(err))
}

func TestKillSignalsMatchingInstance(t *testing.T) {
	r := &killRecorder{}
	k := r.killer(constTicks(testStartTicks))

	failed, killed := k.Kill([]killContext{{pid: killPID, createdAt: testStartNs}})
	assert.Empty(t, failed)
	assert.Equal(t, []uint32{killPID}, killed)
	assert.Equal(t, []uint32{killPID}, r.opened)
	assert.Equal(t, []int{killPidfd}, r.signaled)
	assert.Equal(t, []unix.Signal{unix.SIGKILL}, r.signals)
	assert.Equal(t, []int{killPidfd}, r.closed)
}

func TestKillPinsProcessBeforeRevalidating(t *testing.T) {
	r := &killRecorder{}
	var openedBeforeRead bool
	k := r.killer(func(uint32) (uint64, error) {
		openedBeforeRead = len(r.opened) == 1
		return testStartTicks, nil
	})

	require.NoError(t, k.kill(killContext{pid: killPID, createdAt: testStartNs}))
	assert.True(t, openedBeforeRead, "pidfd must be open before the start time is compared")
}

func TestKillRefusesReusedPID(t *testing.T) {
	r := &killRecorder{}
	k := r.killer(constTicks(testStartTicks + 1))

	failed, killed := k.Kill([]killContext{{pid: killPID, createdAt: testStartNs}})
	assert.Equal(t, []uint32{killPID}, failed)
	assert.Empty(t, killed)
	assert.Empty(t, r.signaled)
	assert.Equal(t, []int{killPidfd}, r.closed)
}

func TestKillMissingProcessIsSuccess(t *testing.T) {
	r := &killRecorder{}
	k := r.killer(constTicks(testStartTicks))
	k.open = func(uint32) (int, error) { return 0, unix.ESRCH }

	require.NoError(t, k.kill(killContext{pid: killPID, createdAt: testStartNs}))
	assert.Empty(t, r.signaled)
}

func TestKillProcessExitingDuringRevalidationIsSuccess(t *testing.T) {
	r := &killRecorder{}
	k := r.killer(func(uint32) (uint64, error) { return 0, os.ErrNotExist })

	require.NoError(t, k.kill(killContext{pid: killPID, createdAt: testStartNs}))
	assert.Empty(t, r.signaled)
	assert.Equal(t, []int{killPidfd}, r.closed)
}

func TestKillESRCHOnSignalIsSuccess(t *testing.T) {
	r := &killRecorder{}
	k := r.killer(constTicks(testStartTicks))
	k.signal = func(int, unix.Signal) error { return unix.ESRCH }

	require.NoError(t, k.kill(killContext{pid: killPID, createdAt: testStartNs}))
}

func TestKillRefusesMissingStartTime(t *testing.T) {
	r := &killRecorder{}
	k := r.killer(constTicks(testStartTicks))

	err := k.kill(killContext{pid: killPID})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "missing process start time")
	assert.Empty(t, r.opened)
}

func TestKillReportsUnexpectedOpenError(t *testing.T) {
	r := &killRecorder{}
	k := r.killer(constTicks(testStartTicks))
	k.open = func(uint32) (int, error) { return 0, errors.New("boom") }

	err := k.kill(killContext{pid: killPID, createdAt: testStartNs})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "couldn't pin pid 4242")
}

func TestGetProcessesLinux(t *testing.T) {
	k := &processKiller{}

	noPS := killEvent(12, testStartNs)
	noPS.PS = nil
	noParam := killEvent(13, 0)
	noParam.Params.Remove(params.StartBootTime)
	noParam.PS.StartBootTime = 5

	// clone events carry the child identity, so the event pid designates the process
	clone := killEvent(14, testStartNs)
	clone.Type = event.Clone
	clone.Params.Append(params.CloneFlags, params.Uint64, params.U64(uint64(0)))
	require.True(t, clone.IsCreateProcess())

	kcs := k.getProcesses([]*event.Event{killEvent(90, testStartNs), noPS, killEvent(90, testStartNs), noParam, clone, nil})
	assert.Equal(t, []killContext{
		{pid: 90, name: "malware", createdAt: testStartNs},
		{pid: 12, createdAt: testStartNs},
		{pid: 13, name: "malware", createdAt: 5},
		{pid: 14, name: "malware", createdAt: testStartNs},
	}, kcs)
}

func TestOpenPidfdRejectsOutOfRangePid(t *testing.T) {
	_, err := openPidfd(uint32(1) << 31)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "out of range")
}

// TestKillTerminatesLiveProcess exercises the real pidfd and procfs path end to
// end, including the refusal branch when the captured start time disagrees.
func TestKillTerminatesLiveProcess(t *testing.T) {
	start := func(t *testing.T) (*exec.Cmd, killContext) {
		t.Helper()
		cmd := exec.Command("sleep", "300")
		require.NoError(t, cmd.Start())
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		})
		pid := uint32(cmd.Process.Pid)
		ticks, err := readProcStartTicks(pid)
		require.NoError(t, err)
		return cmd, killContext{pid: pid, createdAt: ticks * nsecPerTick}
	}
	k := NewProcessKillerOS()

	t.Run("matching instance is terminated", func(t *testing.T) {
		cmd, kc := start(t)
		failed, killed := k.Kill([]killContext{kc})
		assert.Empty(t, failed)
		assert.Equal(t, []uint32{kc.pid}, killed)

		state, err := cmd.Process.Wait()
		require.NoError(t, err)
		assert.Equal(t, syscall.SIGKILL, state.Sys().(syscall.WaitStatus).Signal())
	})

	t.Run("mismatched instance is spared", func(t *testing.T) {
		_, kc := start(t)
		kc.createdAt += uint64(time.Second)
		failed, _ := k.Kill([]killContext{kc})
		assert.Equal(t, []uint32{kc.pid}, failed)

		ticks, err := readProcStartTicks(kc.pid)
		require.NoError(t, err)
		assert.Equal(t, (kc.createdAt-uint64(time.Second))/nsecPerTick, ticks, "process should still be alive")
	})
}

func maliciousProcess(pid uint32) *pstypes.PS {
	return &pstypes.PS{PID: pid, Name: "evil", StartBootTime: testStartNs}
}
