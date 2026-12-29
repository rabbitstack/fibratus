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

func (r *killRecorder) killer(stat func(pid uint32) (procStat, error)) *processKiller {
	return &processKiller{
		localPID: samePID,
		open: func(pid uint32) (int, error) {
			r.opened = append(r.opened, pid)
			return killPidfd, nil
		},
		stat: stat,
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

func samePID(pid uint32, _ uint64) (uint32, error) { return pid, nil }

func constTicks(ticks uint64) func(uint32) (procStat, error) {
	return func(uint32) (procStat, error) { return procStat{startTicks: ticks}, nil }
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

func TestParseProcStat(t *testing.T) {
	for _, tt := range []struct {
		data string
		want procStat
	}{
		{"1 (systemd) S 0 1 1 0 -1 4194560 123 0 0 0 1 1 0 0 20 0 1 0 12345 123456 1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
			procStat{flags: 4194560, startTicks: 12345}},
		{"2 (kthreadd) S 0 0 0 0 -1 2129984 0 0 0 0 0 0 0 0 20 0 1 0 7 0 0 18446744073709551615 0 0 0 0 0 0 0 2147483647 0\n",
			procStat{flags: 2129984, startTicks: 7}},
		// comm may contain spaces and parentheses
		{"4242 (my (odd) process) S 1 4242 4242 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 99 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
			procStat{startTicks: 99}},
	} {
		stat, err := parseProcStat([]byte(tt.data))
		require.NoError(t, err)
		assert.Equal(t, tt.want, stat)
	}

	for _, data := range []string{
		"1 systemd S 0 1",
		"1 (systemd) S 0",
		"1 (systemd) S 0 1 1 0 -1 flags 123 0 0 0 1 1 0 0 20 0 1 0 12345",
		"1 (systemd) S 0 1 1 0 -1 4194560 123 0 0 0 1 1 0 0 20 0 1 0 start",
	} {
		_, err := parseProcStat([]byte(data))
		require.Error(t, err, data)
	}
}

func FuzzParseProcStat(f *testing.F) {
	f.Add([]byte("1 (systemd) S 0 1 1 0 -1 4194560 123 0 0 0 1 1 0 0 20 0 1 0 12345 123456 1 0"))
	f.Add([]byte("4242 (a) b) S"))
	f.Fuzz(func(t *testing.T, stat []byte) {
		_, _ = parseProcStat(stat)
	})
}

func TestReadProcStat(t *testing.T) {
	stat, err := readProcStat(uint32(os.Getpid()))
	require.NoError(t, err)
	assert.Positive(t, stat.startTicks)
	assert.Zero(t, stat.flags&pfKthread)

	_, err = readProcStat(uint32(1 << 30))
	require.ErrorIs(t, err, os.ErrNotExist)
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
	k := r.killer(func(uint32) (procStat, error) {
		openedBeforeRead = len(r.opened) == 1
		return procStat{startTicks: testStartTicks}, nil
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

// The process exits while the start time is read, or procfs hides it. The pidfd tells
// which one it is.
func TestKillMissingProcStat(t *testing.T) {
	for _, exited := range []bool{true, false} {
		r := &killRecorder{}
		k := r.killer(func(uint32) (procStat, error) { return procStat{}, os.ErrNotExist })
		k.signal = func(_ int, sig unix.Signal) error {
			r.signals = append(r.signals, sig)
			if exited {
				return unix.ESRCH
			}
			return nil
		}

		err := k.kill(killContext{pid: killPID, createdAt: testStartNs})
		if exited {
			require.NoError(t, err)
		} else {
			require.ErrorIs(t, err, os.ErrNotExist)
		}
		assert.Equal(t, []unix.Signal{0}, r.signals)
		assert.Equal(t, []int{killPidfd}, r.closed)
	}
}

// The sensor may know the process by another identifier than the kernel reports.
func TestKillInPIDNamespace(t *testing.T) {
	r := &killRecorder{}
	stat := func(pid uint32) (procStat, error) {
		assert.Equal(t, uint32(7), pid)
		return procStat{startTicks: testStartTicks}, nil
	}
	k := r.killer(stat)
	errUnknown := errors.New("out of sight")
	k.localPID = func(pid uint32, startBootTime uint64) (uint32, error) {
		assert.Equal(t, testStartNs, startBootTime)
		switch pid {
		case killPID:
			return 7, nil
		case 100:
			return 1, nil // init
		}
		return 0, errUnknown
	}

	failed, killed := k.Kill([]killContext{
		{pid: 7, createdAt: testStartNs}, {pid: killPID, createdAt: testStartNs}, {pid: 100, createdAt: testStartNs},
	})
	assert.Equal(t, []uint32{7, 100}, failed)
	assert.Equal(t, []uint32{killPID}, killed)
	assert.Equal(t, []uint32{7}, r.opened)
	assert.Equal(t, []unix.Signal{unix.SIGKILL}, r.signals)
	require.ErrorIs(t, k.kill(killContext{pid: 7, createdAt: testStartNs}), errUnknown)
}

func TestKillRefusesKernelThread(t *testing.T) {
	r := &killRecorder{}
	k := r.killer(func(uint32) (procStat, error) { return procStat{pfKthread | 0x40, testStartTicks}, nil })

	require.ErrorContains(t, k.kill(killContext{pid: killPID, createdAt: testStartNs}), "kernel thread")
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
	k.open = func(uint32) (int, error) { return 0, unix.EMFILE }

	require.ErrorIs(t, k.kill(killContext{pid: killPID, createdAt: testStartNs}), unix.EMFILE)
	assert.Empty(t, r.closed)
}

func TestKillReportsUnexpectedSignalError(t *testing.T) {
	r := &killRecorder{}
	k := r.killer(constTicks(testStartTicks))
	k.signal = func(int, unix.Signal) error { return unix.EPERM }

	require.ErrorIs(t, k.kill(killContext{pid: killPID, createdAt: testStartNs}), unix.EPERM)
	assert.Equal(t, []int{killPidfd}, r.closed)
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

func TestIsProtectedProcessLinux(t *testing.T) {
	const (
		journald   = "/usr/lib/systemd/systemd-journald"
		nixSystemd = "/nix/store/1b9p07z77phvv2hf6gm9f28syp39f1ag-systemd-259.3"
	)
	proc := func(name, exe string, uid uint32, username string) *pstypes.PS {
		return &pstypes.PS{
			PID: killPID, StartBootTime: testStartNs, Name: name, Exe: exe, Username: username,
			Credentials: pstypes.Credentials{RealUID: uid},
		}
	}
	k := &processKiller{localPID: samePID, inPIDNamespace: func(uint32) (bool, error) { return false, nil }}

	critical := []*pstypes.PS{
		proc("systemd-journal", journald, 0, "root"),
		proc("systemd-journal", "/lib/systemd/systemd-journald", 0, "root"),
		proc("systemd-logind", "/usr/lib/systemd/systemd-logind", 0, "root"),
		proc("systemd-udevd", "/usr/lib/systemd/systemd-udevd", 0, "root"),
		proc("systemd-udevd", "/usr/bin/udevadm", 0, "root"),
		proc("dbus-daemon", "/usr/bin/dbus-daemon", 995, "messagebus"),
		proc("dbus-broker", "/usr/bin/dbus-broker", 81, "dbus"),
		proc("dbus-broker-lau", "/usr/bin/dbus-broker-launch", 0, "root"),
		proc("systemd-journal", nixSystemd+"/lib/systemd/systemd-journald", 0, "root"),
		proc("systemd-logind", nixSystemd+"/lib/systemd/systemd-logind", 0, "root"),
		proc("systemd-udevd", nixSystemd+"/bin/udevadm", 0, "root"),
		proc("dbus-broker", "/nix/store/0c5y1zfqkhr8sbqqxbvhvsmzbyzfvlwh-dbus-broker-37/bin/dbus-broker", 4, "messagebus"),
	}
	for _, p := range critical {
		assert.True(t, k.isProtected(p), p.Exe)
	}
	for _, p := range []*pstypes.PS{
		proc("systemd-journal", "/tmp/systemd-journald", 0, "root"),
		proc("systemd-journal", "/tmp/usr/lib/systemd/systemd-journald", 0, "root"),
		proc("systemd-journal", "", 0, "root"),
		proc("systemd-journal", nixSystemd+"/lib/systemd/systemd-journald", 1000, "user"),
		proc("systemd-journal", nixSystemd+"/tmp/lib/systemd/systemd-journald", 0, "root"),
		proc("systemd-journal", "/tmp"+nixSystemd+"/lib/systemd/systemd-journald", 0, "root"),
		proc("bash", nixSystemd, 0, "root"),
		// a user can have a mount namespace with anything at this path
		proc("systemd-journal", journald, 1000, "user"),
		proc("dbus-daemon", "/usr/bin/dbus-daemon", 1000, "user"),
		proc("udevadm", "/usr/bin/udevadm", 0, "root"),
		proc("bash", "/usr/bin/bash", 0, "root"),
	} {
		assert.False(t, k.isProtected(p), p.Exe)
	}

	// so can root in a container
	k.inPIDNamespace = func(uint32) (bool, error) { return true, nil }
	assert.False(t, k.isProtected(critical[0]))
	// when in doubt, the process is spared
	k.inPIDNamespace = func(uint32) (bool, error) { return false, os.ErrNotExist }
	assert.True(t, k.isProtected(critical[0]))

	k.inPIDNamespace = func(pid uint32) (bool, error) { return pid != 7, nil }
	k.localPID = func(uint32, uint64) (uint32, error) { return 7, nil }
	assert.True(t, k.isProtected(critical[0]))
	kcs := k.getProcesses([]*event.Event{{PID: killPID, PS: critical[0]}})
	assert.Equal(t, []killContext{{pid: killPID, name: "systemd-journal", createdAt: testStartNs, protected: true}}, kcs)

	// there is nothing to protect if the process can't be reached
	k.localPID = func(uint32, uint64) (uint32, error) { return 0, errors.New("out of sight") }
	assert.False(t, k.isProtected(critical[0]))
}

func TestInPIDNamespace(t *testing.T) {
	contained, err := inPIDNamespace(uint32(os.Getpid()))
	require.NoError(t, err)
	assert.False(t, contained)

	_, err = inPIDNamespace(1 << 30)
	require.ErrorIs(t, err, os.ErrNotExist)

	cmd := exec.Command("sleep", "300")
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWPID}
	if os.Geteuid() != 0 {
		cmd.SysProcAttr.Cloneflags |= syscall.CLONE_NEWUSER
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("can't create a PID namespace: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	contained, err = inPIDNamespace(uint32(cmd.Process.Pid))
	require.NoError(t, err)
	assert.True(t, contained)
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
		stat, err := readProcStat(pid)
		require.NoError(t, err)
		return cmd, killContext{pid: pid, createdAt: stat.startTicks * nsecPerTick}
	}
	k := NewProcessKillerOS(samePID)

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

		stat, err := readProcStat(kc.pid)
		require.NoError(t, err)
		assert.Equal(t, (kc.createdAt-uint64(time.Second))/nsecPerTick, stat.startTicks, "process should still be alive")
	})
}
