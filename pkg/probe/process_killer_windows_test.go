//go:build !integration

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

package probe

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestGetProcessesWindows(t *testing.T) {
	create := testutil.MakeEvent(event.CreateProcess,
		testutil.WithPID(100),
		testutil.WithParams(
			event.NewParam(params.ProcessID, params.PID, params.U32(200)),
			event.NewParam(params.ProcessName, params.String, params.Str("child.exe")),
		))
	file := testutil.MakeEvent(event.CreateFile, testutil.WithPS(testutil.MakePS(300, "x.exe")))
	again := testutil.MakeEvent(event.WriteFile, testutil.WithPS(testutil.MakePS(300, "x.exe")))
	noPS := testutil.MakeEvent(event.CreateFile, testutil.WithPID(400))
	noPid := testutil.MakeEvent(event.CreateProcess)

	kcs := (&processKiller{}).getProcesses([]*event.Event{create, file, again, noPS, noPid})
	require.Len(t, kcs, 3)

	// the created process rather than the parent
	assert.Equal(t, killContext{pid: 200, name: "child.exe", createdAt: uint64(create.Timestamp)}, kcs[0])
	assert.Equal(t, killContext{pid: 300, name: "x.exe", createdAt: uint64(file.PS.StartTime.UnixNano())}, kcs[1])
	// the unknown start time is not verified
	assert.Equal(t, killContext{pid: 400}, kcs[2])
}

func TestGetProcessesOfRemoteUnmap(t *testing.T) {
	const caller, target = uint32(100), uint32(200)
	hollowed := testutil.MakePS(target, "victim.exe")
	hollowed.Exe = `C:\Program Files\Vendor\victim.exe`
	unmappedAt := hollowed.StartTime.Add(time.Second)

	var tests = []struct {
		name   string
		typ    event.Type
		target uint32
		at     time.Time
		state  *pstypes.PS
		known  bool
		want   []uint32
	}{
		{"remote unmap", event.UnmapViewOfSection, target, unmappedAt, hollowed, true, []uint32{caller, target}},
		{"local unmap", event.UnmapViewOfSection, caller, unmappedAt, hollowed, true, []uint32{caller}},
		{"unknown target", event.UnmapViewOfSection, target, unmappedAt, &pstypes.PS{}, false, []uint32{caller}},
		{"target without start time", event.UnmapViewOfSection, target, unmappedAt, &pstypes.PS{Name: "victim.exe"}, true, []uint32{caller}},
		{"reused pid", event.UnmapViewOfSection, target, hollowed.StartTime.Add(-time.Second), hollowed, true, []uint32{caller}},
		{"process without an id", event.UnmapViewOfSection, 0, unmappedAt, hollowed, true, []uint32{caller}},
		{"remote map", event.MapViewOfSection, target, unmappedAt, hollowed, true, []uint32{caller}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			psnap := new(ps.SnapshotterMock)
			psnap.On("Contains", target).Return(tt.state, tt.known)
			e := testutil.MakeEvent(tt.typ, testutil.WithPS(testutil.MakePS(caller, "evil.exe")),
				testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(tt.target))))
			e.Timestamp = tt.at.UnixNano()

			// the same match can have many events of the process
			kcs := (&processKiller{psnap: psnap}).getProcesses([]*event.Event{e, e})

			pids := make([]uint32, 0, len(kcs))
			for _, kc := range kcs {
				pids = append(pids, kc.pid)
			}
			assert.Equal(t, tt.want, pids)
			if len(kcs) > 1 {
				assert.Equal(t, killContext{pid: target, name: "victim.exe", exe: hollowed.Exe, createdAt: uint64(hollowed.StartTime.UnixNano())}, kcs[1])
			}
		})
	}
}

// The hollowed copy of the critical process is spared, but not its injector.
func TestKillRemoteUnmapSparesProtectedTarget(t *testing.T) {
	victim := testutil.MakePS(200, "lsass.exe")
	victim.Exe = filepath.Join(os.Getenv("windir"), "System32", "lsass.exe")
	psnap := new(ps.SnapshotterMock)
	psnap.On("Contains", uint32(200)).Return(victim, true)
	e := testutil.MakeEvent(event.UnmapViewOfSection, testutil.WithPS(testutil.MakePS(100, "evil.exe")),
		testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(200))))
	e.Timestamp = victim.StartTime.Add(time.Second).UnixNano()

	k := NewProcessKiller(&processKiller{psnap: psnap, terminate: func(uint32, uint64) error { return nil }})
	report := k.KillAndReport(testRule(), []*event.Event{e})

	require.NotNil(t, report)
	assert.Equal(t, []uint32{100}, report.KilledPids)
}

func TestIsProtectedProcessWindows(t *testing.T) {
	sys, err := windows.GetSystemDirectory()
	require.NoError(t, err)

	for _, kc := range []killContext{
		{pid: 4, name: "System"},
		{pid: 500, name: "lsass.exe", exe: sys + `\lsass.exe`},
		{pid: 501, name: "CSRSS.EXE", exe: strings.ToUpper(sys) + `\CSRSS.EXE`},
		{pid: 502, name: "wininit.exe", exe: sys + `\wininit.exe`},
		{pid: 503, name: "services.exe", exe: sys + `\services.exe`},
		{pid: 504, name: "smss.exe", exe: sys + `\smss.exe`},
		{pid: 505, name: "winlogon.exe", exe: sys + `\winlogon.exe`},
		// unknown image path falls back to the name
		{pid: 506, name: "lsass.exe"},
	} {
		assert.True(t, kc.isProtected(), kc.name)
	}

	for _, kc := range []killContext{
		{pid: 600, name: "evil.exe", exe: `C:\Temp\evil.exe`},
		// masquerading as a system process
		{pid: 601, name: "lsass.exe", exe: `C:\Users\Public\lsass.exe`},
		{pid: 602, name: "lsass.exe", exe: sys + `\..\Temp\lsass.exe`},
	} {
		assert.False(t, kc.isProtected(), kc.exe)
	}
}

func TestProcessKillerWindowsKill(t *testing.T) {
	k := &processKiller{terminate: func(pid uint32, _ uint64) error {
		switch pid {
		case 100:
			return errors.New("access denied")
		case 200:
			return sys.ErrProcessReplaced
		}
		return nil
	}}
	failed, killed := k.Kill([]killContext{{pid: 100}, {pid: 200}, {pid: 300}})
	assert.Equal(t, []uint32{100, 200}, failed)
	assert.Equal(t, []uint32{300}, killed)
}

func TestTerminateProcess(t *testing.T) {
	start := func(t *testing.T) (*exec.Cmd, uint64) {
		t.Helper()
		cmd := exec.Command("cmd.exe", "/c", "ping -n 60 127.0.0.1 > nul")
		require.NoError(t, cmd.Start())
		t.Cleanup(func() {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		})
		proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(cmd.Process.Pid))
		require.NoError(t, err)
		defer windows.CloseHandle(proc)
		var creation, exit, kernel, user windows.Filetime
		require.NoError(t, windows.GetProcessTimes(proc, &creation, &exit, &kernel, &user))
		return cmd, uint64(creation.Nanoseconds())
	}

	t.Run("matching instance is terminated", func(t *testing.T) {
		cmd, createdAt := start(t)
		require.NoError(t, terminateProcess(uint32(cmd.Process.Pid), createdAt))
		state, err := cmd.Process.Wait()
		require.NoError(t, err)
		assert.Equal(t, 1, state.ExitCode())
	})

	t.Run("reused pid is spared", func(t *testing.T) {
		cmd, createdAt := start(t)
		err := terminateProcess(uint32(cmd.Process.Pid), createdAt-uint64(time.Minute))
		require.ErrorIs(t, err, sys.ErrProcessReplaced)
		assert.Nil(t, cmd.ProcessState)
	})

	t.Run("missing process is not an error", func(t *testing.T) {
		require.NoError(t, terminateProcess(1<<30, 0))
	})
}

func maliciousProcess(pid uint32) *pstypes.PS {
	return &pstypes.PS{PID: pid, Name: "evil", StartTime: time.Unix(1600000000, 0)}
}

func TestKillProcessSparesProtected(t *testing.T) {
	k, pkos, _ := newTestKiller()
	sys, err := windows.GetSystemDirectory()
	require.NoError(t, err)

	lsass := maliciousProcess(500)
	lsass.Exe = sys + `\lsass.exe`
	_, err = k.KillProcess("yara", lsass)
	require.ErrorIs(t, err, ErrKillProtected)
	assert.Empty(t, pkos.killed)
}
