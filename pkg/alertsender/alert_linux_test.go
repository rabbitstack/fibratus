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

package alertsender

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/event"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestAlertProcess(t *testing.T) {
	tests := map[string]struct {
		ps   *pstypes.PS
		want string
	}{
		"complete": {
			&pstypes.PS{
				PID: 4242, Ppid: 4241, Name: "sh", Exe: "/usr/bin/dash", Cmdline: "sh -i", Cwd: "/tmp",
				Credentials: pstypes.Credentials{
					RealUID: 1000, SavedUID: 1001, RealGID: 2000, EffectiveGID: 2001, SavedGID: 2002, CapEffective: 1 << unix.CAP_NET_RAW,
				},
				Username: "alice", PGID: 4200, SessionID: 4100, TTY: "pts/3", LoginUID: 1000, LoginShellID: 4100,
				ExeInode: pstypes.Inode{
					Ino: 131074, Dev: 2049,
					Ctime: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Mtime: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
					FSType: "ext4", Device: "/dev/sda1",
				},
				IsExeWritable: true, IsExeMemfd: true,
				Stdin: pstypes.StreamInfo{Mode: unix.S_IFSOCK | 0o777, Ino: 8, Path: "socket:[8]", Socket: &pstypes.SocketInfo{
					Family: unix.AF_INET, Protocol: unix.IPPROTO_TCP,
					Local: netip.MustParseAddrPort("10.0.0.5:48220"), Remote: netip.MustParseAddrPort("203.0.113.7:4444"),
				}},
				Stdout: pstypes.StreamInfo{Mode: unix.S_IFIFO | 0o600, Ino: 9, Path: "pipe:[9]"},
				Stderr: pstypes.StreamInfo{Mode: unix.S_IFREG | 0o600, Ino: 10, Path: "/tmp/errors"},
				Parent: &pstypes.PS{PID: 4241, Name: "python3", Cmdline: "python3 app.py"},
			},
			`{"pid": 4242, "tid": 4243, "ppid": 4241, "name": "sh", "exe": "/usr/bin/dash", "cmdline": "sh -i",
			"parent_name": "python3", "parent_cmdline": "python3 app.py", "cwd": "/tmp",
			"uid": 1000, "euid": 0, "suid": 1001, "gid": 2000, "egid": 2001, "sgid": 2002, "cap_effective": "0x2000",
			"username": "alice",
			"pgid": 4200, "session_id": 4100, "tty": "pts/3", "login_uid": 1000, "login_shell_id": 4100,
			"exe_inode": {"ino": 131074, "dev": 2049, "ctime": "2026-01-01T00:00:00Z", "mtime": "2025-01-01T00:00:00Z",
				"fstype": "ext4", "device": "/dev/sda1"},
			"is_exe_writable": true, "is_exe_memfd": true,
			"stdin": {"type": "socket", "mode": "0777", "flags": "O_RDONLY", "ino": 8, "path": "socket:[8]", "socket": {
				"family": "AF_INET", "protocol": 6, "local": "10.0.0.5:48220", "remote": "203.0.113.7:4444"}},
			"stdout": {"type": "pipe", "mode": "0600", "flags": "O_RDONLY", "ino": 9, "path": "pipe:[9]"},
			"stderr": {"type": "file", "mode": "0600", "flags": "O_RDONLY", "ino": 10, "path": "/tmp/errors"},
			"ancestors": ["python3 (4241)"]}`,
		},
		"unknown program": {
			&pstypes.PS{PID: 7, Ppid: 1, Name: "daemon", PGID: 7, SessionID: 7, LoginUID: pstypes.NoLoginUID},
			`{"pid": 7, "tid": 4243, "ppid": 1, "name": "daemon", "exe": "",
			"uid": 0, "euid": 0, "suid": 0, "gid": 0, "egid": 0, "sgid": 0, "cap_effective": "0",
			"username": "", "pgid": 7, "session_id": 7,
			"is_exe_writable": false, "is_exe_memfd": false, "ancestors": []}`,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			alert := NewAlertWithEvents("Suspicious shell", "", nil, Normal, []*event.Event{{Type: event.Execve, Tid: 4243, PS: tt.ps}})
			b, err := json.Marshal(alert)
			require.NoError(t, err)

			var decoded struct {
				Events []struct {
					Proc json.RawMessage `json:"proc"`
				} `json:"events"`
			}
			require.NoError(t, json.Unmarshal(b, &decoded))
			require.Len(t, decoded.Events, 1)
			assert.JSONEq(t, tt.want, string(decoded.Events[0].Proc))
		})
	}
}

func TestAlertCallstack(t *testing.T) {
	e := &event.Event{Type: event.Connect, Callstack: callstack.Callstack{
		{Addr: 0x55d0a0001010, Module: "/usr/bin/app", Symbol: "main", Guessed: true},
		{Addr: 0x7f0000100017, Module: "/usr/lib/libc.so.6", Symbol: "connect"},
	}}
	assert.Equal(t, []string{"7f0000100017 /usr/lib/libc.so.6!connect", "55d0a0001010 /usr/bin/app!main (guessed)"}, alertCallstack(e))
	assert.Empty(t, alertCallstack(&event.Event{Type: event.Connect}))
}
