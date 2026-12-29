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

package event

import (
	"encoding/json"
	"net/netip"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestMarshalJSON(t *testing.T) {
	event := &Event{PID: 42, Tid: 43, Type: Execve}
	var decoded map[string]interface{}
	require.NoError(t, json.Unmarshal(event.MarshalJSON(), &decoded))
	assert.Equal(t, float64(42), decoded["pid"])
	assert.Equal(t, float64(43), decoded["tid"])
	assert.Equal(t, "execve", decoded["name"])
}

func TestMarshalJSONParamsAndState(t *testing.T) {
	evt := parse(t, openatRecord())
	evt.Tags = Tags{"env": "staging"}
	evt.PS = &pstypes.PS{PID: 4242, Name: "bash", Exe: "/bin/bash", Cmdline: "bash -l"}

	var decoded struct {
		Params map[string]any    `json:"params"`
		Tags   map[string]string `json:"tags"`
		PS     map[string]any    `json:"ps"`
		TS     string            `json:"timestamp"`
	}
	require.NoError(t, json.Unmarshal(evt.MarshalJSON(), &decoded))
	assert.Equal(t, "/etc/passwd", decoded.Params["file_path"])
	assert.Equal(t, "O_WRONLY|O_CREAT", decoded.Params["file_flags"])
	assert.Equal(t, "0644", decoded.Params["file_mode"])
	assert.Equal(t, "AT_FDCWD", decoded.Params["dirfd"])
	assert.Equal(t, float64(4242), decoded.Params["pid"])
	assert.Equal(t, "0x8000200000", decoded.Params["caps"])
	assert.Equal(t, map[string]string{"env": "staging"}, decoded.Tags)
	assert.Equal(t, "bash -l", decoded.PS["cmdline"])
	assert.NotEmpty(t, decoded.TS)

	require.NoError(t, json.Unmarshal(parse(t, dnsRecord()).MarshalJSON(), &decoded))
	assert.Equal(t, []any{"www.example.org", "1.2.3.4"}, decoded.Params["answers"])
	assert.Equal(t, "NOERROR", decoded.Params["rcode"])

	var nilEvent *Event
	assert.Empty(t, nilEvent.MarshalJSON())
}

// shellProcess returns the state of a shell that someone controls through a socket.
func shellProcess() *pstypes.PS {
	socket := pstypes.StreamInfo{Mode: unix.S_IFSOCK | 0o777, Flags: unix.O_RDWR, Ino: 8, Path: "socket:[8]", Socket: &pstypes.SocketInfo{
		Family: unix.AF_INET, Protocol: unix.IPPROTO_TCP,
		Local: netip.MustParseAddrPort("10.0.0.5:48220"), Remote: netip.MustParseAddrPort("203.0.113.7:4444"),
	}}
	return &pstypes.PS{
		PID: 4242, Ppid: 4241, Name: "sh", Exe: "/usr/bin/dash", Cmdline: "sh -i", Cwd: "/tmp",
		Credentials: pstypes.Credentials{
			RealUID: 1000, SavedUID: 1001, RealGID: 2000, EffectiveGID: 2001, SavedGID: 2002, CapEffective: 1<<41 - 1,
		},
		PGID: 4200, SessionID: 4100, TTY: "pts/3", LoginUID: 1000, LoginShellID: 4100,
		ExeInode: pstypes.Inode{
			Ino: 131074, Dev: 2049,
			Ctime: time.Date(2026, 1, 1, 0, 0, 0, 5000, time.UTC), Mtime: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
			FSType: "ext4", Device: "/dev/sda1",
		},
		IsExeWritable: true,
		Stdin:         socket, Stdout: socket,
		Stderr: pstypes.StreamInfo{Mode: unix.S_IFCHR | 0o666, Flags: unix.O_WRONLY, Ino: 5, Path: "/dev/null"},
	}
}

func TestMarshalJSONProcess(t *testing.T) {
	socket := `{"type": "socket", "mode": "0777", "flags": "O_RDWR", "ino": 8, "path": "socket:[8]", "socket": {
		"family": "AF_INET", "protocol": 6, "local": "10.0.0.5:48220", "remote": "203.0.113.7:4444"}}`
	tests := map[string]struct {
		ps   *pstypes.PS
		want string
	}{
		"complete": {
			shellProcess(),
			`{"pid": 4242, "ppid": 4241, "name": "sh", "exe": "/usr/bin/dash", "cmdline": "sh -i", "cwd": "/tmp",
			"uid": 1000, "euid": 0, "suid": 1001, "gid": 2000, "egid": 2001, "sgid": 2002, "cap_effective": "0x1ffffffffff",
			"pgid": 4200, "sessionid": 4100, "tty": "pts/3", "loginuid": 1000, "loginshellid": 4100,
			"exe_inode": {"ino": 131074, "dev": 2049, "ctime": "2026-01-01T00:00:00.000005Z", "mtime": "2025-01-01T00:00:00Z",
				"fstype": "ext4", "device": "/dev/sda1"},
			"is_exe_writable": true, "is_exe_memfd": false, "stdin": ` + socket + `, "stdout": ` + socket + `,
			"stderr": {"type": "chardev", "mode": "0666", "flags": "O_WRONLY", "ino": 5, "path": "/dev/null"}}`,
		},
		"unknown program": {
			&pstypes.PS{PID: 7, Ppid: 1, Name: "daemon", PGID: 7, SessionID: 7, LoginUID: pstypes.NoLoginUID},
			`{"pid": 7, "ppid": 1, "name": "daemon", "exe": "", "cmdline": "", "cwd": "",
			"uid": 0, "euid": 0, "suid": 0, "gid": 0, "egid": 0, "sgid": 0, "cap_effective": "0", "pgid": 7, "sessionid": 7,
			"is_exe_writable": false, "is_exe_memfd": false}`,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var decoded struct {
				PS json.RawMessage `json:"ps"`
			}
			require.NoError(t, json.Unmarshal((&Event{Type: Execve, PS: tt.ps}).MarshalJSON(), &decoded))
			assert.JSONEq(t, tt.want, string(decoded.PS))
		})
	}
}

func TestMarshalJSONCallstack(t *testing.T) {
	var decoded struct {
		Callstack json.RawMessage `json:"callstack"`
	}
	evt := &Event{Type: Connect}
	require.NoError(t, json.Unmarshal(evt.MarshalJSON(), &decoded))
	assert.Empty(t, decoded.Callstack)

	evt.Callstack = callstack.Callstack{
		{Addr: 0x7f0000500000, Module: callstack.Unknown, Symbol: callstack.Unknown},
		{Addr: 0x400100, Module: "/usr/bin/app", Symbol: callstack.Unknown, Protection: "RX", Guessed: true},
		{Addr: 0x7f0000100017, Module: "/usr/lib/libc.so.6", Symbol: "connect", Offset: 23, Protection: "RX"},
	}
	require.NoError(t, json.Unmarshal(evt.MarshalJSON(), &decoded))
	assert.JSONEq(t, `[
		{"address": "7f0000100017", "module": "/usr/lib/libc.so.6", "symbol": "connect", "offset": 23, "protection": "RX"},
		{"address": "400100", "module": "/usr/bin/app", "protection": "RX", "is_guessed": true},
		{"address": "7f0000500000"}
	]`, string(decoded.Callstack))
}

func BenchmarkMarshalJSON(b *testing.B) {
	evt := parse(b, openatRecord())
	evt.PS = shellProcess()
	b.ReportAllocs()
	for b.Loop() {
		evt.MarshalJSON()
	}
}
