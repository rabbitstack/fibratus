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

package rulemodel

import (
	"net"
	"strconv"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// processEventType is the process event the shared tests use.
const processEventType = event.Execve

func linuxProcess() *pstypes.PS {
	parent := &pstypes.PS{
		PID:           1,
		Name:          "systemd",
		Cmdline:       "/sbin/init",
		Exe:           "/sbin/init",
		Cwd:           "/",
		Args:          []string{"/sbin/init"},
		Username:      "root",
		StartBootTime: 100,
		Envs:          map[string]string{"PATH": "/usr/sbin"},
	}
	return &pstypes.PS{
		PID:           4242,
		Ppid:          1,
		Name:          "bash",
		Cmdline:       "/bin/bash -lc test",
		Exe:           "/bin/bash",
		Cwd:           "/home/user",
		Args:          []string{"-lc", "test"},
		Username:      "user",
		UID:           1000,
		GID:           1000,
		StartBootTime: 200,
		Envs:          map[string]string{"HOME": "/home/user", "PATH": "/usr/bin"},
		Parent:        parent,
	}
}

// TestWindowsOnlyFieldEvaluatorsUnavailable checks the fields that only Windows
// serves don't compile on Linux.
func TestWindowsOnlyFieldEvaluatorsUnavailable(t *testing.T) {
	for _, expr := range []string{
		`ps.sid = 'S-1-5-18'`,
		`registry.path = 'HKLM'`,
		`pe.address.entrypoint = '20110'`,
		`file.object = 1`,
		`mem.type = 'PRIVATE'`,
		`mem.alloc = 'COMMIT'`,
		`handle.name = 'mutant'`,
		`dns.name = 'example.org'`,
		`evt.is_direct_syscall = true`,
	} {
		t.Run(expr, func(t *testing.T) {
			_, err := eval.NewProgram("test", expr, eval.WithModel(New()))
			require.Error(t, err)
		})
	}
}

func TestProcessFieldEvaluatorsLinux(t *testing.T) {
	ps := linuxProcess()
	execve := &event.Event{Type: event.Execve, PID: 4242, Tid: 4242, CPU: 2, PS: ps, Params: event.ParamsOf(
		event.NewParam(params.Retval, params.Int64, params.I64(int64(0))),
		event.NewParam(params.SyscallID, params.Uint32, params.U32(uint32(59))),
		event.NewParam(params.Exe, params.Path, params.Str("/bin/bash")),
	)}

	runFieldTests(t, execve, []fieldTest{
		{`ps.cwd = '/home/user'`, true},
		{`ps.uid = 1000`, true},
		{`ps.gid = 1000`, true},
		{`ps.parent.cwd = '/'`, true},
		{`ps.parent.args in ('/sbin/init')`, true},
		{`ps.parent.uuid > 0`, true},
		{`ps.envs[HOME] = '/home/user'`, true},
		{`ps.envs[HO] = '/home/user'`, true},
		{`evt.name = 'execve'`, true},
		{`evt.retval = 0`, true},
		{`evt.syscall_id = 59`, true},
		{`evt.arg[exe] = '/bin/bash'`, true},
	})

	kill := func(target int64) *event.Event {
		return &event.Event{Type: event.Kill, PID: 4242, PS: ps, Params: event.ParamsOf(
			event.NewParam(params.TargetProcessID, params.Int64, params.I64(target)),
			event.NewParam(params.Signal, params.Int32, params.I32(int32(9))),
		)}
	}
	// kill accepts a pid_t whose sign selects the scope of the signal
	runFieldTests(t, kill(99), []fieldTest{
		{`ps.signal = 9`, true},
		{`ps.target.pid = 99`, true},
		{`ps.target.pid > 0`, true},
		{`ps.target.pid < 0`, false},
	})
	runFieldTests(t, kill(-1), []fieldTest{
		{`ps.target.pid < 0`, true},
		{`ps.target.pid > 0`, false},
	})
	runFieldTests(t, kill(-4242), []fieldTest{
		{`ps.target.pid < 0`, true},
	})

	runFieldTests(t, &event.Event{Type: event.Ptrace, PID: 4242, PS: ps, Params: event.ParamsOf(
		event.NewParam(params.PtraceRequest, params.Int64, params.I64(int64(16))),
		event.NewParam(params.TargetProcessID, params.Int64, params.I64(int64(99))),
	)}, []fieldTest{
		{`ps.ptrace.request = 16`, true},
		{`ps.target.pid = 99`, true},
	})

	runFieldTests(t, &event.Event{Type: event.Prctl, PID: 4242, PS: ps, Params: event.ParamsOf(
		event.NewParam(params.PrctlOption, params.Int64, params.I64(int64(15))),
	)}, []fieldTest{
		{`ps.prctl.option = 15`, true},
	})

	runFieldTests(t, &event.Event{Type: event.Clone, PID: 4242, PS: ps, Params: event.ParamsOf(
		event.NewParam(params.CloneFlags, params.Uint64, params.U64(uint64(0))),
	)}, []fieldTest{
		{`ps.clone_flags = 0`, true},
	})
}

func TestFileFieldEvaluatorsLinux(t *testing.T) {
	runFieldTests(t, &event.Event{Type: event.Openat, PID: 4242, Params: event.ParamsOf(
		event.NewParam(params.FilePath, params.Path, params.Str("/etc/passwd")),
		event.NewParam(params.DirFD, params.Int64, params.I64(int64(-100))),
		event.NewParam(params.FileFlags, params.Uint64, params.U64(uint64(0))),
		event.NewParam(params.FileMode, params.Uint64, params.U64(uint64(420))),
		event.NewParam(params.FD, params.Int64, params.I64(int64(3))),
		event.NewParam(params.Retval, params.Int64, params.I64(int64(3))),
	)}, []fieldTest{
		{`file.path = '/etc/passwd'`, true},
		{`file.name = 'passwd'`, true},
		{`file.dirfd < 0`, true},
		{`file.fd = 3`, true},
		{`file.flags = 0`, true},
		{`file.mode = 420`, true},
		{`evt.retval = 3`, true},
	})

	runFieldTests(t, &event.Event{Type: event.Rename, PID: 4242, Params: event.ParamsOf(
		event.NewParam(params.FilePath, params.Path, params.Str("/tmp/old")),
		event.NewParam(params.FileNewPath, params.Path, params.Str("/tmp/new")),
	)}, []fieldTest{
		{`file.path.target = '/tmp/new'`, true},
		{`file.path = '/tmp/old'`, true},
	})

	runFieldTests(t, &event.Event{Type: event.Unlink, PID: 4242, Params: event.ParamsOf(
		event.NewParam(params.FilePath, params.Path, params.Str("/tmp/gone.log")),
	)}, []fieldTest{
		{`file.extension = '.log'`, true},
		{`file.name = 'gone.log'`, true},
		{`file.path.stem = '/tmp/gone'`, true},
	})
}

func TestNetFieldEvaluatorsLinux(t *testing.T) {
	runFieldTests(t, &event.Event{Type: event.Connect, PID: 4242, Params: event.ParamsOf(
		event.NewParam(params.FD, params.Int64, params.I64(int64(5))),
		event.NewParam(params.SockFamily, params.Uint16, params.U16(uint16(2))),
		event.NewParam(params.NetDIP, params.IPv4, params.IPAddr(net.IPv4(172, 17, 0, 3).To4())),
		event.NewParam(params.NetDport, params.Port, params.U16(uint16(443))),
	)}, []fieldTest{
		{`net.dip = 172.17.0.3`, true},
		{`net.dport = 443`, true},
		{`net.family = 2`, true},
		{`net.fd = 5`, true},
	})

	runFieldTests(t, &event.Event{Type: event.Accept, PID: 4242, Params: event.ParamsOf(
		event.NewParam(params.FD, params.Int64, params.I64(int64(6))),
		event.NewParam(params.SockFamily, params.Uint16, params.U16(uint16(2))),
		event.NewParam(params.NetSIP, params.IPv4, params.IPAddr(net.IPv4(127, 0, 0, 1).To4())),
		event.NewParam(params.NetSport, params.Port, params.U16(uint16(80))),
	)}, []fieldTest{
		{`net.sip = 127.0.0.1`, true},
		{`net.sport = 80`, true},
	})

	runFieldTests(t, &event.Event{Type: event.Connect, PID: 4242, Params: event.ParamsOf(
		event.NewParam(params.FD, params.Int64, params.I64(int64(7))),
		event.NewParam(params.SockFamily, params.Uint16, params.U16(uint16(1))),
		event.NewParam(params.SockPath, params.Path, params.Str("/tmp/app.sock")),
	)}, []fieldTest{
		{`net.unix_path = '/tmp/app.sock'`, true},
		{`net.family = 1`, true},
	})
}

func TestMemFieldEvaluatorsLinux(t *testing.T) {
	runFieldTests(t, &event.Event{Type: event.Mmap, PID: 4242, Params: event.ParamsOf(
		event.NewParam(params.MemBaseAddress, params.Address, params.U64(uint64(8192))),
		event.NewParam(params.MemRegionSize, params.Uint64, params.U64(uint64(8192))),
		event.NewParam(params.MemProtect, params.Uint32, params.U32(uint32(3))),
		event.NewParam(params.MmapFlags, params.Uint64, params.U64(uint64(1))),
		event.NewParam(params.FD, params.Int64, params.I64(int64(3))),
		event.NewParam(params.MmapOffset, params.Uint64, params.U64(uint64(0))),
	)}, []fieldTest{
		{`mem.address = 8192`, true},
		{`mem.size = 8192`, true},
		{`mem.protection = 3`, true},
		{`mem.mmap.flags = 1`, true},
		{`mem.mmap.fd = 3`, true},
		{`mem.mmap.offset = 0`, true},
	})

	runFieldTests(t, &event.Event{Type: event.ProcessVMRead, PID: 4242, Params: event.ParamsOf(
		event.NewParam(params.TargetProcessID, params.Int64, params.I64(int64(99))),
		event.NewParam(params.MemBaseAddress, params.Address, params.U64(uint64(4096))),
		event.NewParam(params.MemRegionSize, params.Uint64, params.U64(uint64(16))),
	)}, []fieldTest{
		{`mem.target.pid = 99`, true},
	})

	runFieldTests(t, &event.Event{Type: event.ProcessVMWrite, PID: 4242, Params: event.ParamsOf(
		event.NewParam(params.TargetProcessID, params.Int64, params.I64(int64(77))),
		event.NewParam(params.MemBaseAddress, params.Address, params.U64(uint64(4096))),
	)}, []fieldTest{
		{`mem.target.pid = 77`, true},
	})
}

func TestThreadFieldEvaluatorsLinux(t *testing.T) {
	clone := func(tid uint32, flags uint64) *event.Event {
		return &event.Event{Type: event.Clone, PID: 4242, Tid: tid, Params: event.ParamsOf(
			event.NewParam(params.CloneFlags, params.Uint64, params.U64(flags)),
		)}
	}
	// CLONE_THREAD makes the clone a thread rather than a process
	runFieldTests(t, clone(4243, 0x00010000), []fieldTest{
		{`thread.tid = 4243`, true},
		{`thread.pid = 4242`, true},
	})
	runFieldTests(t, clone(4242, 0), []fieldTest{
		{`thread.tid = 4243`, false},
	})
}

func TestDefaultAndMissingValues(t *testing.T) {
	runFieldTests(t, &event.Event{Type: event.Execve, PID: 7}, []fieldTest{
		{`evt.retval = 0`, true},
		{`ps.signal = 0`, true},
	})
	runFieldTests(t, &event.Event{Type: event.Openat, PID: 7}, []fieldTest{
		{`file.path = ''`, true},
		{`not (file.path = '/tmp/x')`, true},
		{`file.fd = 0`, true},
	})
	runFieldTests(t, &event.Event{Type: event.Mmap}, []fieldTest{
		{`mem.size = 0`, true},
	})
}

func TestTruncatedFieldEvaluators(t *testing.T) {
	tests := []struct {
		name      string
		evt       *event.Event
		truncated uint32
	}{
		{"file name", &event.Event{Type: event.Openat, Params: event.ParamsOf(
			event.NewParam(params.FilePath, params.Path, params.Str("/tmp/partial")),
			event.NewParam(params.Truncated, params.Uint32, params.U32(uint32(1))),
		)}, 1},
		{"auxiliary path", &event.Event{Type: event.Rename, Params: event.ParamsOf(
			event.NewParam(params.FilePath, params.Path, params.Str("/tmp/old")),
			event.NewParam(params.FileNewPath, params.Path, params.Str("/tmp/partial-dest")),
			event.NewParam(params.Truncated, params.Uint32, params.U32(uint32(2))),
		)}, 2},
		{"not truncated", &event.Event{Type: event.Openat, Params: event.ParamsOf(
			event.NewParam(params.FilePath, params.Path, params.Str("/tmp/full")),
			event.NewParam(params.Truncated, params.Uint32, params.U32(uint32(0))),
		)}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.True(t, evalExpr(t, `evt.arg[truncated] = `+strconv.Itoa(int(tt.truncated)), tt.evt))
		})
	}
}

// TestEveryLinuxEventType checks the fields are served for each event the
// eBPF source emits.
func TestEveryLinuxEventType(t *testing.T) {
	ps := linuxProcess()
	tests := []struct {
		evt  *event.Event
		expr string
	}{
		{&event.Event{Type: event.Execve, PS: ps, Params: event.ParamsOf(
			event.NewParam(params.Retval, params.Int64, params.I64(int64(0))),
		)}, `evt.name = 'execve' and ps.name = 'bash'`},
		{&event.Event{Type: event.Exit, PS: ps, Params: event.ParamsOf(
			event.NewParam(params.Retval, params.Int64, params.I64(int64(0))),
		)}, `evt.name = 'exit' and evt.retval = 0`},
		{&event.Event{Type: event.Clone, PS: ps, Params: event.ParamsOf(
			event.NewParam(params.CloneFlags, params.Uint64, params.U64(uint64(0))),
		)}, `evt.name = 'clone' and ps.clone_flags = 0`},
		{&event.Event{Type: event.Openat, PS: ps, Params: event.ParamsOf(
			event.NewParam(params.FilePath, params.Path, params.Str("/tmp/x")),
		)}, `file.path = '/tmp/x'`},
		{&event.Event{Type: event.Unlink, PS: ps, Params: event.ParamsOf(
			event.NewParam(params.FilePath, params.Path, params.Str("/tmp/x")),
		)}, `file.name = 'x'`},
		{&event.Event{Type: event.Rename, PS: ps, Params: event.ParamsOf(
			event.NewParam(params.FileNewPath, params.Path, params.Str("/tmp/y")),
		)}, `file.path.target = '/tmp/y'`},
		{&event.Event{Type: event.Connect, PS: ps, Params: event.ParamsOf(
			event.NewParam(params.NetDport, params.Port, params.U16(uint16(443))),
		)}, `net.dport = 443`},
		{&event.Event{Type: event.Accept, PS: ps, Params: event.ParamsOf(
			event.NewParam(params.NetSport, params.Port, params.U16(uint16(80))),
		)}, `net.sport = 80`},
		{&event.Event{Type: event.Mmap, PS: ps, Params: event.ParamsOf(
			event.NewParam(params.MemRegionSize, params.Uint64, params.U64(uint64(4096))),
		)}, `mem.size = 4096`},
		{&event.Event{Type: event.ProcessVMRead, PS: ps, Params: event.ParamsOf(
			event.NewParam(params.TargetProcessID, params.Int64, params.I64(int64(9))),
		)}, `mem.target.pid = 9`},
		{&event.Event{Type: event.ProcessVMWrite, PS: ps, Params: event.ParamsOf(
			event.NewParam(params.TargetProcessID, params.Int64, params.I64(int64(8))),
		)}, `mem.target.pid = 8`},
		{&event.Event{Type: event.Kill, PS: ps, Params: event.ParamsOf(
			event.NewParam(params.Signal, params.Int32, params.I32(int32(9))),
		)}, `ps.signal = 9`},
		{&event.Event{Type: event.Ptrace, PS: ps, Params: event.ParamsOf(
			event.NewParam(params.PtraceRequest, params.Int64, params.I64(int64(16))),
		)}, `ps.ptrace.request = 16`},
		{&event.Event{Type: event.Prctl, PS: ps, Params: event.ParamsOf(
			event.NewParam(params.PrctlOption, params.Int64, params.I64(int64(15))),
		)}, `ps.prctl.option = 15`},
	}
	for _, tt := range tests {
		t.Run(tt.evt.Type.String(), func(t *testing.T) {
			assert.True(t, evalExpr(t, tt.expr, tt.evt), tt.expr)
		})
	}
}
