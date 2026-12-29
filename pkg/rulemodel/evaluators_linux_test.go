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
	"net/netip"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// processEventType is the process event the shared tests use.
const processEventType = event.Execve

// newEvent creates an event with the parameters of its schema, so the values are
// rendered like the ones that come from the probe.
func newEvent(typ event.Type, values map[string]params.Value) *event.Event {
	evt := &event.Event{Type: typ, PID: 4242, Params: event.NewParams(typ)}
	for name, v := range values {
		evt.Params.SetByName(name, v)
	}
	return evt
}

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
		Credentials:   pstypes.Credentials{RealUID: 1000, RealGID: 1000},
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
		`dns.options in ('ADDRCONFIG')`,
		`evt.is_direct_syscall = true`,
		`thread.callstack.kernel_summary = 'ntoskrnl.exe'`,
	} {
		t.Run(expr, func(t *testing.T) {
			_, err := eval.NewProgram("test", expr, eval.WithModel(New()))
			require.Error(t, err)
		})
	}
}

func TestDNSFieldEvaluatorsLinux(t *testing.T) {
	evt := newEvent(event.DNSLookup, map[string]params.Value{
		params.DNSName:    params.Str("Example.org"),
		params.DNSRR:      params.U16(28),
		params.DNSRcode:   params.I64(0),
		params.DNSAnswers: params.StrSlice([]string{"www.example.org", "2606:2800:220:1::1"}),
		params.SockFamily: params.U16(unix.AF_INET),
		params.NetDIP:     params.IPv4LE(0x08080808),
		params.NetDport:   params.U16(53),
	})
	runFieldTests(t, evt, []fieldTest{
		{`evt.name = 'dns' and evt.category = 'network'`, true},
		{`dns.name ~= 'example.org'`, true},
		{`dns.name imatches '*.example.org'`, false},
		{`dns.rr = 'AAAA'`, true},
		{`dns.rcode = 'NOERROR'`, true},
		{`dns.answers in ('2606:2800:220:1::1')`, true},
		{`dns.answers endswith '.org'`, true},
		{`net.dip = 8.8.8.8 and net.dport = 53`, true},
	})

	unanswered := newEvent(event.DNSLookup, map[string]params.Value{params.DNSName: params.Str("example.org")})
	runFieldTests(t, unanswered, []fieldTest{
		{`dns.rcode = ''`, true},
		{`dns.answers in ('')`, false},
	})
}

func TestProcessStateFieldEvaluatorsLinux(t *testing.T) {
	executed := time.Unix(1767225600, 0)
	ps := linuxProcess()
	ps.Credentials = pstypes.Credentials{
		RealUID: 1000, SavedUID: 1001, RealGID: 2000, EffectiveGID: 2001, SavedGID: 2002,
		CapEffective: 1<<unix.CAP_NET_RAW | 1<<unix.CAP_BPF | 1<<63,
	}
	ps.PGID, ps.SessionID, ps.TTY = 4200, 4100, "pts/3"
	ps.LoginUID, ps.LoginShellID = 1000, 4101
	ps.ExecTime = executed
	ps.ExeInode = pstypes.Inode{Ino: 131074, Ctime: executed.Add(-90 * time.Second), Mtime: executed.Add(-time.Hour), FSType: "fuse.sshfs", Device: "user@host:/srv"}
	ps.IsExeWritable = true
	ps.Stdin = pstypes.StreamInfo{Mode: unix.S_IFSOCK | 0777, Path: "socket:[4711]", Socket: &pstypes.SocketInfo{
		Family: unix.AF_INET, Remote: netip.MustParseAddrPort("203.0.113.7:4444"),
	}}
	ps.Stdout = pstypes.StreamInfo{Mode: unix.S_IFSOCK | 0777, Path: "socket:[4712]", Socket: &pstypes.SocketInfo{
		Family: unix.AF_INET6, Remote: netip.MustParseAddrPort("[2001:db8::7]:9001"),
	}}
	ps.Stderr = pstypes.StreamInfo{Mode: unix.S_IFREG | 0644, Path: "/tmp/errors"}
	ps.Parent.SessionID = 1

	openat := newEvent(event.Openat, nil)
	openat.PS = ps
	runFieldTests(t, openat, []fieldTest{
		{`ps.uid = 1000 and ps.euid = 0 and ps.suid = 1001`, true},
		{`ps.gid = 2000 and ps.egid = 2001 and ps.sgid = 2002`, true},
		{`ps.cap.effective in ('CAP_BPF', 'CAP_SYS_ADMIN')`, true},
		{`ps.cap.effective in ('CAP_SYS_ADMIN')`, false},
		{`ps.cap.effective intersects ('CAP_NET_RAW', 'CAP_BPF', '0x8000000000000000')`, true},
		{`ps.pgid = 4200 and ps.sessionid = 4100 and ps.loginshellid = 4101`, true},
		{`ps.tty = 'pts/3'`, true},
		{`ps.loginuid = 1000 and ps.loginuid != ps.euid`, true},
		{`ps.exe.ino = 131074`, true},
		{`ps.exe.ctime = 1767225510 and ps.exe.mtime = 1767222000`, true},
		{`ps.exe.mtime < ps.exe.ctime`, true},
		{`ps.exe.age = 90 and ps.exe.age in (60, 90)`, true},
		{`ps.exe.age < 60`, false},
		{`ps.exe.fstype in ('tmpfs', 'fuse.sshfs') and ps.exe.device startswith 'user@'`, true},
		{`ps.exe.fstype = 'fuse'`, false},
		{`ps.is_exe_writable and ps.is_exe_memfd = false`, true},
		{`ps.stdin.type = 'socket' and ps.stdin.path = 'socket:[4711]'`, true},
		{`ps.stdin.ip = 203.0.113.7 and ps.stdin.port = 4444`, true},
		{`cidr_contains(ps.stdin.ip, '203.0.113.0/24')`, true},
		{`ps.stdout.type = 'socket' and ps.stdout.path = 'socket:[4712]'`, true},
		{`ps.stdout.ip in ('2001:db8::7') and ps.stdout.port in (9000, 9001)`, true},
		{`ps.stderr.type = 'file' and ps.stderr.path = '/tmp/errors'`, true},
		{`ps.stderr.port = 0 and not cidr_contains(ps.stderr.ip, '0.0.0.0/0', '::/0')`, true},
		{`foreach(ps._ancestors, $proc, $proc.sessionid = 1)`, true},
	})

	ps = &pstypes.PS{IsExeMemfd: true, ExecTime: executed, ExeInode: pstypes.Inode{Ino: 1, Ctime: executed.Add(time.Millisecond)}}
	ps.Stderr = pstypes.StreamInfo{Mode: unix.S_IFSOCK, Socket: &pstypes.SocketInfo{
		Family: unix.AF_INET, Remote: netip.MustParseAddrPort("203.0.113.8:4445"),
	}}
	runFieldTests(t, &event.Event{Type: event.Openat, PS: ps}, []fieldTest{
		{`ps.is_exe_memfd`, true},
		{`ps.exe.age = 0`, true},
		{`ps.stderr.ip = 203.0.113.8 and ps.stderr.port = 4445`, true},
	})

	// an unknown file isn't a new one, and an unknown user isn't root
	unknown := []fieldTest{
		{`ps.loginuid < 0`, true},
		{`ps.loginshellid = 0 and ps.tty = ''`, true},
		{`ps.cap.effective in ('0', '')`, false},
		{`ps.cap.effective not in ('CAP_SYS_ADMIN')`, true},
		{`ps.exe.ino = 0`, true},
		{`ps.exe.ctime >= 0 or ps.exe.mtime >= 0 or ps.exe.age >= 0`, false},
		{`ps.is_exe_writable or ps.is_exe_memfd`, false},
		{`ps.exe.fstype = '' and ps.exe.device = ''`, true},
		{`ps.stdin.type = '' and ps.stdin.path = ''`, true},
		{`ps.stdout.type = '' and ps.stdout.path = ''`, true},
		{`ps.stderr.type = '' and ps.stderr.path = ''`, true},
	}
	runFieldTests(t, &event.Event{Type: event.Openat, PS: &pstypes.PS{LoginUID: pstypes.NoLoginUID}}, unknown)

	stateless := newEvent(event.Execve, map[string]params.Value{
		params.EUID: params.U32(1), params.SUID: params.U32(2), params.EGID: params.U32(3), params.SGID: params.U32(4),
		params.PGID: params.U32(5), params.SID: params.U32(6),
	})
	runFieldTests(t, stateless, append(unknown,
		fieldTest{`ps.euid = 1 and ps.suid = 2 and ps.egid = 3 and ps.sgid = 4 and ps.pgid = 5 and ps.sessionid = 6`, true}))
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

	kill := func(target int32) *event.Event {
		return newEvent(event.Kill, map[string]params.Value{
			params.TargetProcessID: params.I32(target),
			params.Signal:          params.I32(int32(unix.SIGKILL)),
		})
	}
	// kill accepts a pid_t whose sign selects the scope of the signal
	runFieldTests(t, kill(99), []fieldTest{
		{`ps.signal = 'SIGKILL'`, true},
		{`ps.signal in ('SIGTERM', 'SIGINT')`, false},
		{`ps.target.pid = 99`, true},
		{`ps.target.pid > 0`, true},
		{`ps.target.pid < 0`, false},
		{`evt.arg[target_pid] = 99`, true},
	})
	runFieldTests(t, kill(-1), []fieldTest{
		{`ps.target.pid < 0`, true},
		{`ps.target.pid > 0`, false},
		{`evt.arg[target_pid] < 0`, true},
	})
	runFieldTests(t, kill(-4242), []fieldTest{
		{`ps.target.pid < 0`, true},
	})

	runFieldTests(t, newEvent(event.Ptrace, map[string]params.Value{
		params.PtraceRequest:   params.I32(unix.PTRACE_SEIZE),
		params.TargetProcessID: params.I32(int32(99)),
	}), []fieldTest{
		{`ps.ptrace.request in ('PTRACE_ATTACH', 'PTRACE_SEIZE')`, true},
		{`ps.target.pid = 99`, true},
	})

	runFieldTests(t, newEvent(event.Prctl, map[string]params.Value{
		params.PrctlOption: params.I32(unix.PR_SET_NAME),
	}), []fieldTest{
		{`ps.prctl.option = 'PR_SET_NAME'`, true},
	})

	runFieldTests(t, newEvent(event.Setuid, map[string]params.Value{
		params.NewUID:  params.I64(1000),
		params.NewEUID: params.I64(0),
		params.NewSUID: params.I64(-1),
	}), []fieldTest{
		{`ps.setuid.uid = 1000 and ps.setuid.euid = 0`, true},
		{`ps.setuid.suid < 0`, true},
		// the absent identifiers are not the ones of root
		{`ps.setgid.gid = 0 or ps.setgid.egid = 0 or ps.setgid.sgid = 0`, false},
	})
	runFieldTests(t, newEvent(event.Setgid, map[string]params.Value{
		params.NewGID:  params.I64(1000),
		params.NewEGID: params.I64(0),
		params.NewSGID: params.I64(-1),
	}), []fieldTest{
		{`ps.setgid.gid = 1000 and ps.setgid.egid = 0`, true},
		{`ps.setgid.sgid < 0`, true},
		{`ps.setuid.uid = 0 or ps.setuid.euid = 0 or ps.setuid.suid = 0`, false},
	})

	runFieldTests(t, newEvent(event.Capset, map[string]params.Value{
		params.CapEffective:   params.U64(1 << unix.CAP_SYS_ADMIN),
		params.CapPermitted:   params.U64(1<<unix.CAP_SYS_ADMIN | 1<<unix.CAP_NET_RAW),
		params.CapInheritable: params.U64(0),
	}), []fieldTest{
		{`ps.capset.effective in ('CAP_SYS_ADMIN', 'CAP_BPF')`, true},
		{`ps.capset.effective in ('CAP_NET_RAW')`, false},
		{`ps.capset.permitted intersects ('CAP_SYS_ADMIN', 'CAP_NET_RAW')`, true},
		{`ps.capset.inheritable in ('CAP_SYS_ADMIN', 'CAP_NET_RAW')`, false},
	})

	runFieldTests(t, newEvent(event.Seccomp, map[string]params.Value{
		params.SeccompOperation: params.U32(unix.SECCOMP_SET_MODE_FILTER),
		params.SeccompFlags:     params.U32(unix.SECCOMP_FILTER_FLAG_NEW_LISTENER),
	}), []fieldTest{
		{`ps.seccomp.operation = 'SECCOMP_SET_MODE_FILTER'`, true},
		{`ps.seccomp.flags in ('SECCOMP_FILTER_FLAG_NEW_LISTENER')`, true},
		{`ps.seccomp.flags in ('SECCOMP_FILTER_FLAG_TSYNC')`, false},
	})

	runFieldTests(t, newEvent(event.Keyctl, map[string]params.Value{
		params.KeyctlOperation: params.I32(unix.KEYCTL_READ),
	}), []fieldTest{
		{`ps.keyctl.operation in ('KEYCTL_READ', 'KEYCTL_SEARCH')`, true},
	})

	runFieldTests(t, newEvent(event.Clone, map[string]params.Value{
		params.CloneFlags: params.U64(uint64(unix.CLONE_NEWUSER | unix.CLONE_NEWNS | int(unix.SIGCHLD))),
	}), []fieldTest{
		{`ps.clone_flags in ('CLONE_NEWUSER')`, true},
		{`ps.clone_flags intersects ('CLONE_NEWUSER', 'CLONE_NEWNS')`, true},
		{`ps.clone_flags intersects ('CLONE_NEWUSER', 'CLONE_NEWPID')`, false},
	})
}

func TestFileFieldEvaluatorsLinux(t *testing.T) {
	runFieldTests(t, newEvent(event.Openat, map[string]params.Value{
		params.FilePath:  params.Str("/etc/passwd"),
		params.DirFD:     params.I32(int32(unix.AT_FDCWD)),
		params.FileFlags: params.U64(uint64(unix.O_WRONLY | unix.O_CREAT | unix.O_TRUNC)),
		params.FileMode:  params.I64(int64(0o4755)),
		params.FD:        params.I64(int64(3)),
		params.Retval:    params.I64(int64(3)),
	}), []fieldTest{
		{`file.path = '/etc/passwd'`, true},
		{`file.name = 'passwd'`, true},
		{`file.dirfd < 0`, true},
		{`file.fd = 3`, true},
		{`file.flags in ('O_CREAT', 'O_APPEND')`, true},
		{`file.flags intersects ('O_WRONLY', 'O_TRUNC')`, true},
		{`file.flags in ('O_RDONLY')`, false},
		{`file.mode = '04755'`, true},
		{`file.mode matches '04???'`, true},
		{`evt.retval = 3`, true},
		{`net.family = 'AF_INET'`, false},
	})

	runFieldTests(t, newEvent(event.Rename, map[string]params.Value{
		params.FilePath:    params.Str("/tmp/old"),
		params.FileNewPath: params.Str("/tmp/new"),
	}), []fieldTest{
		{`file.path.target = '/tmp/new'`, true},
		{`file.path = '/tmp/old'`, true},
	})

	runFieldTests(t, newEvent(event.Symlink, map[string]params.Value{
		params.FilePath:   params.Str("/tmp/link"),
		params.LinkTarget: params.Str("/etc/shadow"),
	}), []fieldTest{
		{`file.path.target = '/etc/shadow'`, true},
		{`file.path = '/tmp/link'`, true},
	})

	runFieldTests(t, newEvent(event.Chmod, map[string]params.Value{
		params.FilePath: params.Str("/tmp/sh"),
		params.FileMode: params.I64(int64(0o4755)),
	}), []fieldTest{
		{`file.path = '/tmp/sh' and file.mode matches '04*'`, true},
		{`file.uid = 0 or file.gid = 0`, false},
	})

	runFieldTests(t, newEvent(event.Chown, map[string]params.Value{
		params.FilePath: params.Str("/tmp/sh"),
		params.FileUID:  params.I64(0),
		params.FileGID:  params.I64(-1),
	}), []fieldTest{
		{`file.path = '/tmp/sh' and file.uid = 0`, true},
		{`file.gid < 0`, true},
	})

	runFieldTests(t, newEvent(event.Unlink, map[string]params.Value{
		params.FilePath: params.Str("/tmp/gone.log"),
	}), []fieldTest{
		{`file.extension = '.log'`, true},
		{`file.name = 'gone.log'`, true},
		{`file.path.stem = '/tmp/gone'`, true},
	})

	runFieldTests(t, newEvent(event.Mount, map[string]params.Value{
		params.MountSource: params.Str("tmpfs"),
		params.MountTarget: params.Str("/proc/42"),
		params.MountType:   params.Str("tmpfs"),
		params.MountFlags:  params.U64(uint64(unix.MS_NOSUID | unix.MS_NOEXEC)),
	}), []fieldTest{
		{`mount.source = 'tmpfs' and mount.type = 'tmpfs'`, true},
		{`mount.target startswith '/proc/'`, true},
		{`mount.flags in ('MS_NOEXEC')`, true},
		{`mount.flags in ('MS_BIND')`, false},
	})
}

func TestDescriptorFieldEvaluatorsLinux(t *testing.T) {
	runFieldTests(t, newEvent(event.Dup, map[string]params.Value{
		params.FilePath:   params.Str("socket:[42]"),
		params.FD:         params.I64(int64(3)),
		params.NewFD:      params.I64(int64(0)),
		params.SockFamily: params.U16(uint16(unix.AF_INET)),
		params.NetDIP:     params.IPAddr(net.IPv4(1, 2, 3, 4).To4()),
		params.NetDport:   params.U16(uint16(443)),
	}), []fieldTest{
		{`file.path startswith 'socket:'`, true},
		{`file.fd = 3 and file.fd.target in (0, 1, 2)`, true},
		{`net.family = 'AF_INET' and net.dip = 1.2.3.4 and net.dport = 443`, true},
	})
	// the target is zero by default, but it is a valid descriptor
	runFieldTests(t, newEvent(event.Openat, nil), []fieldTest{{`file.fd.target = 0`, true}})
}

func TestModuleFieldEvaluatorsLinux(t *testing.T) {
	runFieldTests(t, newEvent(event.InitModule, map[string]params.Value{
		params.ModuleName:   params.Str("rootkit"),
		params.ModuleParams: params.Str("hide=4242"),
		params.FilePath:     params.Str("/tmp/rootkit.ko"),
	}), []fieldTest{
		{`module.name = 'rootkit' and module.params contains 'hide='`, true},
		{`file.path startswith '/tmp/' and file.extension = '.ko'`, true},
	})
	// the kernel doesn't tell the name of a module that it rejects
	runFieldTests(t, newEvent(event.InitModule, map[string]params.Value{
		params.Retval: params.I64(-int64(unix.EKEYREJECTED)),
	}), []fieldTest{
		{`module.name = ''`, true},
		{`module.name = 'rootkit'`, false},
	})
}

func TestBPFFieldEvaluatorsLinux(t *testing.T) {
	runFieldTests(t, newEvent(event.BPF, map[string]params.Value{
		params.BPFCmd:      params.U32(unix.BPF_PROG_LOAD),
		params.BPFProgType: params.U32(unix.BPF_PROG_TYPE_KPROBE),
		params.BPFProgName: params.Str("hide_pid"),
	}), []fieldTest{
		{`evt.category = 'module' and bpf.cmd = 'BPF_PROG_LOAD'`, true},
		{`bpf.prog.type in ('BPF_PROG_TYPE_KPROBE', 'BPF_PROG_TYPE_TRACING') and bpf.prog.name startswith 'hide_'`, true},
		{`bpf.map.type = '' and bpf.map.name = ''`, true},
	})
	runFieldTests(t, newEvent(event.BPF, map[string]params.Value{
		params.BPFCmd:     params.U32(unix.BPF_MAP_UPDATE_ELEM),
		params.BPFMapType: params.U32(unix.BPF_MAP_TYPE_HASH),
		params.BPFMapName: params.Str("policy"),
	}), []fieldTest{
		{`bpf.cmd = 'BPF_MAP_UPDATE_ELEM' and bpf.map.type = 'BPF_MAP_TYPE_HASH' and bpf.map.name = 'policy'`, true},
		{`bpf.prog.type = '' and bpf.prog.name = ''`, true},
	})
}

func TestNetFieldEvaluatorsLinux(t *testing.T) {
	runFieldTests(t, newEvent(event.Bind, map[string]params.Value{
		params.FD:         params.I64(int64(5)),
		params.SockFamily: params.U16(uint16(unix.AF_INET)),
		params.NetSIP:     params.IPAddr(net.IPv4zero.To4()),
		params.NetSport:   params.U16(uint16(4444)),
	}), []fieldTest{
		{`net.sip = 0.0.0.0 and net.sport = 4444`, true},
		{`net.dport = 4444`, false},
	})

	runFieldTests(t, newEvent(event.Connect, map[string]params.Value{
		params.FD:         params.I64(int64(5)),
		params.SockFamily: params.U16(uint16(unix.AF_INET)),
		params.NetDIP:     params.IPAddr(net.IPv4(172, 17, 0, 3).To4()),
		params.NetDport:   params.U16(uint16(443)),
	}), []fieldTest{
		{`net.dip = 172.17.0.3`, true},
		{`net.dport = 443`, true},
		{`net.family = 'AF_INET'`, true},
		{`net.family in ('AF_INET', 'AF_INET6')`, true},
		{`net.fd = 5`, true},
	})

	runFieldTests(t, newEvent(event.Accept, map[string]params.Value{
		params.FD:         params.I64(int64(6)),
		params.SockFamily: params.U16(uint16(unix.AF_INET)),
		params.NetSIP:     params.IPAddr(net.IPv4(127, 0, 0, 1).To4()),
		params.NetSport:   params.U16(uint16(80)),
	}), []fieldTest{
		{`net.sip = 127.0.0.1`, true},
		{`net.sport = 80`, true},
	})

	runFieldTests(t, newEvent(event.Connect, map[string]params.Value{
		params.FD:         params.I64(int64(7)),
		params.SockFamily: params.U16(uint16(unix.AF_UNIX)),
		params.SockPath:   params.Str("/tmp/app.sock"),
	}), []fieldTest{
		{`net.unix_path = '/tmp/app.sock'`, true},
		{`net.family = 'AF_UNIX'`, true},
	})
}

func TestMemFieldEvaluatorsLinux(t *testing.T) {
	runFieldTests(t, newEvent(event.Mmap, map[string]params.Value{
		params.FilePath:       params.Str("/tmp/evil.so"),
		params.MemBaseAddress: params.U64(uint64(8192)),
		params.MemRegionSize:  params.U64(uint64(8192)),
		params.MemProtect:     params.U32(uint32(unix.PROT_WRITE | unix.PROT_EXEC)),
		params.MmapFlags:      params.U32(uint32(unix.MAP_PRIVATE)),
		params.FD:             params.I64(int64(3)),
		params.MmapOffset:     params.U64(uint64(0)),
	}), []fieldTest{
		{`mem.address = 8192`, true},
		{`mem.size = 8192`, true},
		{`mem.protection intersects ('PROT_WRITE', 'PROT_EXEC')`, true},
		{`mem.protection in ('PROT_READ')`, false},
		{`mem.mmap.flags in ('MAP_PRIVATE')`, true},
		{`mem.mmap.fd = 3`, true},
		{`mem.mmap.offset = 0`, true},
		{`file.path = '/tmp/evil.so'`, true},
	})

	runFieldTests(t, newEvent(event.Mprotect, map[string]params.Value{
		params.FilePath:   params.Str("/tmp/evil.so"),
		params.MemProtect: params.U32(uint32(unix.PROT_READ | unix.PROT_EXEC)),
		params.OldProtect: params.I64(int64(unix.PROT_READ | unix.PROT_WRITE)),
	}), []fieldTest{
		{`mem.protection in ('PROT_EXEC') and mem.protection.old in ('PROT_WRITE')`, true},
		{`mem.protection in ('PROT_WRITE') or mem.protection.old in ('PROT_EXEC')`, false},
		{`file.name = 'evil.so'`, true},
	})
	// the kernel tells nothing about memory that isn't there
	runFieldTests(t, newEvent(event.Mprotect, map[string]params.Value{
		params.MemProtect: params.U32(uint32(unix.PROT_EXEC)),
	}), []fieldTest{
		{`mem.protection.old in ('PROT_NONE')`, false},
	})

	runFieldTests(t, newEvent(event.ProcessVMRead, map[string]params.Value{
		params.TargetProcessID: params.I32(int32(99)),
		params.MemBaseAddress:  params.U64(uint64(4096)),
		params.MemRegionSize:   params.U64(uint64(16)),
	}), []fieldTest{
		{`mem.target.pid = 99`, true},
		{`file.path = ''`, true},
	})

	runFieldTests(t, newEvent(event.ProcessVMWrite, map[string]params.Value{
		params.TargetProcessID: params.I32(int32(77)),
		params.MemBaseAddress:  params.U64(uint64(4096)),
	}), []fieldTest{
		{`mem.target.pid = 77`, true},
	})

	runFieldTests(t, newEvent(event.MemfdCreate, map[string]params.Value{
		params.MemfdName: params.Str("payload"),
	}), []fieldTest{
		{`memfd.name = 'payload'`, true},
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

func TestCallstackFieldEvaluatorsLinux(t *testing.T) {
	evt := newEvent(event.Connect, nil)
	evt.Callstack = callstack.Callstack{
		{Addr: 0x55d0a0001010, Module: "/usr/bin/app", Symbol: "main", Offset: 0x10, Protection: "RX"},
		{Addr: 0x7f0000001000, Module: "unbacked", Symbol: "?", Protection: "RWX", Guessed: true},
		{Addr: 0x7f0000200100, Module: "/opt/lib/libnet.so", Symbol: "net_open", Offset: 0x100, Protection: "RX"},
		{Addr: 0x7f0000100017, Module: "/usr/lib/libc.so.6", Symbol: "connect", Offset: 0x17, Protection: "RX"},
	}
	runFieldTests(t, evt, []fieldTest{
		{`thread.callstack.summary = 'libc.so.6|libnet.so|unbacked|app'`, true},
		{`thread.callstack.detail contains 'unbacked!? (guessed)|0x55d0a0001010 /usr/bin/app!main+0x10'`, true},
		{`thread.callstack.modules in ('/opt/lib/libnet.so')`, true},
		{`base(thread.callstack.modules[3]) = 'libc.so.6'`, true},
		{`thread.callstack.modules[9] = ''`, true},
		{`thread.callstack.symbols in ('libc.so.6!connect')`, true},
		{`thread.callstack.symbols[2] = 'net_open'`, true},
		{`thread.callstack.protections in ('RWX')`, true},
		{`thread.callstack.protections in ('WX')`, false},
		{`thread.callstack.is_unbacked`, true},
		{`thread.callstack.addresses in ('7f0000100017')`, true},
		{`thread.callstack.final_user_module.name = 'libnet.so'`, true},
		{`thread.callstack.final_user_module.path = '/opt/lib/libnet.so'`, true},
		{`thread.callstack.final_user_symbol.name = 'net_open'`, true},
		{`foreach(thread._callstack, $frame, $frame.is_unbacked and $frame.protection = 'RWX')`, true},
		{`foreach(thread._callstack, $frame, $frame.module = '/usr/lib/libc.so.6' and $frame.offset = 23)`, true},
		{`foreach(thread._callstack, $frame, $frame.symbol = '/usr/lib/libc.so.6!connect' and $frame.address = '7f0000100017')`, true},
	})

	// the rules can't tell whether there is no callstack or whether nothing is known about it
	evt.Callstack = nil
	runFieldTests(t, evt, []fieldTest{
		{`thread.callstack.is_unbacked`, false},
		{`thread.callstack.final_user_module.name = ''`, true},
		{`thread.callstack.modules in ('/usr/lib/libc.so.6')`, false},
		{`foreach(thread._callstack, $frame, $frame.address != '')`, false},
	})
}

func TestDefaultAndMissingValues(t *testing.T) {
	runFieldTests(t, &event.Event{Type: event.Execve, PID: 7}, []fieldTest{
		{`evt.retval = 0`, true},
		{`ps.signal = ''`, true},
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
	truncated := func(flags uint32) *event.Event {
		return newEvent(event.Openat, map[string]params.Value{params.Truncated: params.U32(flags)})
	}
	runFieldTests(t, truncated(1), []fieldTest{{`evt.arg[truncated] = 'TRUNCATED'`, true}})
	runFieldTests(t, truncated(3), []fieldTest{{`evt.arg[truncated] contains 'UNREADABLE'`, true}})
	runFieldTests(t, newEvent(event.Openat, nil), []fieldTest{{`evt.arg[truncated] = 'TRUNCATED'`, false}})
}

// TestEveryLinuxEventType checks the fields are served for each event the
// eBPF source emits.
func TestEveryLinuxEventType(t *testing.T) {
	str := func(name, value string) map[string]params.Value {
		return map[string]params.Value{name: params.Str(value)}
	}
	path := str(params.FilePath, "/tmp/x")
	tests := map[event.Type]struct {
		values map[string]params.Value
		expr   string
	}{
		event.Execve:         {str(params.Exe, "/bin/bash"), `evt.name = 'execve' and ps.name = 'bash'`},
		event.Exit:           {map[string]params.Value{params.Retval: params.I64(int64(0))}, `evt.name = 'exit' and evt.retval = 0`},
		event.Clone:          {map[string]params.Value{params.CloneFlags: params.U64(uint64(unix.SIGCHLD))}, `evt.name = 'clone' and ps.clone_flags in ('SIGCHLD')`},
		event.Openat:         {path, `file.path = '/tmp/x'`},
		event.Unlink:         {path, `file.name = 'x'`},
		event.Rename:         {str(params.FileNewPath, "/tmp/y"), `file.path.target = '/tmp/y'`},
		event.Mkdir:          {map[string]params.Value{params.FileMode: params.I64(int64(0o777))}, `file.mode = '0777'`},
		event.Rmdir:          {path, `file.path = '/tmp/x'`},
		event.Symlink:        {str(params.LinkTarget, "/etc/passwd"), `file.path.target = '/etc/passwd'`},
		event.Chmod:          {map[string]params.Value{params.FileMode: params.I64(int64(0o4755))}, `file.mode = '04755'`},
		event.Chown:          {map[string]params.Value{params.FileUID: params.I64(0)}, `file.uid = 0`},
		event.Chroot:         {path, `file.path = '/tmp/x'`},
		event.Mount:          {str(params.MountType, "overlay"), `mount.type = 'overlay'`},
		event.Dup:            {map[string]params.Value{params.NewFD: params.I64(int64(2))}, `file.fd.target = 2`},
		event.Pipe:           {map[string]params.Value{params.FileFlags: params.U32(unix.O_CLOEXEC)}, `file.flags in ('O_CLOEXEC')`},
		event.Bind:           {map[string]params.Value{params.NetSport: params.U16(uint16(4444))}, `net.sport = 4444`},
		event.Connect:        {map[string]params.Value{params.NetDport: params.U16(uint16(443))}, `net.dport = 443`},
		event.Accept:         {map[string]params.Value{params.NetSport: params.U16(uint16(80))}, `net.sport = 80`},
		event.DNSLookup:      {str(params.DNSName, "example.org"), `dns.name = 'example.org'`},
		event.Mmap:           {map[string]params.Value{params.MemRegionSize: params.U64(uint64(4096))}, `mem.size = 4096`},
		event.Munmap:         {map[string]params.Value{params.MemBaseAddress: params.U64(uint64(4096))}, `mem.address = 4096`},
		event.Mprotect:       {map[string]params.Value{params.MemProtect: params.U32(uint32(unix.PROT_EXEC))}, `mem.protection in ('PROT_EXEC')`},
		event.MemfdCreate:    {str(params.MemfdName, "x"), `memfd.name = 'x'`},
		event.ProcessVMRead:  {map[string]params.Value{params.TargetProcessID: params.I32(int32(9))}, `mem.target.pid = 9`},
		event.ProcessVMWrite: {map[string]params.Value{params.TargetProcessID: params.I32(int32(8))}, `mem.target.pid = 8`},
		event.InitModule:     {str(params.ModuleParams, "debug=1"), `module.params = 'debug=1'`},
		event.DeleteModule:   {str(params.ModuleName, "dummy"), `module.name = 'dummy'`},
		event.BPF:            {map[string]params.Value{params.BPFCmd: params.U32(unix.BPF_PROG_LOAD)}, `bpf.cmd = 'BPF_PROG_LOAD'`},
		event.Setuid:         {map[string]params.Value{params.NewUID: params.I64(0)}, `ps.setuid.uid = 0`},
		event.Setgid:         {map[string]params.Value{params.NewGID: params.I64(0)}, `ps.setgid.gid = 0`},
		event.Setsid:         {map[string]params.Value{params.Retval: params.I64(int64(4242))}, `evt.name = 'setsid' and evt.retval = 4242`},
		event.Capset:         {map[string]params.Value{params.CapEffective: params.U64(1 << unix.CAP_BPF)}, `ps.capset.effective in ('CAP_BPF')`},
		event.Seccomp:        {map[string]params.Value{params.SeccompOperation: params.U32(unix.SECCOMP_SET_MODE_STRICT)}, `ps.seccomp.operation = 'SECCOMP_SET_MODE_STRICT'`},
		event.Keyctl:         {map[string]params.Value{params.KeyctlOperation: params.I32(unix.KEYCTL_SEARCH)}, `ps.keyctl.operation = 'KEYCTL_SEARCH'`},
		event.Kill:           {map[string]params.Value{params.Signal: params.I32(int32(unix.SIGTERM))}, `ps.signal = 'SIGTERM'`},
		event.Ptrace:         {map[string]params.Value{params.PtraceRequest: params.I32(unix.PTRACE_ATTACH)}, `ps.ptrace.request = 'PTRACE_ATTACH'`},
		event.Prctl:          {map[string]params.Value{params.PrctlOption: params.I32(unix.PR_SET_NAME)}, `ps.prctl.option = 'PR_SET_NAME'`},
	}
	for _, typ := range event.AllTypes() {
		if typ.OnlyState() {
			continue
		}
		t.Run(typ.String(), func(t *testing.T) {
			tt, ok := tests[typ]
			require.True(t, ok, "no expression for the event")
			evt := newEvent(typ, tt.values)
			evt.PS = linuxProcess()
			assert.True(t, evalExpr(t, tt.expr, evt), tt.expr)
		})
	}
}
