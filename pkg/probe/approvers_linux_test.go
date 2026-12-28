//go:build linux && !integration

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
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/approver"
	"github.com/rabbitstack/fibratus/internal/ebpf/approver/approvertest"
	"github.com/rabbitstack/fibratus/internal/ebpf/ebpftest"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// These build the records of syscalls. The paths are the ones the kernel has resolved,
// unless the call has failed.

func syscallRecord(typ event.Type, ret int64, pars ...any) ebpftest.Record {
	r := newRecord(typ, testPID, 1, second, "sh", pars...)
	r.Header.Ret = ret
	if ret < 0 {
		r.Header.Flags |= ebpf.FlagUserPath
	}
	return r
}

func openRecord(path string, flags uint64) ebpftest.Record {
	return syscallRecord(event.Openat, 3, path, int32(unix.AT_FDCWD), flags, int32(-1))
}

func failedOpenRecord(path string) ebpftest.Record {
	return syscallRecord(event.Openat, -int64(unix.ENOENT), path, int32(unix.AT_FDCWD), uint64(0), int32(-1))
}

func renameRecord(ret int64, path, target string) ebpftest.Record {
	return syscallRecord(event.Rename, ret, path, target, int32(unix.AT_FDCWD), int32(unix.AT_FDCWD), uint32(0))
}

func symlinkRecord(ret int64, path, target string) ebpftest.Record {
	return syscallRecord(event.Symlink, ret, path, target, int32(unix.AT_FDCWD))
}

// endpoints returns the parameters of a socket with the given ports.
func endpoints(family, dport, sport uint16) []any {
	switch family {
	case unix.AF_INET:
		return []any{family, uint32(0x0100007f), dport, uint32(0x0100007f), sport}
	case unix.AF_INET6:
		return []any{family, make([]byte, 16), dport, make([]byte, 16), sport}
	}
	return []any{family}
}

func connectRecord(family, dport, sport uint16, path string) ebpftest.Record {
	return syscallRecord(event.Connect, 0, append(endpoints(family, dport, sport), path, int32(3))...)
}

func acceptRecord(family, dport, sport uint16, path string) ebpftest.Record {
	return syscallRecord(event.Accept, 4, append(endpoints(family, dport, sport), path, int32(3), uint32(0))...)
}

func dupRecord(ret int64, path string, family uint16) ebpftest.Record {
	return syscallRecord(event.Dup, ret, append([]any{path, int32(5), uint32(0)}, endpoints(family, 443, 4444)...)...)
}

func mapRecord(path string, prot, flags uint32) ebpftest.Record {
	return syscallRecord(event.Mmap, 0x7f0000000000, path, uint64(0x7f0000000000), uint64(4096), prot, flags, int32(3), uint64(0))
}

func protectRecord(path string, prot uint32, old int32) ebpftest.Record {
	return syscallRecord(event.Mprotect, 0, path, uint64(0x7f0000000000), uint64(4096), prot, old)
}

func signalRecord(signal int32) ebpftest.Record {
	return syscallRecord(event.Kill, 0, int32(1), signal)
}

func ptraceRecord(request int32) ebpftest.Record {
	return syscallRecord(event.Ptrace, 0, request, int32(1), uint64(0), uint64(0))
}

func prctlRecord(option int32) ebpftest.Record {
	return syscallRecord(event.Prctl, 0, option, uint64(0), uint64(0), uint64(0), uint64(0))
}

func bpfRecord(cmd uint32) ebpftest.Record {
	return syscallRecord(event.BPF, 0, cmd, uint32(0), "", uint32(0), "")
}

// attributesOf returns the attributes that the programs check before they submit the
// record.
func attributesOf(r ebpftest.Record) approvertest.Event {
	evt := approvertest.Event{approver.Retval: r.Header.Ret}
	port := func(family uint16, v any) int64 {
		if family == unix.AF_INET || family == unix.AF_INET6 {
			return int64(v.(uint16))
		}
		return 0
	}
	switch event.Type(r.Header.Type) {
	case event.Openat:
		evt[approver.FilePath], evt[approver.FileFlags] = r.Params[0], r.Params[2]
	case event.Unlink, event.Rmdir, event.Mkdir:
		evt[approver.FilePath] = r.Params[0]
	case event.Rename:
		evt[approver.FilePath], evt[approver.FilePathTarget] = r.Params[0], r.Params[1]
	case event.Symlink:
		evt[approver.FilePath] = r.Params[0]
		if target := r.Params[1].(string); strings.HasPrefix(target, "/") {
			evt[approver.FilePathTarget] = target
		}
	case event.Dup:
		evt[approver.FilePath], evt[approver.FDTarget] = r.Params[0], max(r.Header.Ret, 0)
		evt[approver.NetFamily] = int64(r.Params[3].(uint16))
	case event.Mmap:
		evt[approver.FilePath] = r.Params[0]
		evt[approver.MemProtection], evt[approver.MmapFlags] = uint64(r.Params[3].(uint32)), uint64(r.Params[4].(uint32))
	case event.Mprotect:
		evt[approver.FilePath], evt[approver.MemProtection] = r.Params[0], uint64(r.Params[3].(uint32))
	case event.Connect, event.Accept:
		family := r.Params[0].(uint16)
		evt[approver.NetFamily] = int64(family)
		if len(r.Params) > 5 {
			evt[approver.NetDport], evt[approver.NetSport] = port(family, r.Params[2]), port(family, r.Params[4])
			evt[approver.NetUnixPath] = r.Params[5]
		} else {
			evt[approver.NetDport], evt[approver.NetSport] = int64(0), int64(0)
			evt[approver.NetUnixPath] = r.Params[1]
		}
	case event.Kill:
		evt[approver.Signal] = int64(r.Params[1].(int32))
	case event.Ptrace:
		evt[approver.PtraceRequest] = int64(r.Params[0].(int32))
	case event.Prctl:
		evt[approver.PrctlOption] = int64(r.Params[0].(int32))
	case event.BPF:
		evt[approver.BPFCmd] = int64(r.Params[0].(uint32))
	}
	return evt
}

// ruleTest has both sides of a set of rules: the rules themselves, and what the programs
// make of them.
type ruleTest struct {
	rules []filter.Filter
	table *approver.Table
}

func newRuleTest(t testing.TB, conditions ...string) *ruleTest {
	t.Helper()
	rs := rules.NewRuleSet(nil)
	rt := &ruleTest{}
	for i, cond := range conditions {
		id := strconv.Itoa(i)
		require.NoError(t, rs.AddRule(&policy.RuleDef{ID: policy.RuleID(id), Name: id, Condition: cond}, nil), cond)
		f, err := filter.New(cond)
		require.NoError(t, err, cond)
		rt.rules = append(rt.rules, f)
	}
	events := make(map[uint16][]approver.Approver)
	for typ := range rules.DefaultApproverCaps().Events {
		if rs.ContainsEventType(typ) {
			events[uint16(typ)] = kernelApprovers(rs.GetApprovers(), typ)
		}
	}
	var err error
	rt.table, err = approver.Compile(events)
	require.NoError(t, err)
	return rt
}

var testClock = ebpf.NewClock()

// matches tells whether any rule matches the event.
func (rt *ruleTest) matches(t testing.TB, r ebpftest.Record) bool {
	t.Helper()
	evt := &event.Event{}
	require.NoError(t, evt.Parse(r.Decode(t), &event.ParamDecoder{}, testClock))
	return slices.ContainsFunc(rt.rules, func(f filter.Filter) bool { return f.Eval(evt) })
}

// approves tells whether the programs report the event.
func (rt *ruleTest) approves(r ebpftest.Record) bool {
	return approvertest.Approves(rt.table, r.Header.Type, attributesOf(r))
}

func TestKernelApprovers(t *testing.T) {
	type records []ebpftest.Record
	const creates, rdwr = uint64(unix.O_CREAT), uint64(unix.O_RDWR)
	tests := []struct {
		condition string
		matched   records
		rejected  records
	}{
		{"evt.name = 'openat' and file.path = '/etc/passwd'",
			records{openRecord("/etc/passwd", 0), failedOpenRecord("/etc/../etc/passwd")},
			records{openRecord("/etc/passwd-", 0), openRecord("/etc/Passwd", 0), openRecord("", 0), failedOpenRecord("/etc/passw")}},
		{"evt.name = 'openat' and file.path ~= '/etc/passwd'",
			records{openRecord("/etc/Passwd", 0)}, records{openRecord("/etc/passwd-", 0)}},
		{"evt.name = 'openat' and file.path in ('/a', '/b')",
			records{openRecord("/a", 0), openRecord("/b", 0)}, records{openRecord("/A", 0), openRecord("/a/b", 0)}},
		{"evt.name = 'openat' and file.path iin ('/a', '/b')",
			records{openRecord("/A", 0)}, records{openRecord("/ab", 0)}},
		{"evt.name = 'openat' and file.path startswith '/etc/'",
			records{openRecord("/etc/x", 0)}, records{openRecord("/etc", 0), openRecord("/ETC/x", 0), openRecord("/x/etc/y", 0)}},
		{"evt.name = 'openat' and file.path istartswith ('/etc/', '/usr')",
			records{openRecord("/ETC/x", 0), openRecord("/USR", 0)}, records{openRecord("/var/etc/x", 0)}},
		{"evt.name = 'openat' and file.path endswith '.so'",
			records{openRecord("/lib/a.so", 0)}, records{openRecord("/lib/a.so.1", 0), openRecord("/lib/a.SO", 0)}},
		{"evt.name = 'openat' and file.path iendswith '.so'",
			records{openRecord("/lib/a.SO", 0)}, records{openRecord("/lib/a.so.1", 0)}},
		{"evt.name = 'openat' and file.path contains 'ssh'",
			records{openRecord("/root/.ssh/x", 0)}, records{openRecord("/root/.SSH/x", 0), openRecord("/s/s/h", 0)}},
		{"evt.name = 'openat' and file.path icontains 'ssh'",
			records{openRecord("/root/.SSH/x", 0)}, records{openRecord("/s/s/h", 0)}},
		{"evt.name = 'openat' and file.path matches ('/home/*/.ssh/*', '/proc/?/mem')",
			records{openRecord("/home/a/.ssh/x", 0), openRecord("/proc/1/mem", 0)},
			records{openRecord("/home/a/ssh/x", 0), openRecord("/proc/12/mem", 0), openRecord("/HOME/a/.ssh/x", 0)}},
		{"evt.name = 'openat' and file.path imatches '/home/*/.ssh/*'",
			records{openRecord("/HOME/a/.ssh/x", 0)}, records{openRecord("/home/a/ssh/x", 0)}},
		// the operands of the other operators have no wildcards
		{"evt.name = 'openat' and file.path startswith '/tmp/*?'",
			records{openRecord("/tmp/*?x", 0)}, records{openRecord("/tmp/abc", 0)}},

		{"evt.name = 'openat' and file.name = 'passwd'",
			records{openRecord("/etc/passwd", 0), openRecord("passwd", 0)},
			records{openRecord("/etc/passwd-", 0), openRecord("/etc/xpasswd", 0), openRecord("/passwd/x", 0)}},
		{"evt.name = 'openat' and file.name matches 'id_*'",
			records{openRecord("/root/id_rsa", 0)}, records{openRecord("/root/rsa_id_", 0), openRecord("", 0)}},
		{"evt.name = 'openat' and file.name = '.'",
			records{openRecord("", 0)}, records{openRecord("/etc", 0)}},
		{"evt.name = 'openat' and file.name = '/'",
			records{openRecord("/", 0)}, records{openRecord("/etc", 0)}},
		{"evt.name = 'openat' and file.extension in ('.sh', '.py')",
			records{openRecord("/tmp/x.sh", 0), openRecord("/tmp/x.y.py", 0)}, records{openRecord("/tmp/x.sh.bak", 0), openRecord("/sh", 0)}},
		{"evt.name = 'openat' and file.path.stem = '/lib/libc'",
			records{openRecord("/lib/libc.so", 0), openRecord("/lib/libc", 0)}, records{openRecord("/lib/libcap.so", 0)}},

		{"evt.name = 'openat' and file.flags in ('O_CREAT', 'O_TRUNC')",
			records{openRecord("/x", creates), openRecord("/x", unix.O_TRUNC|unix.O_WRONLY)}, records{openRecord("/x", rdwr), openRecord("/x", unix.O_EXCL)}},
		{"evt.name = 'openat' and file.flags intersects ('O_CREAT', 'O_RDWR')",
			records{openRecord("/x", creates|rdwr|unix.O_EXCL)}, records{openRecord("/x", creates), openRecord("/x", rdwr)}},
		{"evt.name = 'openat' and file.flags iin ('o_rdonly')",
			records{openRecord("/x", 0), openRecord("/x", creates)}, records{openRecord("/x", creates|rdwr), openRecord("/x", 3)}},
		{"evt.name = 'openat' and file.flags matches 'O_*SYNC'",
			records{openRecord("/x", unix.O_SYNC), openRecord("/x", unix.O_DSYNC), openRecord("/x", unix.O_ASYNC)}, records{openRecord("/x", unix.O_DIRECT)}},
		{"evt.name = 'openat' and file.flags in ('O_TMPFILE')",
			records{openRecord("/x", unix.O_TMPFILE|rdwr)}, records{openRecord("/x", unix.O_DIRECTORY)}},
		{"evt.name = 'openat' and file.path startswith '/etc' and file.flags in ('O_WRONLY', 'O_RDWR')",
			records{openRecord("/etc/x", rdwr)}, records{openRecord("/etc/x", 0), openRecord("/usr/x", rdwr)}},

		{"evt.name = 'openat' and evt.retval < 0",
			records{failedOpenRecord("/x")}, records{openRecord("/x", 0)}},
		{"evt.name = 'openat' and evt.retval >= 0 and evt.retval != 4",
			records{openRecord("/x", 0)}, records{failedOpenRecord("/x"), syscallRecord(event.Openat, 4, "/x", int32(0), uint64(0), int32(-1))}},
		{"evt.name = 'openat' and evt.retval in ('-2')",
			records{failedOpenRecord("/x")}, records{openRecord("/x", 0)}},

		{"evt.name = 'rename' and file.path startswith '/a' and file.path.target = '/b'",
			records{renameRecord(0, "/a1", "/b")}, records{renameRecord(0, "/a1", "/c"), renameRecord(0, "/b", "/b")}},
		{"evt.name = 'symlink' and file.path.target = '/etc/passwd'",
			records{symlinkRecord(0, "/tmp/x", "/etc/passwd"), symlinkRecord(0, "/etc/x", "passwd"), symlinkRecord(0, "/tmp/x", "/etc//passwd")},
			records{symlinkRecord(0, "/etc/passwd", "/tmp/x")}},
		{"evt.name in ('unlink', 'rmdir', 'mkdir') and file.name = 'x'",
			records{
				syscallRecord(event.Unlink, 0, "/x", int32(0)), syscallRecord(event.Rmdir, 0, "/a/x", int32(0)),
				syscallRecord(event.Mkdir, 0, "/x", int32(0), int32(0o755)),
			},
			records{
				syscallRecord(event.Unlink, 0, "/y", int32(0)), syscallRecord(event.Rmdir, 0, "/x/y", int32(0)),
				syscallRecord(event.Mkdir, 0, "/xx", int32(0), int32(0o755)),
			}},
		{"evt.name = 'dup' and file.fd.target in (0, 1, 2) and net.family in ('AF_INET', 'AF_INET6')",
			records{dupRecord(0, "socket:[1]", unix.AF_INET), dupRecord(2, "socket:[1]", unix.AF_INET6), dupRecord(-9, "socket:[1]", unix.AF_INET)},
			records{dupRecord(3, "socket:[1]", unix.AF_INET), dupRecord(0, "/dev/null", 0), dupRecord(0, "socket:[1]", unix.AF_UNIX)}},

		{"evt.name = 'mmap' and mem.protection intersects ('PROT_WRITE', 'PROT_EXEC')",
			records{mapRecord("", unix.PROT_READ|unix.PROT_WRITE|unix.PROT_EXEC, 0)}, records{mapRecord("", unix.PROT_EXEC, 0), mapRecord("", 0, 0)}},
		{"evt.name = 'mmap' and mem.protection in ('PROT_NONE')",
			records{mapRecord("", 0, 0)}, records{mapRecord("", unix.PROT_READ, 0)}},
		{"evt.name = 'mmap' and mem.mmap.flags in ('MAP_SHARED') and file.path endswith '.so'",
			records{mapRecord("/a.so", 0, unix.MAP_SHARED|unix.MAP_FIXED)}, records{mapRecord("/a.so", 0, unix.MAP_PRIVATE), mapRecord("/a", 0, unix.MAP_SHARED)}},

		{"evt.name = 'mprotect' and mem.protection in ('PROT_EXEC') and mem.protection.old in ('PROT_WRITE')",
			records{protectRecord("", unix.PROT_READ|unix.PROT_EXEC, unix.PROT_READ|unix.PROT_WRITE)},
			records{protectRecord("", unix.PROT_READ, unix.PROT_READ|unix.PROT_WRITE)}},
		{"evt.name = 'mprotect' and file.name startswith 'libc'",
			records{protectRecord("/lib/libc.so.6", unix.PROT_WRITE, unix.PROT_READ)}, records{protectRecord("", unix.PROT_WRITE, unix.PROT_READ)}},

		{"evt.name = 'connect' and net.family in ('AF_INET', 'AF_INET6') and net.dport != 0",
			records{connectRecord(unix.AF_INET, 443, 0, ""), connectRecord(unix.AF_INET6, 1, 0, "")},
			records{connectRecord(unix.AF_INET, 0, 1, ""), connectRecord(unix.AF_UNIX, 0, 0, "/run/x")}},
		{"evt.name = 'connect' and net.dport in (80, 443) and net.sport > 1024",
			records{connectRecord(unix.AF_INET, 443, 40000, "")}, records{connectRecord(unix.AF_INET, 443, 0, ""), connectRecord(unix.AF_INET, 81, 40000, "")}},
		{"evt.name = 'accept' and net.unix_path startswith '/run/'",
			records{acceptRecord(unix.AF_UNIX, 0, 0, "/run/docker.sock")}, records{acceptRecord(unix.AF_UNIX, 0, 0, "/tmp//x"), acceptRecord(unix.AF_INET, 1, 2, "")}},

		{"evt.name = 'kill' and ps.signal = 'SIGKILL'",
			records{signalRecord(9)}, records{signalRecord(15), signalRecord(0), signalRecord(-1)}},
		{"evt.name = 'ptrace' and ps.ptrace.request in ('PTRACE_ATTACH', 'PTRACE_SEIZE')",
			records{ptraceRecord(unix.PTRACE_ATTACH), ptraceRecord(unix.PTRACE_SEIZE)}, records{ptraceRecord(unix.PTRACE_CONT), ptraceRecord(12345)}},
		{"evt.name = 'prctl' and ps.prctl.option startswith 'PR_CAP'",
			records{prctlRecord(unix.PR_CAPBSET_DROP), prctlRecord(unix.PR_CAP_AMBIENT)}, records{prctlRecord(unix.PR_SET_NAME)}},

		{"evt.name = 'bpf' and bpf.cmd in ('BPF_PROG_LOAD', 'BPF_MAP_CREATE')",
			records{bpfRecord(unix.BPF_PROG_LOAD), bpfRecord(unix.BPF_MAP_CREATE)}, records{bpfRecord(unix.BPF_MAP_LOOKUP_ELEM), bpfRecord(1000)}},

		// all of the alternatives have to be reported, and a negation says nothing
		{"evt.name = 'openat' and (file.path = '/a' or file.name = 'b')",
			records{openRecord("/a", 0), openRecord("/x/b", 0)}, records{openRecord("/c", 0)}},
		{"evt.name = 'openat' and file.path startswith '/a' and not (file.path endswith 'b')",
			records{openRecord("/a", 0)}, records{openRecord("/b", 0)}},
	}
	for _, tt := range tests {
		t.Run(tt.condition, func(t *testing.T) {
			rt := newRuleTest(t, tt.condition)
			for _, r := range tt.matched {
				assert.True(t, rt.matches(t, r), "%+v doesn't match", r.Params)
				assert.True(t, rt.approves(r), "%+v is rejected", r.Params)
			}
			for _, r := range tt.rejected {
				assert.False(t, rt.matches(t, r), "%+v matches", r.Params)
				assert.False(t, rt.approves(r), "%+v is approved", r.Params)
			}
		})
	}
}

// The programs report what they are unable to judge.
func TestKernelApproversInDoubt(t *testing.T) {
	tests := []struct {
		conditions []string
		record     ebpftest.Record
	}{
		{[]string{"evt.name = 'openat' and file.path = '/x'"}, failedOpenRecord("/y/../z")},
		{[]string{"evt.name = 'openat' and ps.exe = '/bin/x'"}, openRecord("/x", 0)},
		{[]string{"evt.name = 'openat' and file.path = '/x'", "evt.name = 'openat'"}, openRecord("/y", 0)},
		{[]string{"evt.name = 'openat' and evt.arg[file_path] = '/x'"}, openRecord("/y", 0)},
		// these may refer to a value without a name
		{[]string{"evt.name = 'kill' and ps.signal = '33'"}, signalRecord(9)},
		{[]string{"evt.name = 'openat' and file.flags in ('0x800000', 'O_CREAT')"}, openRecord("/x", 0)},
	}
	for _, tt := range tests {
		rt := newRuleTest(t, tt.conditions...)
		assert.True(t, rt.approves(tt.record), tt.conditions)
	}
}

func TestKernelApproversOfTypeWithoutRules(t *testing.T) {
	assert.Empty(t, kernelApprovers(nil, event.Openat))
	rs := rules.NewRuleSet(nil)
	require.NoError(t, rs.AddRule(&policy.RuleDef{ID: "r", Name: "r", Condition: "evt.name = 'openat' and file.path = '/x'"}, nil))
	assert.Len(t, kernelApprovers(rs.GetApprovers(), event.Openat), 1)
	assert.Empty(t, kernelApprovers(rs.GetApprovers(), event.Unlink))
	assert.Empty(t, kernelApprovers(rs.GetApprovers(), event.Execve))
}

// Every attribute that rules can be narrowed down by needs a translation.
func TestApproverAttributes(t *testing.T) {
	for typ, caps := range rules.DefaultApproverCaps().Events {
		for _, key := range caps.Keys[""] {
			attr, ok := approverAttributes[key.Name]
			require.True(t, ok, key.Name)
			if attr.param == "" {
				continue
			}
			i := slices.IndexFunc(event.GetTypeInfo(typ).Params, func(p params.ParamInfo) bool { return p.Name == attr.param })
			require.GreaterOrEqual(t, i, 0, "%s lacks %s", typ, attr.param)
			p := event.GetTypeInfo(typ).Params[i]
			assert.True(t, p.Enum != nil || p.Flags != nil, "%s of %s has no names", attr.param, typ)
		}
	}
}

// The programs don't check an attribute without a table, so there have to be enough for
// rules that make use of all attributes of all types.
func TestApproverTablesSuffice(t *testing.T) {
	caps := rules.DefaultApproverCaps().Events
	var conditions []string
	for typ, c := range caps {
		cond := fmt.Sprintf("evt.name = '%s'", typ)
		for _, key := range c.Keys[""] {
			operand := "1"
			if param := approverAttributes[key.Name].param; param != "" {
				operand = firstName(paramOf(typ, param))
			}
			cond += " and " + comparison(key.Name, "=", operand)
		}
		conditions = append(conditions, cond)
	}
	table := newRuleTest(t, conditions...).table
	for typ, c := range caps {
		for _, key := range c.Keys[""] {
			assert.NotZero(t, table.Filters[typ].Tables[approverAttributes[key.Name].Attribute], "%s of %s", key.Name, typ)
		}
	}
}

// paramOf returns the parameter from the schema of the event type.
func paramOf(typ event.Type, name string) params.ParamInfo {
	schema := event.GetTypeInfo(typ).Params
	return schema[slices.IndexFunc(schema, func(p params.ParamInfo) bool { return p.Name == name })]
}

// firstName returns the name of the lowest value the parameter may have.
func firstName(p params.ParamInfo) string {
	if p.Flags != nil {
		return p.Flags[0].Name
	}
	return p.Enum[slices.Min(slices.Collect(maps.Keys(p.Enum)))]
}

var (
	numberOperators = []string{"=", "!=", "<", "<=", ">", ">=", "in"}
	stringOperators = []string{
		"=", "~=", "!=", "in", "iin", "startswith", "istartswith", "endswith", "iendswith",
		"contains", "icontains", "matches", "imatches", "intersects", "iintersects",
	}
)

// operatorsOf returns the operators that make sense for the field.
func operatorsOf(f fields.Field) []string {
	switch f.Type() {
	case params.Int64, params.Port, params.Uint16:
		return numberOperators
	case params.Slice:
		return stringOperators
	default:
		return stringOperators[:len(stringOperators)-2]
	}
}

// comparison returns the comparison of the field with the operands in the rule language.
func comparison(f fields.Field, op string, operands ...string) string {
	isNumber := len(operatorsOf(f)) == len(numberOperators)
	quoted := make([]string, len(operands))
	for i, o := range operands {
		if isNumber {
			quoted[i] = o
			continue
		}
		quoted[i] = "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`, "\n", `\n`).Replace(o) + "'"
	}
	switch op {
	case "=", "~=", "!=", "<", "<=", ">", ">=":
		return fmt.Sprintf("%s %s %s", f, op, quoted[0])
	}
	return fmt.Sprintf("%s %s (%s)", f, op, strings.Join(quoted, ", "))
}

// ruleGenerator makes random rules, and events that have a chance to match them.
type ruleGenerator struct{ *rand.Rand }

func pick[T any](g ruleGenerator, values ...T) T { return values[g.IntN(len(values))] }

func (g ruleGenerator) text(tokens ...string) string {
	var sb strings.Builder
	for range g.IntN(8) {
		sb.WriteString(pick(g, append(tokens, "/", "/", "a", "b", "A", ".", "\u00e9", "\u212a", "k")...))
	}
	return sb.String()
}

func (g ruleGenerator) path(ret int64) string {
	p := g.text()
	if ret < 0 {
		return p // spelled by the caller
	}
	// what the kernel yields is clean
	parts := strings.FieldsFunc(p, func(r rune) bool { return r == '/' })
	parts = slices.DeleteFunc(parts, func(s string) bool { return s == "." || s == ".." })
	if len(parts) == 0 {
		return pick(g, "", "/")
	}
	return "/" + strings.Join(parts, "/")
}

// nameOf returns a name of a value the parameter may have.
func (g ruleGenerator) nameOf(p params.ParamInfo) string {
	names := []string{"0", "33", "0x800000"}
	for _, name := range p.Enum {
		names = append(names, name)
	}
	for _, f := range p.Flags {
		names = append(names, f.Name)
	}
	if p.Name == params.FileFlags {
		names = append(names, "O_RDONLY", "O_WRONLY", "O_RDWR", "O_ACCMODE")
	}
	slices.Sort(names)
	return pick(g, names...)
}

func (g ruleGenerator) number(p params.ParamInfo) uint32 {
	if p.Flags != nil {
		var v uint32
		for range g.IntN(5) {
			v |= uint32(p.Flags[g.IntN(len(p.Flags))].Value)
		}
		return pick(g, v, v, v|1, v|3, v|1<<g.IntN(31))
	}
	var values []uint32
	for v := range p.Enum {
		values = append(values, v)
	}
	slices.Sort(values)
	return pick(g, pick(g, values...), pick(g, values...), 0, 33, ^uint32(0))
}

func (g ruleGenerator) port() uint16 { return pick[uint16](g, 0, 1, 80, 443, 65535) }

func (g ruleGenerator) operand(typ event.Type, f fields.Field, op string) string {
	if slices.Equal(operatorsOf(f), numberOperators) {
		return pick(g, "0", "1", "2", "3", "80", "443", "65535")
	}
	param := approverAttributes[f].param
	wild := strings.HasSuffix(op, "matches")
	if param == "" {
		if wild {
			return g.text("*", "*", "?")
		}
		return g.text("*", "?", `\`)
	}
	name := g.nameOf(paramOf(typ, param))
	if g.IntN(4) == 0 {
		name = strings.ToLower(name)
	}
	if strings.HasSuffix(op, "with") || strings.HasSuffix(op, "contains") {
		from := g.IntN(len(name))
		name = name[from : from+1+g.IntN(len(name)-from)]
	}
	if wild {
		i := g.IntN(len(name))
		name = name[:i] + pick(g, "*", "?") + name[i+g.IntN(2):]
	}
	return name
}

// condition returns a condition on the events of the type, and the fields in it.
func (g ruleGenerator) condition(typ event.Type) string {
	keys := rules.DefaultApproverCaps().Events[typ].Keys[""]
	compare := func() string {
		f := pick(g, keys...).Name
		op := pick(g, operatorsOf(f)...)
		operands := make([]string, 1+g.IntN(3))
		for i := range operands {
			operands[i] = g.operand(typ, f, op)
		}
		return pick(g, "", "", "", "not ") + "(" + comparison(f, op, operands...) + ")"
	}
	cond := compare()
	for range g.IntN(3) {
		cond = fmt.Sprintf("(%s %s %s)", cond, pick(g, "and", "or"), compare())
	}
	return fmt.Sprintf("evt.name = '%s' and %s", typ, cond)
}

// record returns an event of the type.
func (g ruleGenerator) record(typ event.Type) ebpftest.Record {
	ret := pick[int64](g, 0, 1, 3, -2, -13)
	param := func(name string) params.ParamInfo { return paramOf(typ, name) }
	family := func() uint16 {
		return pick(g, unix.AF_INET, unix.AF_INET6, unix.AF_UNIX, 0, uint16(g.number(param(params.SockFamily))))
	}
	var r ebpftest.Record
	switch typ {
	case event.Openat:
		r = openRecord(g.path(ret), uint64(g.number(param(params.FileFlags))))
	case event.Unlink, event.Rmdir:
		r = syscallRecord(typ, ret, g.path(ret), int32(0))
	case event.Mkdir:
		r = syscallRecord(typ, ret, g.path(ret), int32(0), int32(0))
	case event.Rename:
		r = renameRecord(ret, g.path(ret), g.path(ret))
	case event.Symlink:
		r = symlinkRecord(ret, g.path(ret), g.text())
	case event.Dup:
		r = dupRecord(ret, g.path(0), family())
	case event.Mmap:
		r = mapRecord(g.path(0), g.number(param(params.MemProtect)), g.number(param(params.MmapFlags)))
	case event.Mprotect:
		r = protectRecord(g.path(0), g.number(param(params.MemProtect)), int32(g.number(param(params.OldProtect))))
	case event.Connect:
		r = connectRecord(family(), g.port(), g.port(), g.text())
	case event.Accept:
		r = acceptRecord(family(), g.port(), g.port(), g.text())
	case event.Kill:
		r = signalRecord(int32(g.number(param(params.Signal))))
	case event.Ptrace:
		r = ptraceRecord(int32(g.number(param(params.PtraceRequest))))
	case event.Prctl:
		r = prctlRecord(int32(g.number(param(params.PrctlOption))))
	case event.BPF:
		r = bpfRecord(g.number(param(params.BPFCmd)))
	}
	r.Header.Ret = ret
	r.Header.Flags = 0
	if ret < 0 {
		r.Header.Flags = ebpf.FlagUserPath
	}
	return r
}

// approverTypes returns the types that have approvers in a fixed order.
func approverTypes() []event.Type {
	var types []event.Type
	for typ := range rules.DefaultApproverCaps().Events {
		types = append(types, typ)
	}
	slices.Sort(types)
	return types
}

// Whatever the rules are, the programs must not drop an event that one of them matches.
func TestKernelApproversKeepMatches(t *testing.T) {
	g := ruleGenerator{rand.New(rand.NewPCG(7, 7))}
	matched, rejected, total := 0, 0, 0
	for range 3000 {
		typ := pick(g, approverTypes()...)
		conditions := make([]string, 1+g.IntN(3))
		for i := range conditions {
			conditions[i] = g.condition(typ)
		}
		rt := newRuleTest(t, conditions...)
		for range 60 {
			r := g.record(typ)
			approved := rt.approves(r)
			if rt.matches(t, r) {
				matched++
				require.True(t, approved, "%s %q is rejected by %s", typ, r.Params, strings.Join(conditions, "\n"))
			}
			if !approved {
				rejected++
			}
			total++
		}
	}
	assert.Greater(t, matched, total/10)
	assert.Greater(t, rejected, total/10)
}

// FuzzKernelApprovers checks a single comparison. The indexes choose the field and the
// operator. All strings and numbers of the event are the same.
func FuzzKernelApprovers(f *testing.F) {
	f.Add(uint16(event.Openat), uint8(2), uint8(11), "/etc/*", "/etc/passwd", int64(0))
	f.Add(uint16(event.Rename), uint8(4), uint8(12), "\u212a*\ns?", "/k\nS\xff", int64(3))
	f.Add(uint16(event.Openat), uint8(1), uint8(5), "O_T", "/x", int64(0x410042))
	f.Add(uint16(event.Connect), uint8(2), uint8(0), "443", "", int64(443))
	f.Add(uint16(event.Mprotect), uint8(1), uint8(3), "PROT_EXEC", "/x", int64(5))
	f.Add(uint16(event.BPF), uint8(1), uint8(5), "BPF_PROG_", "", int64(5))
	f.Fuzz(func(t *testing.T, typ uint16, field, op uint8, operand, text string, number int64) {
		if strings.Contains(text, "\x00") || len(text) > 4096 || len(operand) > 200 {
			t.Skip()
		}
		evtType, types := event.Type(typ), approverTypes()
		if !slices.Contains(types, evtType) {
			evtType = types[int(typ)%len(types)]
		}
		keys := rules.DefaultApproverCaps().Events[evtType].Keys[""]
		key := keys[int(field)%len(keys)].Name
		operators := operatorsOf(key)
		operator := operators[int(op)%len(operators)]
		condition := fmt.Sprintf("evt.name = '%s' and %s", evtType, comparison(key, operator, operand))
		if _, err := filter.New(condition); err != nil {
			t.Skip() // the rule language can't express it
		}

		r := ruleGenerator{rand.New(rand.NewPCG(0, 0))}.record(evtType)
		r.Header.Ret = number
		for i, p := range r.Params {
			switch p.(type) {
			case string:
				r.Params[i] = text
			case uint64:
				r.Params[i] = uint64(number)
			case uint32:
				r.Params[i] = uint32(number)
			case int32:
				r.Params[i] = int32(number)
			}
		}
		if number < 0 {
			r.Header.Flags |= ebpf.FlagUserPath
		}
		rt := newRuleTest(t, condition)
		if rt.matches(t, r) && !rt.approves(r) {
			t.Fatalf("%q is rejected by %s", r.Params, condition)
		}
	})
}
