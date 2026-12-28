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

package probe

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// approverScenario has two calls of the same kind, given as Python statements. Only the
// second one meets the condition.
type approverScenario struct {
	condition string
	unwanted  string
	wanted    string
}

// fileScenarios returns a scenario for each field that stems from the path. The call has
// a placeholder for it.
func fileScenarios(call string) map[fields.Field]approverScenario {
	scenarios := make(map[fields.Field]approverScenario)
	for f, value := range map[fields.Field]string{
		fields.FilePath:      "DIR/wanted.x",
		fields.FilePathStem:  "DIR/wanted",
		fields.FileName:      "wanted.x",
		fields.FileExtension: ".x",
	} {
		scenarios[f] = approverScenario{
			condition: fmt.Sprintf("%s = '%s'", f, value),
			unwanted:  strings.ReplaceAll(call, "PATH", "'DIR/unwanted.y'"),
			wanted:    strings.ReplaceAll(call, "PATH", "'DIR/wanted.x'"),
		}
	}
	return scenarios
}

// fails returns the scenario in which only the call that fails is wanted.
func fails(succeeds, fails string) approverScenario {
	return approverScenario{"evt.retval < 0", succeeds, fails}
}

const approverPrelude = pythonPrelude + `
import json, struct
def connect(family, address, source=None, kind=socket.SOCK_DGRAM):
    with socket.socket(family, kind) as s:
        if source: s.bind(source)
        s.connect(address)
def accept(family, address, source=None):
    with socket.socket(family) as s, socket.socket(family) as c:
        for x in (s, c): x.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(address); s.listen()
        if source: c.bind(source)
        c.connect(address)
        s.accept()[0].close()
def accept_nothing():
    with socket.socket() as s:
        s.listen(); s.setblocking(False)
        fails(s.accept)
def dup_socket(family):
    with socket.socket(family) as s: os.close(os.dup(s.fileno()))
def dup_file(path):
    fd = os.open(path, os.O_CREAT)
    os.close(os.dup(fd)); os.close(fd)
def map_file(path):
    with open(path, "w+") as f:
        f.truncate(4096)
        mmap.mmap(f.fileno(), 4096).close()
libc.mmap.restype = ctypes.c_void_p
def protect(path, prot=1):
    fd = os.open(path, os.O_CREAT)
    mem = ctypes.c_void_p(libc.mmap(None, 4096, 1, 2, fd, 0)) # PROT_READ, MAP_PRIVATE
    assert libc.mprotect(mem, 4096, prot) == 0
    libc.munmap(mem, 4096); os.close(fd)
def attach():
    child = os.fork()
    if child == 0: time.sleep(60); os._exit(0)
    assert libc.ptrace(16, child, 0, 0) == 0
    os.waitpid(child, 0)
    os.kill(child, 9); os.waitpid(child, 0)
def bpf(cmd):
    return libc.syscall(321, cmd, ctypes.create_string_buffer(16), 16)
AF_INET, AF_UNIX, lo = socket.AF_INET, socket.AF_UNIX, "127.0.0.1"
for line in sys.stdin:
    exec(json.loads(line), globals())
    print("done", flush=True)
`

// The programs have to check every attribute the rules are told to narrow the events down
// by.
func TestProbeApprovers(t *testing.T) {
	scenarios := map[event.Type][]map[fields.Field]approverScenario{
		event.Openat: {fileScenarios("os.close(os.open(PATH, os.O_CREAT))"), {
			fields.EvtRetval: fails("os.close(os.open('DIR', 0))", "fails(os.open, '/nonexistent', 0)"),
			fields.FileFlags: {"file.flags in ('O_EXCL')", "os.close(os.open('DIR/a', os.O_CREAT))", "os.close(os.open('DIR/b', os.O_CREAT | os.O_EXCL))"},
		}},
		event.Unlink: {fileScenarios("open(PATH, 'w').close(); os.unlink(PATH)"), {
			fields.EvtRetval: fails("open('DIR/a', 'w').close(); os.unlink('DIR/a')", "fails(os.unlink, '/nonexistent')"),
		}},
		event.Rmdir: {fileScenarios("os.mkdir(PATH); os.rmdir(PATH)"), {
			fields.EvtRetval: fails("os.mkdir('DIR/a'); os.rmdir('DIR/a')", "fails(os.rmdir, '/nonexistent')"),
		}},
		event.Mkdir: {fileScenarios("os.mkdir(PATH)"), {
			fields.EvtRetval: fails("os.mkdir('DIR/a')", "fails(os.mkdir, '/nonexistent/a')"),
		}},
		event.Rename: {fileScenarios("open(PATH, 'w').close(); os.rename(PATH, 'DIR/new')"), {
			fields.EvtRetval:      fails("os.mkdir('DIR/a'); os.rename('DIR/a', 'DIR/b')", "fails(os.rename, '/nonexistent', 'DIR/c')"),
			fields.FilePathTarget: {"file.path.target = 'DIR/c'", "os.mkdir('DIR/a'); os.rename('DIR/a', 'DIR/b')", "os.rename('DIR/b', 'DIR/c')"},
		}},
		event.Symlink: {fileScenarios("os.symlink('/x', PATH)"), {
			fields.EvtRetval:      fails("os.symlink('/x', 'DIR/a')", "fails(os.symlink, '/x', '/nonexistent/a')"),
			fields.FilePathTarget: {"file.path.target = '/wanted'", "os.symlink('/unwanted', 'DIR/a')", "os.symlink('/wanted', 'DIR/b')"},
		}},
		event.Dup: {fileScenarios("dup_file(PATH)"), {
			fields.EvtRetval:    fails("os.close(os.dup(0))", "fails(os.dup, 9999)"),
			fields.FileFDTarget: {"file.fd.target = 500", "os.dup2(0, 501); os.close(501)", "os.dup2(0, 500); os.close(500)"},
			fields.NetFamily:    {"net.family = 'AF_INET'", "os.close(os.dup(0)); dup_socket(AF_UNIX)", "dup_socket(AF_INET)"},
		}},
		event.Mmap: {fileScenarios("map_file(PATH)"), {
			fields.EvtRetval:     fails("mmap.mmap(-1, 4096).close()", "libc.mmap(0, 0, 0, 0, -1, 0)"),
			fields.MemProtection: {"mem.protection in ('PROT_EXEC')", "mmap.mmap(-1, 4096, prot=1).close()", "mmap.mmap(-1, 4096, prot=5).close()"},
			fields.MemMmapFlags:  {"mem.mmap.flags in ('MAP_SHARED')", "mmap.mmap(-1, 4096, flags=0x22).close()", "mmap.mmap(-1, 4096, flags=0x21).close()"},
		}},
		event.Mprotect: {fileScenarios("protect(PATH)"), {
			fields.EvtRetval:     fails("protect('DIR/a')", "libc.mprotect(1, 1, 0)"),
			fields.MemProtection: {"mem.protection in ('PROT_EXEC')", "protect('DIR/a', 3)", "protect('DIR/a', 5)"},
		}},
		event.Connect: {{
			fields.EvtRetval:   fails("connect(AF_INET, (lo, 17001))", "fails(connect, AF_UNIX, 'DIR/nobody')"),
			fields.NetFamily:   {"net.family = 'AF_UNIX'", "connect(AF_INET, (lo, 17001))", "fails(connect, AF_UNIX, 'DIR/nobody')"},
			fields.NetDport:    {"net.dport = 17002", "connect(AF_INET, (lo, 17001))", "connect(AF_INET, (lo, 17002))"},
			fields.NetSport:    {"net.sport = 17004", "connect(AF_INET, (lo, 17001), (lo, 17003))", "connect(AF_INET, (lo, 17001), (lo, 17004))"},
			fields.NetUnixPath: {"net.unix_path = 'DIR/b'", "fails(connect, AF_UNIX, 'DIR/a')", "fails(connect, AF_UNIX, 'DIR/b')"},
		}},
		event.Accept: {{
			fields.EvtRetval:   fails("accept(AF_INET, (lo, 17011))", "accept_nothing()"),
			fields.NetFamily:   {"net.family = 'AF_UNIX'", "accept(AF_INET, (lo, 17011))", "accept(AF_UNIX, 'DIR/a')"},
			fields.NetDport:    {"net.dport = 17012", "accept(AF_INET, (lo, 17011))", "accept(AF_INET, (lo, 17012))"},
			fields.NetSport:    {"net.sport = 17014", "accept(AF_INET, (lo, 17011), (lo, 17013))", "accept(AF_INET, (lo, 17011), (lo, 17014))"},
			fields.NetUnixPath: {"net.unix_path = 'DIR/b'", "accept(AF_UNIX, 'DIR/a')", "accept(AF_UNIX, 'DIR/b')"},
		}},
		event.Kill: {{
			fields.EvtRetval: fails("os.kill(os.getpid(), 0)", "fails(os.kill, os.getpid(), 999)"),
			fields.PsSignal:  {"ps.signal = 'SIGWINCH'", "os.kill(os.getpid(), 18)", "os.kill(os.getpid(), 28)"},
		}},
		event.Ptrace: {{
			fields.EvtRetval:       fails("attach()", "libc.ptrace(7, 0x7fffffff, 0, 0)"),
			fields.PsPtraceRequest: {"ps.ptrace.request = 'PTRACE_CONT'", "libc.ptrace(8, 0x7fffffff, 0, 0)", "libc.ptrace(7, 0x7fffffff, 0, 0)"},
		}},
		event.Prctl: {{
			fields.EvtRetval:     fails("libc.prctl(3)", "libc.prctl(-1)"),
			fields.PsPrctlOption: {"ps.prctl.option = 'PR_GET_DUMPABLE'", "libc.prctl(7)", "libc.prctl(3)"},
		}},
		event.BPF: {{
			fields.EvtRetval: fails("assert bpf(11) == 0", "assert bpf(14) < 0"),
			fields.BPFCmd:    {"bpf.cmd = 'BPF_MAP_GET_NEXT_ID'", "bpf(11)", "bpf(12)"},
		}},
	}

	p, c := startProbe(t, testConfig(), "evt.name = 'mkdir'")
	cmd := python(t, "")
	cmd.Args[len(cmd.Args)-1] = approverPrelude
	in, err := cmd.StdinPipe()
	require.NoError(t, err)
	out, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pid := scanFor(t, p, cmd.Process.Pid).PID
	done := bufio.NewReader(out)
	execute := func(t *testing.T, statements string) {
		t.Helper()
		line, err := json.Marshal(statements)
		require.NoError(t, err)
		_, err = in.Write(append(line, '\n'))
		require.NoError(t, err)
		_, err = done.ReadString('\n')
		require.NotErrorIs(t, err, io.EOF, statements)
		require.NoError(t, err)
	}

	for typ, caps := range rules.DefaultApproverCaps().Events {
		for _, key := range caps.Keys[""] {
			t.Run(fmt.Sprintf("%s by %s", typ, key.Name), func(t *testing.T) {
				var s approverScenario
				for _, byField := range scenarios[typ] {
					if _, ok := byField[key.Name]; ok {
						s = byField[key.Name]
					}
				}
				require.NotEmpty(t, s.condition, "there is no scenario")
				inDir := strings.NewReplacer("DIR", t.TempDir()).Replace
				condition := fmt.Sprintf("evt.name = '%s' and %s", typ, inDir(s.condition))
				applyRules(t, p, condition)
				rule, err := filter.New(condition)
				require.NoError(t, err)

				start := p.clock.Now()
				execute(t, inDir(s.unwanted+"\n"+s.wanted))
				reported := func(evt *event.Event) bool {
					return evt.Type == typ && evt.PID == pid && p.clock.BootTime(evt.Timestamp) > start
				}
				await(t, c, "wanted event", func(evt *event.Event) bool { return reported(evt) && rule.Eval(evt) })
				for _, evt := range c.all() {
					assert.True(t, !reported(evt) || rule.Eval(evt), "%s doesn't meet the condition", evt)
				}
			})
		}
	}

	t.Run("statistics", func(t *testing.T) {
		applyRules(t, p, "evt.name = 'mkdir' and file.path = '/x'", "evt.name = 'rmdir'", "evt.name = 'execve'")
		execute(t, fmt.Sprintf("os.mkdir('%[1]s/a'); os.rmdir('%[1]s/a')", t.TempDir()))
		require.Eventually(t, func() bool {
			stats := p.stats.Approvers.Load()
			return stats != nil && (*stats)["mkdir"].Rejections > 0 && (*stats)["rmdir"].AcceptAllRule == "r1"
		}, eventTimeout, 100*time.Millisecond)
		stats := *p.stats.Approvers.Load()
		assert.Len(t, stats, 2, "%+v", stats)
		assert.Positive(t, stats["mkdir"].Approvals)
		assert.Empty(t, stats["mkdir"].AcceptAllRule)
	})
}
