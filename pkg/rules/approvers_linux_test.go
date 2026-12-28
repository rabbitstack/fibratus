//go:build linux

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

package rules

import (
	"testing"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLinuxApprovers(t *testing.T) {
	tests := []struct {
		name       string
		conditions []string
		want       string
	}{
		{"path and flags", []string{"evt.name = 'openat' and file.path startswith '/etc/' and file.flags intersects ('O_CREAT', 'O_TRUNC')"},
			"openat: (file.flags intersects ('O_CREAT', 'O_TRUNC') and file.path startswith ('/etc/'))"},
		{"parts of the path", []string{"evt.name = 'unlink' and file.name = 'a' and file.extension in ('.b', '.c') and file.path.stem ~= '/a'"},
			"unlink: (file.name = 'a' and file.extension in ('.b', '.c') and file.path.stem ieq '/a')"},
		{"numbers", []string{"evt.name = 'connect' and net.dport != 0 and evt.retval >= 0 and net.sport in (1, 2)"},
			"connect: (net.dport != 0 and evt.retval >= 0 and net.sport in ('1', '2'))"},
		{"several types", []string{"evt.name in ('mkdir', 'rmdir') and file.path = '/a'"},
			"mkdir: (file.path = '/a'); rmdir: (file.path = '/a')"},
		{"alternatives", []string{"evt.name = 'kill' and (ps.signal = 'SIGKILL' or ps.signal = 'SIGSTOP')"},
			"kill: (ps.signal = 'SIGKILL') or (ps.signal = 'SIGSTOP')"},
		{"protection of memory", []string{"evt.name = 'mprotect' and mem.protection in ('PROT_EXEC') and mem.protection.old in ('PROT_WRITE')"},
			"mprotect: (mem.protection in ('PROT_EXEC'))"},
		{"command", []string{"evt.name = 'bpf' and bpf.cmd = 'BPF_PROG_LOAD' and bpf.prog.type = 'BPF_PROG_TYPE_KPROBE'"},
			"bpf: (bpf.cmd = 'BPF_PROG_LOAD')"},
		{"several rules", []string{"evt.name = 'ptrace' and ps.ptrace.request = 'PTRACE_ATTACH'", "evt.name = 'ptrace' and ps.ptrace.request = 'PTRACE_SEIZE'"},
			"ptrace: (ps.ptrace.request = 'PTRACE_ATTACH') or (ps.ptrace.request = 'PTRACE_SEIZE')"},
		{"steps of a sequence", []string{"sequence maxspan 1m by ps.uuid |evt.name = 'symlink' and file.path.target = '/a'| |evt.name = 'dup' and file.fd.target = 0|"},
			"dup: (file.fd.target = 0); symlink: (file.path.target = '/a')"},
		{"a condition that can't be checked", []string{"evt.name = 'rename' and file.path = '/a' and ps.exe = '/b'"},
			"rename: (file.path = '/a')"},
		{"nothing to check", []string{"evt.name = 'mmap' and mem.protection in ('PROT_EXEC')", "evt.name = 'mmap' and ps.exe = '/b'"}, "mmap: all"},
		{"process events", []string{"evt.name in ('execve', 'clone', 'exit') and evt.retval = 0"}, ""},
		{"rare events", []string{"evt.name in ('chmod', 'setuid', 'delete_module') and evt.retval = 0"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs := NewRuleSet(nil)
			for i, cond := range tt.conditions {
				id := string(rune('a' + i))
				require.NoError(t, rs.AddRule(&policy.RuleDef{ID: policy.RuleID(id), Name: id, Condition: cond}, nil))
			}
			approvers := rs.GetApprovers()
			assert.Equal(t, tt.want, approvers.String())
			if tt.name == "nothing to check" {
				assert.Equal(t, "b", approvers.AcceptAllRule(Scope{Type: event.Mmap}).Name)
			}
		})
	}
}

// Neither the process state nor the end of a sequence may depend on the rules.
func TestLinuxApproverCaps(t *testing.T) {
	caps := DefaultApproverCaps().Events
	for typ, c := range caps {
		assert.Zero(t, c.Group, typ)
		assert.Zero(t, c.Selector, typ)
		require.Len(t, c.Keys, 1, typ)
		for _, key := range c.Keys[""] {
			assert.True(t, fields.IsField(string(key.Name)), key.Name)
		}
		assert.False(t, typ.OnlyState(), typ)
	}
	for _, typ := range []event.Type{event.Execve, event.Clone, event.Exit, event.ExitThread, event.Chdir} {
		assert.NotContains(t, caps, typ)
	}
}
