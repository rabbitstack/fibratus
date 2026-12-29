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

package callstack

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newCallstack returns frames in the given modules. The innermost one comes last.
func newCallstack(modules ...string) Callstack {
	var s Callstack
	for i, mod := range modules {
		s.PushFrame(Frame{Addr: 0x1000, Module: mod, Symbol: Unknown, Offset: uint64(i)})
	}
	return s
}

func TestFinalUserFrame(t *testing.T) {
	const app, libc = "/usr/bin/app", "/usr/lib/x86_64-linux-gnu/libc.so.6"
	tests := []struct {
		name  string
		stack Callstack
		want  string
	}{
		{"called through the C library", newCallstack(libc, app, libc), app},
		{"called directly", newCallstack(libc, app), app},
		{"unbacked", newCallstack(app, ""), "unbacked"},
		{"called through the C library by unbacked code", newCallstack(app, "", libc), "unbacked"},
		{"innermost library", newCallstack(app, "/usr/lib/libssl.so.3", "/usr/lib/libcrypto.so.3", libc), "/usr/lib/libcrypto.so.3"},
		{"former C library", newCallstack(app, "/lib/x86_64-linux-gnu/libc-2.31.so", "/lib/x86_64-linux-gnu/libpthread-2.31.so"), app},
		{"loader", newCallstack(app, "/usr/lib64/ld-linux-x86-64.so.2"), app},
		{"musl", newCallstack(app, "/lib/ld-musl-x86_64.so.1"), app},
		{"nix", newCallstack(app, "/nix/store/0z3-glibc-2.40/lib/libc.so.6"), app},
		{"vdso", newCallstack(app, VDSO), app},
		{"library with the name of the C library", newCallstack(app, "/tmp/libc.so.6"), "/tmp/libc.so.6"},
		{"deleted library with the name of the C library", newCallstack(app, "/dev/shm/libc.so.6 (deleted)"), "/dev/shm/libc.so.6 (deleted)"},
		{"another library", newCallstack(app, "/usr/lib/libcurl.so.4"), "/usr/lib/libcurl.so.4"},
		// the caller is behind the unknown code, but it didn't ask for the syscall itself
		{"unknown", newCallstack(app, Unknown), ""},
		{"called through the C library by unknown code", newCallstack(app, Unknown, libc), ""},
		{"nothing but the C library", newCallstack(libc), ""},
		{"empty", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := tt.stack.FinalUserFrame()
			if tt.want == "" {
				assert.Nil(t, f)
				return
			}
			require.NotNil(t, f)
			assert.Equal(t, tt.want, f.Module)
		})
	}
}

func TestCallstackText(t *testing.T) {
	s := Callstack{
		{Addr: 0x55d0a0001010, Module: "/usr/bin/app", Symbol: "main", Offset: 0x10, Protection: "RX"},
		{Addr: 0x7f0000001000, Module: unbacked, Symbol: Unknown, Protection: "RWX", Guessed: true},
		{Addr: 0x7f0000100017, Module: "/usr/lib/libc.so.6", Symbol: "connect", Offset: 0x17, Protection: "RX"},
	}
	assert.Equal(t, "0x7f0000100017 /usr/lib/libc.so.6!connect+0x17|0x7f0000001000 unbacked!? (guessed)|0x55d0a0001010 /usr/bin/app!main+0x10", s.String())
	assert.Equal(t, "libc.so.6|unbacked|app", s.Summary(UserSummary))
	assert.Empty(t, s.Summary(KernelSummary))
	assert.Equal(t, []string{"RX", "RWX", "RX"}, s.Protections())
	assert.True(t, s.ContainsUnbacked())

	assert.Contains(t, s.Colorize(), "(guessed)")
	s[1].Guessed = false
	assert.NotContains(t, s.Colorize(), "guessed")
	assert.NotContains(t, s.String(), "guessed")

	// unknown code can't pass for unbacked
	assert.False(t, newCallstack("/usr/bin/app", Unknown).ContainsUnbacked())
}
