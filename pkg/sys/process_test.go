//go:build windows

/*
 * Copyright 2021-present by Nedim Sabic Sabic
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

package sys

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestEnumProcessModules(t *testing.T) {
	mods := EnumProcessModules(windows.GetCurrentProcessId())
	assert.True(t, len(mods) > 0)
	names := make([]string, 0, len(mods))
	for _, mod := range mods {
		names = append(names, filepath.Base(strings.ToLower(mod.Name)))
	}
	assert.Contains(t, names, "ntdll.dll")
}

func TestEnumProcessModulesReturnsAll(t *testing.T) {
	dll, err := os.ReadFile(filepath.Join(os.Getenv("windir"), "System32", "version.dll"))
	require.NoError(t, err)

	dir := t.TempDir()
	long := filepath.Join(dir, strings.Repeat("d", 120), strings.Repeat("d", 120))
	require.NoError(t, os.MkdirAll(long, 0o700))
	paths := []string{filepath.Join(dir, "日本語ł.dll"), filepath.Join(long, "long.dll")}
	for i := range 150 {
		paths = append(paths, filepath.Join(dir, fmt.Sprintf("m%d.dll", i)))
	}

	bases := make(map[uintptr]string, len(paths))
	for _, path := range paths {
		require.NoError(t, os.WriteFile(path, dll, 0o600))
		mod, err := windows.LoadLibraryEx(`\\?\`+path, 0, windows.DONT_RESOLVE_DLL_REFERENCES)
		require.NoError(t, err)
		defer func() { _ = windows.FreeLibrary(mod) }()
		bases[uintptr(mod)] = path
	}

	names := make(map[uintptr]string)
	for _, mod := range EnumProcessModules(windows.GetCurrentProcessId()) {
		require.NotEmpty(t, mod.Name)
		require.NotZero(t, mod.SizeOfImage)
		names[mod.BaseOfDll] = strings.TrimPrefix(mod.Name, `\\?\`)
	}
	for base, path := range bases {
		require.Equal(t, path, names[base])
	}
}

// loaderList is a global because the entries refer to each other by address,
// and the variables on the stack can move.
var loaderList struct {
	head                          uintptr
	valid, broken, cycle, unnamed loaderEntry
	name                          [64]uint16
}

func TestReadModulesTamperedList(t *testing.T) {
	l := &loaderList
	n := copy(l.name[:], windows.StringToUTF16(`C:\Windows\System32\ntdll.dll`))
	head := uintptr(unsafe.Pointer(&l.head))
	link := func(e *loaderEntry) uintptr { return uintptr(unsafe.Pointer(&e.next)) }
	init := func(e *loaderEntry, next uintptr) {
		*e = loaderEntry{next: next, base: 0x7ffb00000000, size: 0x1000}
		e.name.len, e.name.buf = uint16(n-1)*2, uintptr(unsafe.Pointer(&l.name))
	}
	init(&l.valid, head)
	init(&l.broken, 0x10)
	init(&l.cycle, link(&l.cycle))
	init(&l.unnamed, head)
	l.unnamed.name.len, l.unnamed.name.buf = 0xffff, 0x10

	var tests = []struct {
		name    string
		first   uintptr
		modules int
		path    string
	}{
		{"valid", link(&l.valid), 1, `C:\Windows\System32\ntdll.dll`},
		{"no entries", head, 0, ""},
		{"invalid first entry", 0x10, 0, ""},
		{"invalid next entry", link(&l.broken), 1, `C:\Windows\System32\ntdll.dll`},
		{"entry that points to itself", link(&l.cycle), maxProcessModules, `C:\Windows\System32\ntdll.dll`},
		{"invalid name", link(&l.unnamed), 1, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l.head = tt.first
			modules := readModules(windows.CurrentProcess(), head)
			require.Len(t, modules, tt.modules)
			for _, mod := range modules {
				require.Equal(t, tt.path, mod.Name)
				require.Equal(t, uintptr(0x7ffb00000000), mod.BaseOfDll)
				require.Equal(t, uint32(0x1000), mod.SizeOfImage)
			}
		})
	}
}

func BenchmarkEnumProcessModules(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		EnumProcessModules(windows.GetCurrentProcessId())
	}
}

func TestOpenProcess(t *testing.T) {
	const access = windows.PROCESS_QUERY_LIMITED_INFORMATION
	pid := uint32(os.Getpid())
	var creation, exit, kernel, user windows.Filetime
	require.NoError(t, windows.GetProcessTimes(windows.CurrentProcess(), &creation, &exit, &kernel, &user))
	started := time.Unix(0, creation.Nanoseconds())

	var tests = []struct {
		name  string
		pid   uint32
		start time.Time
		err   error
	}{
		{"exact start time", pid, started, nil},
		{"start time of the event", pid, started.Add(time.Second), nil},
		{"unknown start time", pid, time.Time{}, nil},
		{"started later", pid, started.Add(-time.Minute), ErrProcessReplaced},
		{"started earlier", pid, started.Add(time.Minute), ErrProcessReplaced},
		{"no such process", InvalidProcessID, started, windows.ERROR_INVALID_PARAMETER},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proc, err := OpenProcess(tt.pid, access, tt.start)
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
				assert.Zero(t, proc)
				return
			}
			require.NoError(t, err)
			require.NoError(t, windows.CloseHandle(proc))
		})
	}
}
