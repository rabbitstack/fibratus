//go:build windows

/*
 * Copyright 2021-2022 by Nedim Sabic Sabic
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

package pe

import (
	stdpe "debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestParseFile(t *testing.T) {
	var tests = []struct {
		file             string
		hasSymbols       bool
		hasSections      bool
		hasImports       bool
		versionResources map[string]string
	}{
		{filepath.Join(os.Getenv("windir"), "notepad.exe"), true, true, true, map[string]string{"OriginalFilename": "NOTEPAD.EXE", "CompanyName": "Microsoft Corporation"}},
		{filepath.Join(os.Getenv("windir"), "regedit.exe"), true, true, true, nil},
		{filepath.Join(os.Getenv("windir"), "system32", "svchost.exe"), true, true, true, map[string]string{"OriginalFilename": "svchost.exe"}},
		{filepath.Join(os.Getenv("windir"), "system32", "kernel32.dll"), true, true, true, map[string]string{"CompanyName": "Microsoft Corporation"}},
	}

	for _, n := range tests {
		tt := n
		t.Run(tt.file, func(t *testing.T) {
			pe, err := ParseFile(tt.file,
				WithSections(),
				WithSymbols(),
				WithVersionResources(),
				WithSectionEntropy(),
				WithSectionMD5(),
			)
			if err != nil {
				t.Fatalf("%s: %v", tt.file, err)
			}
			if pe == nil {
				t.Fatalf("%s: PE metadata is nil", tt.file)
			}
			if len(pe.Symbols) > 0 != tt.hasSymbols {
				t.Errorf("%s: expected to have symbols", tt.file)
			}
			if len(pe.Sections) > 0 != tt.hasSections {
				t.Errorf("%s: expected to have sections", tt.file)
			}
			if len(pe.Imports) > 0 != tt.hasImports {
				t.Errorf("%s: expected to have imports", tt.file)
			}
			sec := pe.Sections[0]
			if sec.Md5 == "" {
				t.Errorf("%s: section should have MD5 hash", tt.file)
			}
			if sec.Entropy == 0.0 {
				t.Errorf("%s: section should have entropy value", tt.file)
			}
			if tt.versionResources != nil {
				for k, v := range tt.versionResources {
					vers := pe.VersionResources
					val, ok := vers[k]
					if !ok {
						t.Errorf("%s: should have %s version resource", tt.file, k)
					}
					if val != v {
						t.Errorf("%s: expected: %s version resource got: %s. Available resources: %v", tt.file, v, val, vers)
					}
				}
			}
		})
	}
}

// writePE writes the copy of the PE to the temporary directory. The data of the
// resource section is moved to the given file offset unless the offset is zero.
func writePE(t *testing.T, path string, rsrc uint32) string {
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	if rsrc != 0 {
		f, err := stdpe.Open(path)
		require.NoError(t, err)
		defer f.Close()

		nt := binary.LittleEndian.Uint32(data[0x3c:])
		hdr := nt + 24 + uint32(f.SizeOfOptionalHeader)
		for _, sec := range f.Sections {
			if sec.Name == ".rsrc" {
				data = append(data, make([]byte, int(rsrc)-len(data))...)
				data = append(data, data[sec.Offset:sec.Offset+sec.Size]...)
				clear(data[sec.Offset : sec.Offset+sec.Size])
				binary.LittleEndian.PutUint32(data[hdr+20:], rsrc)
			}
			hdr += 40
		}
	}
	dst := filepath.Join(t.TempDir(), filepath.Base(path))
	require.NoError(t, os.WriteFile(dst, data, 0o600))
	return dst
}

func TestParseLargeFile(t *testing.T) {
	path := writePE(t, filepath.Join(os.Getenv("windir"), "notepad.exe"), maxReadSize)

	pe, err := ParseFile(path, WithSections(), WithVersionResources())

	require.NoError(t, err)
	assert.NotEmpty(t, pe.Sections)
	assert.Equal(t, "NOTEPAD.EXE", pe.VersionResources[OriginalFilename])
}

func TestParseMalformedFile(t *testing.T) {
	valid, err := os.ReadFile(filepath.Join(os.Getenv("windir"), "notepad.exe"))
	require.NoError(t, err)
	ntHeaderPastEnd := append([]byte(nil), valid[:4096]...)
	binary.LittleEndian.PutUint32(ntHeaderPastEnd[0x3c:], 0xfffffff0)

	var tests = []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"no PE", []byte("#!/bin/sh")},
		{"truncated DOS header", valid[:16]},
		{"truncated NT header", valid[:binary.LittleEndian.Uint32(valid[0x3c:])+8]},
		{"NT header past the end", ntHeaderPastEnd},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "malformed.exe")
			require.NoError(t, os.WriteFile(path, tt.data, 0o600))

			pe, err := ParseFile(path, WithSections(), WithSymbols(), WithVersionResources(), WithSectionMD5())

			require.Error(t, err)
			require.Nil(t, pe)
		})
	}
}

// The runtime handles the I/O error on a mapped page as the access violation.
func TestParseUnreadablePages(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(os.Getenv("windir"), "notepad.exe"))
	require.NoError(t, err)
	size := uintptr(len(data))
	addr, err := windows.VirtualAlloc(0, size, windows.MEM_RESERVE|windows.MEM_COMMIT, windows.PAGE_READWRITE)
	require.NoError(t, err)
	defer func() { _ = windows.VirtualFree(addr, 0, windows.MEM_RELEASE) }()
	pages := unsafe.Slice(*(**byte)(unsafe.Pointer(&addr)), size)
	copy(pages, data)
	var prot uint32
	require.NoError(t, windows.VirtualProtect(addr+4096, size-4096, windows.PAGE_NOACCESS, &prot))

	pe, err := ParseBytes(pages, WithSections(), WithSectionMD5())

	require.Error(t, err)
	require.Nil(t, pe)
}

// The locked file can still be executed, so the lock must not hide its PE data.
func TestParseLockedFile(t *testing.T) {
	path := writePE(t, filepath.Join(os.Getenv("windir"), "notepad.exe"), 0)
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()
	require.NoError(t, windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &windows.Overlapped{}))

	pe, err := ParseFile(path, WithSections(), WithVersionResources())

	require.NoError(t, err)
	assert.NotEmpty(t, pe.Sections)
	assert.Equal(t, "NOTEPAD.EXE", pe.VersionResources[OriginalFilename])
}

func TestOpenFileDoesNotLockIt(t *testing.T) {
	var tests = []struct {
		name string
		size int64
	}{
		{"read", maxReadSize},
		{"mapped", maxReadSize + 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writePE(t, filepath.Join(os.Getenv("windir"), "notepad.exe"), 0)
			require.NoError(t, os.Truncate(path, tt.size))

			_, release, err := openFile(path, newParserOpts(opts{}))
			require.NoError(t, err)
			defer release()

			require.NoError(t, os.Rename(path, path+".old"))
			require.NoError(t, os.Remove(path+".old"))
		})
	}
}

func BenchmarkParseFile(b *testing.B) {
	for _, file := range []string{"svchost.exe", "cmd.exe", "kernel32.dll", "ntdll.dll"} {
		path := filepath.Join(os.Getenv("windir"), "System32", file)
		b.Run(file, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := ParseFile(path, WithSections(), WithVersionResources()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestIsDotnet(t *testing.T) {
	pe, err := ParseFile("./_fixtures/mscorlib.dll", WithCLR())
	require.NoError(t, err)
	require.True(t, pe.IsDotnet)
}

func TestIsDriver(t *testing.T) {
	pe, err := ParseFile("./_fixtures/054299e09cea38df2b84e6b29348b418.bin", WithSections(), WithSymbols())
	require.NoError(t, err)
	require.True(t, pe.IsDriver)
}

func TestParseMem(t *testing.T) {
	var tests = []struct {
		executable       string
		expectedSections int
	}{
		{filepath.Join(os.Getenv("windir"), "regedit.exe"), 8},
	}

	for _, tt := range tests {
		var si windows.StartupInfo
		var pi windows.ProcessInformation
		argv := windows.StringToUTF16Ptr(tt.executable)
		err := windows.CreateProcess(
			nil,
			argv,
			nil,
			nil,
			true,
			0,
			nil,
			nil,
			&si,
			&pi)
		require.NoError(t, err)
		time.Sleep(time.Millisecond * 300)
		defer func() {
			_ = windows.TerminateProcess(pi.Process, 0)
		}()
		addr, err := getModuleBaseAddress(pi.ProcessId)
		if err != nil {
			t.Fatalf("%s: unable to get the base address: %v", tt.executable, err)
		}

		pe, err := ParseMem(pi.ProcessId, addr, false, WithSections())
		if err != nil {
			t.Fatalf("%s: %v", tt.executable, err)
		}
		if pe == nil {
			t.Fatalf("%s: PE metadata is nil", tt.executable)
		}
		if len(pe.Sections) != tt.expectedSections {
			t.Errorf("%s: expected: %d, got %d sections", tt.executable, tt.expectedSections, len(pe.Sections))
		}
	}
}

func getModuleBaseAddress(pid uint32) (uintptr, error) {
	var moduleHandles [1024]windows.Handle
	var cbNeeded uint32
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return 0, err
	}
	if err := windows.EnumProcessModulesEx(proc, &moduleHandles[0], 1024, &cbNeeded, windows.LIST_MODULES_ALL); err != nil {
		return 0, err
	}
	moduleHandle := moduleHandles[0]
	return uintptr(moduleHandle), nil
}
