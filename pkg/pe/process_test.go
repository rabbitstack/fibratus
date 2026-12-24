//go:build windows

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

package pe

import (
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// startCopy starts the copy of the system program.
func startCopy(t *testing.T, path string, flags uint32, args ...string) (string, uint32) {
	exe := writePE(t, path, 0)
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: flags | windows.CREATE_NO_WINDOW}
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return exe, uint32(cmd.Process.Pid)
}

// openExclusively opens the file, so that nobody else can.
func openExclusively(t *testing.T, path string) {
	h, err := windows.CreateFile(windows.StringToUTF16Ptr(path), windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = windows.CloseHandle(h) })
}

func TestParseProcessOfLockedFile(t *testing.T) {
	opts := []Option{WithSections(), WithSymbols(), WithImphash(), WithVersionResources()}
	windir := os.Getenv("windir")
	var tests = []struct {
		name  string
		path  string
		flags uint32
	}{
		{"suspended", filepath.Join(windir, "System32", "PING.EXE"), windows.CREATE_SUSPENDED},
		{"running", filepath.Join(windir, "System32", "PING.EXE"), 0},
		{"32-bit", filepath.Join(windir, "SysWOW64", "PING.EXE"), 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			exe, pid := startCopy(t, tt.path, tt.flags, "-n", "60", "127.0.0.1")
			if tt.flags == 0 {
				// the loader modifies the image
				time.Sleep(300 * time.Millisecond)
			}
			want, err := ParseFile(exe, opts...)
			require.NoError(t, err)
			openExclusively(t, exe)
			_, err = ParseFile(exe, opts...)
			require.ErrorIs(t, err, windows.ERROR_SHARING_VIOLATION)
			violations := sharingViolations.Value()

			got, err := ParseProcess(pid, exe, opts...)

			require.NoError(t, err)
			assert.Equal(t, violations+1, sharingViolations.Value())
			assert.NotEmpty(t, got.VersionResources[OriginalFilename])
			assert.Equal(t, want.VersionResources, got.VersionResources)
			assert.Equal(t, want.Sections, got.Sections)
			assert.NotEmpty(t, got.Symbols)
			assert.Equal(t, want.Symbols, got.Symbols)
			assert.Equal(t, want.Imports, got.Imports)
			assert.Equal(t, want.Imphash, got.Imphash)
			assert.Equal(t, want.ImageSize, got.ImageSize)
			assert.Equal(t, want.ImageChecksum, got.ImageChecksum)
			assert.Equal(t, want.TimedateStamp, got.TimedateStamp)
			assert.Equal(t, want.IsExecutable, got.IsExecutable)
		})
	}
}

func TestParseProcess(t *testing.T) {
	exe, pid := startCopy(t, filepath.Join(os.Getenv("windir"), "System32", "PING.EXE"), windows.CREATE_SUSPENDED)
	violations := sharingViolations.Value()

	// the memory isn't read as long as the file can be, so the pid doesn't matter
	pe, err := ParseProcess(0, exe, WithSections())
	require.NoError(t, err)
	assert.NotEmpty(t, pe.Sections)

	_, err = ParseProcess(pid, exe+".missing")
	require.Error(t, err)
	assert.Equal(t, violations, sharingViolations.Value())

	openExclusively(t, exe)

	// the file parsed before it was locked is still served
	shared, err := ParseProcess(0, exe, WithSections())
	require.NoError(t, err)
	assert.Same(t, pe, shared)
	files.Remove(exe)

	// another process must not pass for the owner of the file
	_, err = ParseProcess(uint32(os.Getpid()), exe)
	require.ErrorIs(t, err, windows.ERROR_SHARING_VIOLATION)
	_, err = ParseProcess(0, exe)
	require.ErrorIs(t, err, windows.ERROR_SHARING_VIOLATION)
}

func TestParseProcessCachesImage(t *testing.T) {
	ping := filepath.Join(os.Getenv("windir"), "System32", "PING.EXE")
	expire := func(t *testing.T, key imageKey) {
		img, ok := images.Get(key)
		require.True(t, ok)
		img.expires = time.Now().Add(-time.Second)
		images.Add(key, img)
	}

	t.Run("parsed image", func(t *testing.T) {
		exe, pid := startCopy(t, ping, windows.CREATE_SUSPENDED)
		openExclusively(t, exe)
		violations := sharingViolations.Value()

		p, err := ParseProcess(pid, exe, WithVersionResources())
		require.NoError(t, err)
		again, err := ParseProcess(pid, exe, WithVersionResources())
		require.NoError(t, err)
		assert.Same(t, p, again)
		assert.Equal(t, violations+1, sharingViolations.Value())

		// what the memory doesn't have must not cause the read on every call
		more, err := ParseProcess(pid, exe, WithSections(), WithSectionMD5(), WithSecurity())
		require.NoError(t, err)
		assert.False(t, more.Lacks(VersionResources|Sections))
		assert.True(t, more.Lacks(SectionMD5))
		again, err = ParseProcess(pid, exe, WithSectionMD5(), WithSecurity())
		require.NoError(t, err)
		assert.Same(t, more, again)
		assert.Equal(t, violations+2, sharingViolations.Value())

		expire(t, imageKey{pid, exe})
		again, err = ParseProcess(pid, exe)
		require.NoError(t, err)
		assert.NotSame(t, more, again)
		assert.False(t, again.Lacks(VersionResources|Sections))
	})

	t.Run("failed image", func(t *testing.T) {
		exe, pid := startCopy(t, ping, windows.CREATE_SUSPENDED)
		openExclusively(t, exe)
		violations := sharingViolations.Value()

		for range 3 {
			_, err := ParseProcess(0, exe)
			require.ErrorIs(t, err, windows.ERROR_SHARING_VIOLATION)
		}
		assert.Equal(t, violations+1, sharingViolations.Value())

		// the failure of one process must not hide another
		_, err := ParseProcess(pid, exe)
		require.NoError(t, err)
	})

	t.Run("bounded", func(t *testing.T) {
		for i := range maxCachedImages + 10 {
			_, err := parseImageCached(0, fmt.Sprintf("%d.exe", i), nil)
			require.Error(t, err)
		}
		assert.Equal(t, maxCachedImages, images.Len())
	})
}

func BenchmarkParseProcess(b *testing.B) {
	exe := filepath.Join(os.Getenv("windir"), "System32", "svchost.exe")
	b.Run("file", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = ParseProcess(0, exe, WithVersionResources(), WithImphash(), WithCLR())
		}
	})
	self, err := os.Executable()
	require.NoError(b, err)
	b.Run("memory", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_, _ = parseImage(uint32(os.Getpid()), self, WithVersionResources(), WithImphash(), WithCLR())
		}
	})
}

// imageHeader builds the image header with the given sections.
func imageHeader(secs ...imageSection) []byte {
	const nt, optional = 64, 240
	hdr := make([]byte, 4096)
	copy(hdr, "MZ")
	binary.LittleEndian.PutUint32(hdr[60:], nt)
	copy(hdr[nt:], "PE")
	binary.LittleEndian.PutUint16(hdr[nt+6:], uint16(len(secs)))
	binary.LittleEndian.PutUint16(hdr[nt+20:], optional)
	for i, sec := range secs {
		h := hdr[nt+24+optional+i*40:]
		binary.LittleEndian.PutUint32(h[8:], sec.size)
		binary.LittleEndian.PutUint32(h[12:], sec.rva)
		binary.LittleEndian.PutUint32(h[16:], sec.size)
		binary.LittleEndian.PutUint32(h[20:], sec.offset)
	}
	return hdr
}

func TestImageSections(t *testing.T) {
	text := imageSection{rva: 0x1000, offset: 0x400, size: 0x2000}
	var tests = []struct {
		name string
		secs []imageSection
		want []imageSection
		size int
	}{
		{"no sections", nil, []imageSection{}, 4096},
		{"section", []imageSection{text}, []imageSection{text}, 0x2400},
		{"no data", []imageSection{{rva: 0x1000}}, []imageSection{}, 4096},
		{"beyond the limit", []imageSection{text, {0x4000, maxReadSize, 1}}, []imageSection{text}, 0x2400},
		{"offset overflow", []imageSection{{0x1000, 0xffffffff, 0xffffffff}, text}, []imageSection{text}, 0x2400},
		{"repeated data", []imageSection{{0x1000, 0, maxReadSize}, {0x1000, 0, maxReadSize}}, []imageSection{{0x1000, 0, maxReadSize}}, maxReadSize},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			secs, size, err := imageSections(imageHeader(tt.secs...))
			require.NoError(t, err)
			assert.Equal(t, tt.want, secs)
			assert.Equal(t, tt.size, size)
		})
	}
}

func FuzzImageSections(f *testing.F) {
	f.Add(imageHeader(imageSection{0x1000, 0x400, 0x2000}))
	f.Add(imageHeader()[:80])
	f.Add([]byte("MZ"))
	f.Fuzz(func(t *testing.T, hdr []byte) {
		if len(hdr) > 4096 {
			t.Skip()
		}
		secs, size, err := imageSections(hdr)
		if err != nil {
			return
		}
		require.LessOrEqual(t, size, maxReadSize)
		var total int
		for _, sec := range secs {
			require.LessOrEqual(t, int(sec.offset)+int(sec.size), size)
			total += int(sec.size)
		}
		require.LessOrEqual(t, total, maxReadSize)
	})
}
