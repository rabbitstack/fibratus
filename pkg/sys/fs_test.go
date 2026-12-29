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
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/util/testutil/oplock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// payload returns n deterministic, non-repeating-looking bytes so that
// offset mistakes between the probe read and the remainder read show up.
func payload(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i % 251) // prime modulus avoids aligning with power-of-two buffers
	}
	return b
}

func writeTemp(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.bin")
	require.NoError(t, os.WriteFile(path, content, 0644))
	return path
}

func TestReadFile(t *testing.T) {
	var tests = []struct {
		name    string
		content []byte
		missing bool
		size    int
		err     error
		b       []byte
	}{
		{"read file", []byte("hello world"), false, 4096, nil, []byte("hello world")},
		{"empty file", []byte{}, false, 4096, nil, []byte{}},
		{"size smaller than file", []byte("hello world"), false, 5, nil, []byte("hello")},
		{"size equal to file", []byte("hello world"), false, 11, nil, []byte("hello world")},
		{"file larger than 1 MB", payload(1<<20 + 17), false, 4 << 20, nil, payload(1<<20 + 17)},
		{"missing file", nil, true, 4096, windows.ERROR_FILE_NOT_FOUND, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "missing.bin")
			if !tt.missing {
				path = writeTemp(t, tt.content)
			}
			b, err := ReadFile(path, tt.size, time.Second)
			if tt.err != nil {
				require.ErrorIs(t, err, tt.err)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, tt.b, b)
		})
	}
}

func TestReadFileWithPredicate(t *testing.T) {
	errRejected := errors.New("rejected by accept")

	var tests = []struct {
		name    string
		content []byte
		missing bool
		size    int
		probe   int

		// accept behaviour: nil accept disables the callback entirely
		useAccept bool
		acceptErr error

		err error
		b   []byte
		// expected len(head) passed to accept, -1 if accept must not be called
		headLen int
	}{
		{
			name: "no accept reads whole file", content: payload(5000),
			size: 1 << 20, probe: 1024,
			b: payload(5000), headLen: -1,
		},
		{
			name: "accept sees only probe bytes of a larger file", content: payload(5000),
			size: 1 << 20, probe: 1024, useAccept: true,
			b: payload(5000), headLen: 1024,
		},
		{
			name: "remainder read continues at the right offset", content: payload(3<<20 + 123),
			size: 8 << 20, probe: 1024, useAccept: true,
			b: payload(3<<20 + 123), headLen: 1024,
		},
		{
			name: "probe larger than file", content: payload(300),
			size: 1 << 20, probe: 1024, useAccept: true,
			b: payload(300), headLen: 300,
		},
		{
			name: "probe equal to file", content: payload(1024),
			size: 1 << 20, probe: 1024, useAccept: true,
			b: payload(1024), headLen: 1024,
		},
		{
			name: "zero probe size means single full read", content: payload(5000),
			size: 1 << 20, probe: 0, useAccept: true,
			b: payload(5000), headLen: 5000,
		},
		{
			name: "size caps the total", content: payload(5000),
			size: 2000, probe: 1024, useAccept: true,
			b: payload(2000), headLen: 1024,
		},
		{
			name: "size smaller than probe", content: payload(5000),
			size: 100, probe: 1024, useAccept: true,
			b: payload(100), headLen: 100,
		},
		{
			name: "accept error stops the read", content: payload(5000),
			size: 1 << 20, probe: 1024, useAccept: true, acceptErr: errRejected,
			err: errRejected, b: nil, headLen: 1024,
		},
		{
			name: "accept error on a file that fits in the probe", content: payload(100),
			size: 1 << 20, probe: 1024, useAccept: true, acceptErr: errRejected,
			err: errRejected, b: nil, headLen: 100,
		},
		{
			// empty files short-circuit before any read, so accept never runs.
			// Callers must therefore not rely on accept to detect empty files.
			name: "empty file skips accept", content: []byte{},
			size: 1 << 20, probe: 1024, useAccept: true,
			b: []byte{}, headLen: -1,
		},
		{
			name: "missing file", missing: true,
			size: 1 << 20, probe: 1024, useAccept: true,
			err: windows.ERROR_FILE_NOT_FOUND, b: nil, headLen: -1,
		},
	}

	// the file is read into no buffer, one that is too small and one that fits
	dsts := []struct {
		name string
		buf  []byte
	}{{"nil", nil}, {"small", make([]byte, 0, 64)}, {"large", make([]byte, 0, 4<<20)}}

	for _, tt := range tests {
		for _, d := range dsts {
			t.Run(tt.name+"/"+d.name, func(t *testing.T) {
				dst := d.buf
				path := filepath.Join(t.TempDir(), "missing.bin")
				if !tt.missing {
					path = writeTemp(t, tt.content)
				}

				var (
					calls int
					head  []byte
				)
				var accept func([]byte) error
				if tt.useAccept {
					accept = func(h []byte) error {
						calls++
						head = append([]byte(nil), h...) // copy: h aliases the read buffer
						return tt.acceptErr
					}
				}

				b, err := ReadFileWithPredicate(path, dst, tt.size, tt.probe, time.Second, accept)
				if tt.err != nil {
					require.ErrorIs(t, err, tt.err)
				} else {
					require.NoError(t, err)
				}
				require.Equal(t, tt.b, b)

				if tt.headLen < 0 {
					require.Zero(t, calls, "accept must not be called")
					return
				}
				require.Equal(t, 1, calls, "accept must be called exactly once")
				require.Len(t, head, tt.headLen)
				// the head must be a prefix of the file, not garbage from a later offset
				require.Equal(t, tt.content[:tt.headLen], head)
			})
		}
	}
}

// A file that is open for exclusive writing elsewhere must still be readable,
// because the store opens with FILE_SHARE_READ|WRITE|DELETE. This mirrors the
// file-create-event case where the writer is still active.
func TestReadFileProbeWhileWriterHoldsHandle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "writer.bin")
	f, err := os.Create(path)
	require.NoError(t, err)
	defer f.Close()
	_, err = f.Write(payload(2048))
	require.NoError(t, err)

	b, err := ReadFileWithPredicate(path, nil, 1<<20, 1024, time.Second, func([]byte) error { return nil })
	require.NoError(t, err)
	require.Equal(t, payload(2048), b)
}

func TestReadFileWithPredicateReusesBuffer(t *testing.T) {
	path := writeTemp(t, payload(5000))
	dst := make([]byte, 0, 8192)

	b, err := ReadFileWithPredicate(path, dst, 1<<20, 1024, time.Second, func([]byte) error { return nil })
	require.NoError(t, err)
	require.Equal(t, payload(5000), b)
	require.Same(t, &dst[:1][0], &b[0])
}

func TestGetFileStamp(t *testing.T) {
	path := writeTemp(t, []byte("hello"))
	stamp, err := GetFileStamp(path)
	require.NoError(t, err)

	// reading the file isn't a change
	_, err = os.ReadFile(path)
	require.NoError(t, err)
	again, err := GetFileStamp(path)
	require.NoError(t, err)
	require.Equal(t, stamp, again)

	info, err := os.Stat(path)
	require.NoError(t, err)
	// the change time moves with the system clock, which may tick only every 16 ms
	time.Sleep(20 * time.Millisecond)
	require.NoError(t, os.WriteFile(path, []byte("world"), 0600))
	require.NoError(t, os.Chtimes(path, info.ModTime(), info.ModTime()))

	changed, err := GetFileStamp(path)
	require.NoError(t, err)
	require.Equal(t, stamp.LastWriteTime, changed.LastWriteTime)
	require.NotEqual(t, stamp, changed)

	_, err = GetFileStamp(filepath.Join(t.TempDir(), "missing.bin"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestOpenFile(t *testing.T) {
	path := writeTemp(t, []byte("hello"))
	require.NoError(t, os.WriteFile(path+":stream", []byte("stream"), 0600))
	dir := filepath.Dir(path)
	// the usual functions drop the space
	require.NoError(t, os.WriteFile(`\\?\`+path+" ", []byte("space"), 0600))
	t.Chdir(dir)

	var tests = []struct {
		name    string
		path    string
		content string
		err     error
	}{
		{"absolute path", path, "hello", nil},
		{"relative path", filepath.Base(path), "hello", nil},
		{"parent directory", filepath.Join(dir, "sub") + `\..\` + filepath.Base(path), "hello", nil},
		{"stream", path + ":stream", "stream", nil},
		{"space at the end", path + " ", "space", nil},
		{"missing file", path + ".missing", "", os.ErrNotExist},
		{"missing directory", filepath.Join(dir, "missing", "test.bin"), "", os.ErrNotExist},
		{"directory", dir, "", os.ErrPermission},
		{"share", `\\localhost\C$\Windows\win.ini`, "", os.ErrNotExist},
		{"pipe", `\\.\pipe\lsass`, "", os.ErrNotExist},
		{"device path", `\Device\Null`, "", os.ErrNotExist},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, err := OpenFile(tt.path)
			_, statErr := StatFile(tt.path)
			require.ErrorIs(t, err, tt.err)
			require.ErrorIs(t, statErr, tt.err)
			if err != nil {
				return
			}
			defer f.Close()
			b, err := io.ReadAll(f)
			require.NoError(t, err)
			require.Equal(t, tt.content, string(b))
		})
	}
}

func TestOpenFileDoesNotFollowLinks(t *testing.T) {
	path := writeTemp(t, []byte("hello"))
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, exec.Command("cmd.exe", "/c", "mklink", "/J", link, filepath.Dir(path)).Run())

	linked := filepath.Join(link, filepath.Base(path))
	_, err := os.Stat(linked)
	require.NoError(t, err)

	_, err = OpenFile(linked)
	require.ErrorIs(t, err, windows.ERROR_REPARSE_POINT_ENCOUNTERED)
	_, err = StatFile(linked)
	require.ErrorIs(t, err, windows.ERROR_REPARSE_POINT_ENCOUNTERED)
}

func TestOpenFileGivesUpOnHeldFiles(t *testing.T) {
	t.Cleanup(func() { oplockBackoffEnd.Store(0) })
	first, second := writeTemp(t, []byte("first")), writeTemp(t, []byte("second"))
	release := oplock.Hold(t, first)
	start := time.Now()
	_, err := OpenFile(first)
	require.ErrorIs(t, err, ErrFileHeld)
	require.Less(t, time.Since(start), 10*oplockTimeout)
	_, err = StatFile(first)
	require.NoError(t, err)

	// many files can't add up to a long wait
	oplock.Hold(t, second)
	start = time.Now()
	_, err = ReadFile(second, 10, time.Second)
	require.ErrorIs(t, err, ErrFileHeld)
	require.Less(t, time.Since(start), oplockTimeout)

	release()
	f, err := OpenFile(first)
	require.NoError(t, err)
	require.NoError(t, f.Close())
}

func TestOpenFileAsksTheHolder(t *testing.T) {
	path := writeTemp(t, []byte("hello"))
	oplock.Lend(t, path)
	b, err := ReadFile(path, 10, time.Second)
	require.NoError(t, err)
	require.Equal(t, "hello", string(b))
}

func TestLimitFileWait(t *testing.T) {
	t.Cleanup(func() { oplockBackoffEnd.Store(0) })
	path := writeTemp(t, []byte("hello"))
	open := func() (canceled bool, err error) {
		canceled = LimitFileWait(func() {
			// Windows opens more than one file in some functions
			for range 2 {
				_, err = os.Stat(path)
				require.NoError(t, err)
				var f *os.File
				if f, err = os.Open(path); err == nil {
					_ = f.Close()
				}
			}
		})
		return
	}
	canceled, err := open()
	require.NoError(t, err)
	require.False(t, canceled)
	require.False(t, inOplockBackoff())

	release := oplock.Hold(t, path)
	start := time.Now()
	canceled, err = open()
	require.ErrorIs(t, err, windows.ERROR_OPERATION_ABORTED)
	require.True(t, canceled)
	require.Less(t, time.Since(start), 10*oplockTimeout)

	// many files can't add up to a long wait
	start = time.Now()
	_, err = open()
	require.ErrorIs(t, err, windows.ERROR_OPERATION_ABORTED)
	require.Less(t, time.Since(start), oplockTimeout)

	release()
	_, err = open()
	require.NoError(t, err)
}

// Windows can mistake the next open for the one it is canceling, mostly on a busy
// machine, and waits for it then.
func TestLimitFileWaitManyThreads(t *testing.T) {
	t.Cleanup(func() { oplockBackoffEnd.Store(0) })
	var wg sync.WaitGroup
	start := time.Now()
	for range 4 * runtime.GOMAXPROCS(0) {
		path := writeTemp(t, []byte("hello"))
		oplock.Hold(t, path)
		wg.Go(func() {
			LimitFileWait(func() {
				for range 5 {
					_, err := os.ReadFile(path)
					assert.ErrorIs(t, err, windows.ERROR_OPERATION_ABORTED)
				}
			})
		})
	}
	wg.Wait()
	require.Less(t, time.Since(start), 20*oplockTimeout)
}

// The thread is used for other work afterwards, which must never be canceled.
func TestLimitFileWaitOnlyCancelsTheFunction(t *testing.T) {
	t.Cleanup(func() { oplockBackoffEnd.Store(0) })
	path := writeTemp(t, payload(1<<20))
	buf := make([]byte, 1<<20)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for i := range 100 {
		oplockBackoffEnd.Store(time.Now().Add(time.Minute).UnixNano())
		LimitFileWait(func() { time.Sleep(oplockBackoffTimeout + time.Duration(i-50)*100*time.Microsecond) })
		f, err := os.Open(path)
		require.NoError(t, err)
		_, err = f.Read(buf)
		require.NoError(t, err)
		require.NoError(t, f.Close())
	}
}

func BenchmarkLimitFileWait(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		LimitFileWait(func() {})
	}
}

func BenchmarkReadFile(b *testing.B) {
	path := filepath.Join(b.TempDir(), "test.bin")
	require.NoError(b, os.WriteFile(path, payload(4096), 0600))
	buf := make([]byte, 0, 4096)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := ReadFileWithPredicate(path, buf, 4096, 0, time.Second, nil); err != nil {
			b.Fatal(err)
		}
	}
}
