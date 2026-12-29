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

package symbolize

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/elf"
	"github.com/rabbitstack/fibratus/pkg/elf/elftest"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/util/mountinfo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// library exports two functions, one right behind the other.
func library() []byte {
	return elftest.Object{Dynsym: []elftest.Symbol{
		elftest.Func("connect", elftest.CodeAddress+0x100, 0x20),
		elftest.Func("accept", elftest.CodeAddress+0x120, 0x20),
	}}.Build()
}

func symbolsOf(t testing.TB, b []byte) *elf.Symbols {
	t.Helper()
	syms, err := elf.ReadSymbols(bytes.NewReader(b), uint64(len(b)))
	require.NoError(t, err)
	return syms
}

// newFile writes the file and returns how the kernel identifies it.
func newFile(t testing.TB, path string, b []byte) callstack.FileID {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, b, 0o644))
	return identify(t, path)
}

func identify(t testing.TB, path string) callstack.FileID {
	t.Helper()
	var st unix.Stat_t
	require.NoError(t, unix.Lstat(path, &st))
	return callstack.FileID{Ino: st.Ino, Ctime: uint64(st.Ctim.Nano()), Dev: uint32(st.Dev)}
}

func frame(module string, id callstack.FileID, offset uint64) callstack.Frame {
	return callstack.Frame{Module: module, Symbol: callstack.Unknown, File: id, FileOffset: offset}
}

// symbolOf returns the symbol that the symbolizer finds for a frame in connect.
func symbolOf(t testing.TB, s *Symbolizer, module string, id callstack.FileID) string {
	t.Helper()
	e := &event.Event{PID: uint32(os.Getpid()), Callstack: callstack.Callstack{frame(module, id, 0x1110)}}
	require.NoError(t, s.HandleEvent(e))
	return e.Callstack[0].Symbol
}

func TestSymbolizer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lib.so")
	id := newFile(t, path, library())
	s := NewSymbolizer()

	e := &event.Event{Callstack: callstack.Callstack{
		frame(path, id, 0x1200),
		frame("unbacked", callstack.FileID{}, 0x1110),
		frame(callstack.VDSO, callstack.FileID{}, 0x1110),
		frame(callstack.Unknown, callstack.FileID{}, 0),
		frame("...b/lib.so", id, 0x1110),
		// the call is the last instruction of the function
		frame(path, id, 0x1120),
		frame(path, id, 0x1121),
	}}
	require.NoError(t, s.HandleEvent(e))

	assert.Equal(t, []string{"lib.so!?", "unbacked!?", "[vdso]!?", "?!?", "lib.so!?", "lib.so!connect", "lib.so!accept"}, e.Callstack.Symbols())
	assert.Equal(t, uint64(0x20), e.Callstack[5].Offset)
	assert.Equal(t, uint64(1), e.Callstack[6].Offset)
	assert.Zero(t, e.Callstack[0].Offset)
}

func TestReadSymbols(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "lib.so")
	id := newFile(t, path, library())
	pid := uint32(os.Getpid())

	syms, err := readSymbols(pid, path, id)
	require.NoError(t, err)
	assert.Positive(t, syms.Size())

	tests := []struct {
		name string
		path func(t *testing.T) (string, callstack.FileID)
	}{
		{"file is gone", func(*testing.T) (string, callstack.FileID) { return filepath.Join(dir, "gone"), id }},
		{"another file", func(t *testing.T) (string, callstack.FileID) {
			other := filepath.Join(dir, "other.so")
			newFile(t, other, library())
			return other, id
		}},
		{"former file with the inode", func(*testing.T) (string, callstack.FileID) {
			return path, callstack.FileID{Ino: id.Ino, Ctime: id.Ctime - 1, Dev: id.Dev}
		}},
		{"link to the file", func(t *testing.T) (string, callstack.FileID) {
			link := filepath.Join(dir, "link.so")
			require.NoError(t, os.Symlink(path, link))
			return link, id
		}},
		// nobody writes to it, so opening it for reading would take forever
		{"named pipe", func(t *testing.T) (string, callstack.FileID) {
			pipe := filepath.Join(dir, "pipe")
			require.NoError(t, unix.Mkfifo(pipe, 0o644))
			return pipe, identify(t, pipe)
		}},
		{"script", func(t *testing.T) (string, callstack.FileID) {
			script := filepath.Join(dir, "script")
			return script, newFile(t, script, []byte("#!/bin/sh\n"))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path, id := tt.path(t)
			_, err := readSymbols(pid, path, id)
			assert.Error(t, err)
		})
	}
}

func TestPathsInLayers(t *testing.T) {
	mounts := []mountinfo.Mount{
		{Root: "/", Point: "/", Type: "ext4", Options: []string{"rw"}},
		{Root: "/", Point: "/", Type: "overlay", Options: []string{"rw", "lowerdir=/l/3:/l/2:l/1:", "upperdir=/diff", "workdir=/work"}},
		{Root: "/", Point: "/proc", Type: "proc", Options: []string{"rw"}},
		{Root: "/opt/app", Point: "/app", Type: "overlay", Options: []string{"lowerdir+=/a", "lowerdir+=/b"}},
		{Root: "/vol", Point: "/app/data", Type: "xfs", Options: []string{"rw"}},
	}
	tests := map[string][]string{
		"/usr/lib/libc.so.6": {"/l/3/usr/lib/libc.so.6", "/l/2/usr/lib/libc.so.6", "/diff/usr/lib/libc.so.6"},
		"/app/bin/server":    {"/a/opt/app/bin/server", "/b/opt/app/bin/server"},
		"/application":       {"/l/3/application", "/l/2/application", "/diff/application"},
		"/app/data/plugin":   nil,
		"/proc/self/exe":     nil,
	}
	for path, want := range tests {
		t.Run(path, func(t *testing.T) { assert.Equal(t, want, pathsInLayers(mounts, path)) })
	}
	assert.Nil(t, pathsInLayers(nil, "/usr/lib/libc.so.6"))
}

// readers stands in for the files.
type readers struct {
	calls atomic.Int32
	read  func(id callstack.FileID) (*elf.Symbols, error)
}

func newTestSymbolizer(r *readers) *Symbolizer {
	s := NewSymbolizer()
	s.read = func(_ uint32, _ string, id callstack.FileID) (*elf.Symbols, error) {
		r.calls.Add(1)
		return r.read(id)
	}
	return s
}

func TestSymbolizerReadsFilesOnce(t *testing.T) {
	syms := symbolsOf(t, library())
	r := &readers{read: func(callstack.FileID) (*elf.Symbols, error) { return syms, nil }}
	s := newTestSymbolizer(r)
	for range 3 {
		assert.Equal(t, "connect", symbolOf(t, s, "/lib.so", callstack.FileID{Ino: 1}))
	}
	assert.Equal(t, 1, int(r.calls.Load()))

	// the file has been replaced
	symbolOf(t, s, "/lib.so", callstack.FileID{Ino: 1, Ctime: 1})
	assert.Equal(t, 2, int(r.calls.Load()))
}

func TestSymbolizerDoesNotWaitForSlowFiles(t *testing.T) {
	syms := symbolsOf(t, library())
	synctest.Test(t, func(t *testing.T) {
		s := newTestSymbolizer(&readers{read: func(callstack.FileID) (*elf.Symbols, error) {
			time.Sleep(50 * time.Millisecond)
			return syms, nil
		}})
		start, skipped := time.Now(), framesSkipped.Value()
		assert.Equal(t, callstack.Unknown, symbolOf(t, s, "/lib.so", callstack.FileID{Ino: 1}))
		assert.Equal(t, maxWait, time.Since(start))
		// it is still being read
		assert.Equal(t, callstack.Unknown, symbolOf(t, s, "/lib.so", callstack.FileID{Ino: 1}))
		assert.Equal(t, maxWait, time.Since(start))
		assert.Equal(t, skipped+2, framesSkipped.Value())

		time.Sleep(50 * time.Millisecond)
		assert.Equal(t, "connect", symbolOf(t, s, "/lib.so", callstack.FileID{Ino: 1}))
	})
}

func TestSymbolizerSurvivesDeadMounts(t *testing.T) {
	syms := symbolsOf(t, library())
	synctest.Test(t, func(t *testing.T) {
		alive := make(chan struct{})
		r := &readers{read: func(id callstack.FileID) (*elf.Symbols, error) {
			if id.Dev == 1 {
				<-alive
			}
			return syms, nil
		}}
		s := newTestSymbolizer(r)
		for ino := range uint64(10) {
			assert.Equal(t, callstack.Unknown, symbolOf(t, s, "/mnt/lib.so", callstack.FileID{Ino: ino, Dev: 1}))
		}
		assert.Equal(t, 1, int(r.calls.Load()))
		assert.Equal(t, "connect", symbolOf(t, s, "/lib.so", callstack.FileID{Ino: 1, Dev: 2}))

		time.Sleep(time.Hour)
		close(alive)
		synctest.Wait()
		assert.Equal(t, "connect", symbolOf(t, s, "/mnt/lib.so", callstack.FileID{Ino: 0, Dev: 1}))
		// the hour doesn't keep the symbolizer from reading other files
		assert.Equal(t, "connect", symbolOf(t, s, "/mnt/lib.so", callstack.FileID{Ino: 1, Dev: 1}))
	})
}

func TestSymbolizerLimitsTheTimeForReading(t *testing.T) {
	const took = 5 * time.Millisecond
	syms := symbolsOf(t, library())
	synctest.Test(t, func(t *testing.T) {
		r := &readers{read: func(callstack.FileID) (*elf.Symbols, error) {
			time.Sleep(took)
			return syms, nil
		}}
		s := newTestSymbolizer(r)
		start := time.Now()
		for ino := uint64(0); time.Since(start) < 10*time.Second; ino++ {
			symbolOf(t, s, "/lib.so", callstack.FileID{Ino: ino})
			time.Sleep(time.Millisecond)
		}
		assert.InDelta(t, maxBurst+time.Second, time.Duration(r.calls.Load())*took, float64(50*time.Millisecond))
	})
}

func TestSymbolizerRetriesFailures(t *testing.T) {
	syms := symbolsOf(t, library())
	synctest.Test(t, func(t *testing.T) {
		r := &readers{}
		r.read = func(callstack.FileID) (*elf.Symbols, error) {
			if r.calls.Load() == 1 {
				return nil, errors.New("not there")
			}
			return syms, nil
		}
		s := newTestSymbolizer(r)
		failed := readErrors.Value()
		for range 3 {
			assert.Equal(t, callstack.Unknown, symbolOf(t, s, "/lib.so", callstack.FileID{Ino: 1}))
		}
		assert.Equal(t, 1, int(r.calls.Load()))
		assert.Equal(t, failed+1, readErrors.Value())
		time.Sleep(retryInterval)
		assert.Equal(t, "connect", symbolOf(t, s, "/lib.so", callstack.FileID{Ino: 1}))
	})
}

func TestSymbolizerLimitsTheCache(t *testing.T) {
	large := symbolsOf(t, elftest.Object{Dynsym: []elftest.Symbol{
		elftest.Func(strings.Repeat("n", 20<<20), elftest.CodeAddress, elftest.CodeSize),
	}}.Build())
	r := &readers{read: func(callstack.FileID) (*elf.Symbols, error) { return large, nil }}
	s := newTestSymbolizer(r)
	for ino := range uint64(5) {
		symbolOf(t, s, "/lib.so", callstack.FileID{Ino: ino})
		assert.LessOrEqual(t, s.size, maxCacheSize)
		assert.Equal(t, s.files.Len()*large.Size(), s.size)
	}
	assert.Equal(t, 3, s.files.Len())
	symbolOf(t, s, "/lib.so", callstack.FileID{Ino: 4})
	assert.Equal(t, 5, int(r.calls.Load()))

	small := symbolsOf(t, library())
	r.read = func(callstack.FileID) (*elf.Symbols, error) { return small, nil }
	for ino := range uint64(maxFiles + 10) {
		symbolOf(t, s, "/lib.so", callstack.FileID{Ino: 100 + ino})
	}
	assert.Equal(t, maxFiles, s.files.Len())
	assert.Equal(t, maxFiles*small.Size(), s.size)
}

func BenchmarkHandleEvent(b *testing.B) {
	syms := symbolsOf(b, library())
	s := newTestSymbolizer(&readers{read: func(callstack.FileID) (*elf.Symbols, error) { return syms, nil }})
	e := &event.Event{}
	for range 10 {
		e.Callstack = append(e.Callstack, frame("/usr/lib/lib.so", callstack.FileID{Ino: 1}, 0x1110))
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := s.HandleEvent(e); err != nil {
			b.Fatal(err)
		}
	}
}
