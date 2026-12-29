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
	"errors"
	"expvar"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/elf"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/probehandlers"
	"github.com/rabbitstack/fibratus/pkg/util/mountinfo"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const (
	// maxFiles and maxCacheSize limit the cache by the number of files and by the bytes
	// that their symbols take up.
	maxFiles     = 1024
	maxCacheSize = 64 << 20

	// maxWait is how long an event waits for the symbols of a file that wasn't read before.
	// Those of the C library take a third of a millisecond.
	maxWait = 10 * time.Millisecond

	// maxReaders is how many files are read at the same time.
	maxReaders = 2

	// Files are read for a tenth of the time at most, or else a program could keep the
	// sensor busy with ever new ones. maxBurst is the time that can be saved up. No file
	// counts for more than that, because it merely waits for the disk if it takes longer.
	maxBurst = 250 * time.Millisecond

	// retryInterval is when to give a file that couldn't be read another try. The next
	// process may see it under a path that leads somewhere.
	retryInterval = 10 * time.Second

	// maxMountsSize limits the size of the mount table. Anybody can create 100,000 mounts.
	maxMountsSize = 1 << 20
)

var (
	// framesSkipped counts the frames without a symbol because the file wasn't read in time.
	framesSkipped = expvar.NewInt("symbolizer.frames.skipped")

	// readErrors counts the attempts to read the symbols of a file that failed.
	readErrors = expvar.NewInt("symbolizer.read.errors")
)

// file is what the cache knows about a file.
type file struct {
	symbols *elf.Symbols // nil if they aren't available
	retry   time.Time    // when to read the file again in this case
}

type result struct {
	id      callstack.FileID
	symbols *elf.Symbols
	took    time.Duration
}

// Symbolizer finds out which functions the frames of the callstacks belong to. Goroutines of
// their own read the files, because one on a dead network mount takes forever. Everything
// else happens in HandleEvent.
type Symbolizer struct {
	files *simplelru.LRU[callstack.FileID, file]
	size  int // bytes in the cache

	// reading has the device of every file that is being read. These are different ones, so
	// a dead mount doesn't keep more than one reader.
	reading []uint32
	results chan result
	// pause is when the next file may be read.
	pause time.Time

	read func(pid uint32, path string, id callstack.FileID) (*elf.Symbols, error)
}

// NewSymbolizer builds a new symbolizer.
func NewSymbolizer() *Symbolizer {
	s := &Symbolizer{results: make(chan result, maxReaders), read: readSymbols}
	s.files, _ = simplelru.NewLRU(maxFiles, func(_ callstack.FileID, f file) { s.size -= f.symbols.Size() })
	return s
}

// ID returns the symbolizer event handler identifier.
func (*Symbolizer) ID() probehandlers.ID { return probehandlers.Symbolizer }

// HandleEvent names the functions in the callstack of the event.
func (s *Symbolizer) HandleEvent(e *event.Event) error {
	for i := range e.Callstack {
		f := &e.Callstack[i]
		// anything else is not a file, or its path has been cut
		if !filepath.IsAbs(f.Module) {
			continue
		}
		syms := s.symbolsOf(e.PID, f)
		if syms == nil {
			continue
		}
		// the call can be the last instruction of the function, so the address that it
		// returns to doesn't have to be in the same one
		if name, distance := syms.Lookup(f.FileOffset - 1); name != "" {
			f.Symbol, f.Offset = name, distance+1
		}
	}
	return nil
}

// symbolsOf returns the symbols of the file that the frame is in. It returns nil if they
// aren't available.
func (s *Symbolizer) symbolsOf(pid uint32, f *callstack.Frame) *elf.Symbols {
	for len(s.results) > 0 {
		s.add(<-s.results)
	}
	known, ok := s.files.Get(f.File)
	if known.symbols != nil {
		return known.symbols
	}
	now := time.Now()
	if ok && now.Before(known.retry) {
		return nil
	}
	if slices.Contains(s.reading, f.File.Dev) || len(s.reading) == maxReaders || now.Before(s.pause) {
		framesSkipped.Add(1)
		return nil
	}

	id, path := f.File, f.Module
	s.reading = append(s.reading, id.Dev)
	go func() {
		start := time.Now()
		syms, err := s.read(pid, path, id)
		if err != nil {
			readErrors.Add(1)
			log.Debugf("no symbols for %s: %v", path, err)
		}
		s.results <- result{id, syms, time.Since(start)}
	}()
	timeout := time.After(maxWait)
	for {
		select {
		case r := <-s.results:
			s.add(r)
			if r.id == id {
				return r.symbols
			}
		case <-timeout:
			framesSkipped.Add(1)
			return nil
		}
	}
}

// add puts the symbols of a file that has been read into the cache.
func (s *Symbolizer) add(r result) {
	now := time.Now()
	s.reading = slices.DeleteFunc(s.reading, func(dev uint32) bool { return dev == r.id.Dev })
	if earliest := now.Add(-10 * maxBurst); s.pause.Before(earliest) {
		s.pause = earliest
	}
	s.pause = s.pause.Add(10 * min(r.took, maxBurst))

	s.files.Add(r.id, file{symbols: r.symbols, retry: now.Add(retryInterval)})
	s.size += r.symbols.Size()
	for s.size > maxCacheSize {
		s.files.RemoveOldest()
	}
}

// readSymbols reads the symbols of the file that the process sees under the path.
func readSymbols(pid uint32, path string, id callstack.FileID) (*elf.Symbols, error) {
	f, err := open(path, id)
	if err != nil {
		if f = openInContainer(pid, path, id); f == nil {
			return nil, err
		}
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return elf.ReadSymbols(f, uint64(st.Size()))
}

// open opens the file if it is the one that the process has in memory. The path can lead to
// another file by now, or in the mount namespace of the sensor.
func open(path string, id callstack.FileID) (*os.File, error) {
	// this only looks up the file, because to open a device can have consequences
	fd, err := unix.Open(path, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Ino != id.Ino || uint64(st.Ctim.Nano()) != id.Ctime {
		return nil, errors.New("another file has the path")
	}
	return os.Open(fmt.Sprintf("/proc/self/fd/%d", fd))
}

// openInContainer opens the file in one of the layers that the root directory of a container
// consists of. In contrast to the root directory itself, that takes no privileges. It returns
// nil if there is no such file.
func openInContainer(pid uint32, path string, id callstack.FileID) *os.File {
	table, err := os.Open(fmt.Sprintf("/proc/%d/mountinfo", pid))
	if err != nil {
		return nil
	}
	defer table.Close()
	mounts, err := mountinfo.Parse(io.LimitReader(table, maxMountsSize))
	if err != nil {
		return nil
	}
	for _, path := range pathsInLayers(mounts, path) {
		if f, err := open(path, id); err == nil {
			return f
		}
	}
	return nil
}

// pathsInLayers returns where the file can be if the path leads into an overlay. The layers
// are directories of the host.
func pathsInLayers(mounts []mountinfo.Mount, path string) []string {
	var (
		mount mountinfo.Mount
		rel   string // the path in the mounted file system
	)
	for _, m := range mounts {
		if r, ok := strings.CutPrefix(path, strings.TrimSuffix(m.Point, "/")+"/"); ok && len(m.Point) >= len(mount.Point) {
			mount, rel = m, filepath.Join(m.Root, r)
		}
	}
	if mount.Type != "overlay" {
		return nil
	}
	var paths []string
	for _, opt := range mount.Options {
		name, layers, _ := strings.Cut(opt, "=")
		if name != "upperdir" && name != "lowerdir" && name != "lowerdir+" {
			continue
		}
		for layer := range strings.SplitSeq(layers, ":") {
			if filepath.IsAbs(layer) {
				paths = append(paths, filepath.Join(layer, rel))
			}
		}
	}
	return paths
}
