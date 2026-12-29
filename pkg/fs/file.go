//go:build windows
// +build windows

/*
 * Copyright 2019-2020 by Nedim Sabic Sabic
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

package fs

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"expvar"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/golang/groupcache/singleflight"
	"github.com/rabbitstack/fibratus/pkg/pe"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/ntstatus"
	"github.com/rabbitstack/fibratus/pkg/util/wildcard"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
	"golang.org/x/time/rate"
)

const (
	directoryFile = 0x00000001 // file being created or opened is a directory file

	deviceCDROM      = 0x00000002
	deviceCDROMFs    = 0x00000003
	deviceController = 0x00000004
	deviceDatalink   = 0x00000005
	deviceDFS        = 0x00000006
	deviceDisk       = 0x00000007
	deviceDiskFs     = 0x00000008

	devMailslot  = 0x0000000c
	devNamedPipe = 0x00000011

	devConsole = 0x00000050
)

// metadataStoreQueueSize is the capacity of the async request channel.
const metadataStoreQueueSize = 1500

// settleTime is how long the request for the created file is held back. The deletion
// of the short-lived file arrives in the meantime, since that is longer than the
// pipeline delays the events.
const settleTime = time.Second

const negativeTTL = time.Minute // cache TTL for negative (non-PE) entries
const maxEntries = 50000        // negative entries are not added beyond this

// maxKeyLen is the length of the longest path the store keeps. maxEntries bounds only
// the number of the paths, so a program that creates files with long paths could
// inflate the memory of the sensor.
const maxKeyLen = 1024

var fsMetadataAsyncRequestDrops = expvar.NewInt("fs.metadata.async.request.drops")

var fsMetadataCount = expvar.NewInt("fs.metadata.count")

var fsMetadataFileParseErrors = expvar.NewMap("fs.metadata.file.parse.errors")

var fsMetadataCacheHits = expvar.NewInt("fs.metadata.cache.hits")

var fsMetadataCacheMisses = expvar.NewInt("fs.metadata.cache.misses")

var fsMetadataEvictions = expvar.NewInt("fs.metadata.evictions")

// ErrSkippedFile signals the file processing is skipped.
var ErrSkippedFile = func(path string) error { return fmt.Errorf("skipped file: %s", path) }

var metadataStore *FileMetadataStore
var onceMetadataStore sync.Once

// metadataTTL is the maximum age of an untouched cache entry before the GC evicts it.
var metadataTTL = 10 * time.Minute

var (
	errNotPE       = errors.New("not a PE file")
	errShortFile   = errors.New("file too short to classify")
	errRateLimited = errors.New("rate-limited for PE parsing")
)

// windowsUpdateWildcards lists system directories commonly touched during
// updates, servicing, recovery, and component store operations.
// Excluded from metastore because they generate a lot of legitimate file
// activity.
type windowsUpdateWildcards []string

func (w *windowsUpdateWildcards) Accept(path string) bool {
	for _, wc := range *w {
		if wildcard.Match(wc, path, false) {
			return true
		}
	}
	return false
}

// moduleWildcards accepts well-known system executable or DLL paths.
type moduleWildcards map[string]struct{}

var sysroot string
var sysrootOnce sync.Once

func (w *moduleWildcards) Accept(path string) bool {
	sysrootOnce.Do(func() {
		sysroot = os.Getenv("SystemRoot")
		if sysroot == "" {
			sysroot = os.Getenv("SYSTEMROOT")
		}
		if sysroot == "" {
			sysroot = "C:\\Windows"
		}
	})

	n := strings.ToLower(filepath.Base(path))
	_, ok := (*w)[n]
	if !ok {
		return false
	}

	return wildcard.Match(filepath.Join(sysroot, "System32", n), path, false) ||
		wildcard.Match(filepath.Join(sysroot, "Syswow64", n), path, false)
}

// FileInfo represents file metadata.
type FileInfo struct {
	IsExecutable bool
	IsDLL        bool
	IsDriver     bool
	IsDotnet     bool

	negative bool

	// accessed is updated on every cache lookup to drive TTL-based eviction.
	accessed atomic.Int64
}

func (f *FileInfo) keepalive() {
	now := time.Now().UnixNano()
	if now-f.accessed.Load() > int64(time.Second) {
		f.accessed.Store(now)
	}
}

func (f *FileInfo) expired(now time.Time) bool {
	ttl := metadataTTL
	if f.negative {
		ttl = negativeTTL
	}
	return now.Sub(f.lastAccessed()) > ttl
}

func (f *FileInfo) lastAccessed() time.Time {
	return time.Unix(0, f.accessed.Load())
}

type Request struct {
	Path   string
	IsSeed bool // request originated from the initial rundown
	Sync   bool // caller is invoking a sync resolution

	due time.Time // when the deferred request is processed
}

func GetMetadataStore() *FileMetadataStore {
	onceMetadataStore.Do(func() {
		metadataStore = newFileMetadataStore()
	})

	return metadataStore
}

func InitMetadataStore() {
	onceMetadataStore.Do(func() {
		metadataStore = newFileMetadataStore()
	})
}

// FileMetadataStore contains metainfo of PE files derived
// from file creation or DLL loading. Metadata store is
// invalidated on various signals such as file overwriting
// deletion or renaming.
//
// Metadata resolution is asynchronous. File and module events
// insert a pending entry immediately and enqueue a worker job.
type FileMetadataStore struct {
	mux   sync.RWMutex
	files map[string]*FileInfo

	requests chan Request
	deferred chan Request

	stop      chan struct{}
	closeOnce sync.Once
	group     singleflight.Group

	purger *time.Ticker

	limiter *rate.Limiter

	// pending are the paths of the queued requests. The request whose path isn't
	// there anymore is withdrawn.
	pending sync.Map

	windowsUpdateWildcards windowsUpdateWildcards
	wellKnownDLLs          moduleWildcards
	wellKnownExecutables   moduleWildcards
}

func newFileMetadataStore() *FileMetadataStore {
	s := &FileMetadataStore{
		files:    make(map[string]*FileInfo, 1024),
		requests: make(chan Request, metadataStoreQueueSize),
		deferred: make(chan Request, metadataStoreQueueSize),
		stop:     make(chan struct{}),
		purger:   time.NewTicker(time.Minute),
		limiter:  rate.NewLimiter(100, 120), // 100 ops/sec, burst 120
		windowsUpdateWildcards: []string{
			`?:\$winreagent\scratch\*`,
			`?:\windows\winsxs\*`,
			`?:\windows\cbstemp\*`,
			`?:\windows\softwaredistribution\*`,
		},
		wellKnownDLLs: map[string]struct{}{
			"ntdll.dll":            {},
			"kernel32.dll":         {},
			"kernelbase.dll":       {},
			"kernel.appcore.dll":   {},
			"user32.dll":           {},
			"gdi32.dll":            {},
			"gdi32full.dll":        {},
			"advapi32.dll":         {},
			"msvcrt.dll":           {},
			"msvcp_win.dll":        {},
			"sechost.dll":          {},
			"rpcrt4.dll":           {},
			"combase.dll":          {},
			"ucrtbase.dll":         {},
			"win32u.dll":           {},
			"bcryptprimitives.dll": {},
			"ole32.dll":            {},
			"oleacc.dll":           {},
			"oleaut32.dll":         {},
			"shell32.dll":          {},
			"shlwapi.dll":          {},
			"shcore.dll":           {},
			"imm32.dll":            {},
			"ntmarta.dll":          {},
			"setupapi.dll":         {},
			"crypt32.dll":          {},
			"cryptbase.dll":        {},
			"bcrypt.dll":           {},
			"ws2_32.dll":           {},
			"wintrust.dll":         {},
			"netapi32.dll":         {},
			"powrprof.dll":         {},
			"psapi.dll":            {},
			"userenv.dll":          {},
			"profapi.dll":          {},
			"clbcatq.dll":          {},
			"windows.storage.dll":  {},
			"uxtheme.dll":          {},
			"dwmapi.dll":           {},
			"mscoree.dll":          {},
			"wintypes.dll":         {},
		},
		wellKnownExecutables: map[string]struct{}{
			// core OS / boot processes
			"smss.exe":     {},
			"csrss.exe":    {},
			"wininit.exe":  {},
			"winlogon.exe": {},
			"services.exe": {},
			"lsass.exe":    {},
			"svchost.exe":  {},
			"lsm.exe":      {},

			// desktop / shell
			"explorer.exe":                {},
			"dwm.exe":                     {},
			"sihost.exe":                  {},
			"taskhostw.exe":               {},
			"fontdrvhost.exe":             {},
			"ctfmon.exe":                  {},
			"shellexperiencehost.exe":     {},
			"startmenuexperiencehost.exe": {},
			"searchhost.exe":              {},
			"searchapp.exe":               {},
			"searchindexer.exe":           {},

			// common subsystem / broker processes
			"runtimebroker.exe":      {},
			"dllhost.exe":            {},
			"conhost.exe":            {},
			"wmiprvse.exe":           {},
			"spoolsv.exe":            {},
			"taskeng.exe":            {},
			"taskhost.exe":           {},
			"backgroundtaskhost.exe": {},

			// security / update related
			"smartscreen.exe":           {},
			"securityhealthservice.exe": {},
			"securityhealthsystray.exe": {},
			"msmpeng.exe":               {},
			"nissrv.exe":                {},
			"mpcmdrun.exe":              {},
			"trustedinstaller.exe":      {},
			"tiworker.exe":              {},
			"wuauclt.exe":               {},
			"usoclient.exe":             {},

			// remote/session infra
			"logonui.exe":  {},
			"userinit.exe": {},
		},
	}

	numWorkers := 2
	if runtime.NumCPU() >= 16 {
		numWorkers = 4
	}
	for range numWorkers {
		go s.runWorker()
	}

	go s.runDeferred()
	go s.runGC()

	return s
}

// DoRequest submits a file meta request and blocks until the result is ready.
// Use this when the caller must make an allow/deny decision such as
// in the field accessors.
func (s *FileMetadataStore) DoRequest(path string) *FileInfo {
	p := s.normalizePath(path)
	if f, ok := s.lookup(p); ok {
		return f
	}

	if s.windowsUpdateWildcards.Accept(p) {
		return nil
	}

	if s.wellKnownDLLs.Accept(p) {
		return s.addDLL(p)
	}
	if s.wellKnownExecutables.Accept(p) {
		return s.addExecutable(p)
	}

	return s.resolve(Request{Path: p, Sync: true})
}

// DoRequestAsync queues the file meta request and returns immediately.
func (s *FileMetadataStore) DoRequestAsync(path string, isSeed bool) {
	s.enqueue(s.requests, Request{Path: s.normalizePath(path), IsSeed: isSeed})
}

// DoRequestDeferred is DoRequestAsync for the file that was just created. Most of the
// short-lived files are gone before their event is processed. The request waits
// for the event of the deletion, which withdraws it. If too many requests wait,
// the workers get it right away.
func (s *FileMetadataStore) DoRequestDeferred(path string) {
	queue := s.deferred
	if len(queue) == cap(queue) {
		queue = s.requests
	}
	s.enqueue(queue, Request{Path: s.normalizePath(path), due: time.Now().Add(settleTime)})
}

func (s *FileMetadataStore) enqueue(queue chan<- Request, r Request) {
	p := r.Path
	if s.contains(p) {
		return
	}

	if s.windowsUpdateWildcards.Accept(p) {
		return
	}

	if s.wellKnownDLLs.Accept(p) {
		_ = s.addDLL(p)
		return
	}
	if s.wellKnownExecutables.Accept(p) {
		_ = s.addExecutable(p)
		return
	}

	if _, loaded := s.pending.LoadOrStore(p, struct{}{}); loaded {
		return
	}

	s.send(queue, r)
}

func (s *FileMetadataStore) send(queue chan<- Request, r Request) {
	select {
	case queue <- r:
	default:
		s.pending.Delete(r.Path)
		// queue is full
		fsMetadataAsyncRequestDrops.Add(1)
	}
}

func (s *FileMetadataStore) Close() {
	s.closeOnce.Do(func() {
		s.purger.Stop()
		close(s.stop)
	})
}

func (s *FileMetadataStore) AddFile(path string, f *FileInfo) {
	s.add(s.normalizePath(path), f)
}

func (s *FileMetadataStore) add(path string, f *FileInfo) {
	key := storeKey(path)
	f.keepalive()
	s.mux.Lock()
	defer s.mux.Unlock()
	if f.negative && len(s.files) >= maxEntries {
		return
	}
	if _, ok := s.files[key]; !ok {
		fsMetadataCount.Add(1)
	}
	s.files[key] = f
}

// RemoveFile invalidates the metadata of the file and withdraws the queued request.
func (s *FileMetadataStore) RemoveFile(path string) {
	p := s.normalizePath(path)
	s.pending.Delete(p)
	key := storeKey(p)
	s.mux.Lock()
	defer s.mux.Unlock()
	if _, ok := s.files[key]; ok {
		delete(s.files, key)
		fsMetadataCount.Add(-1)
	}
}

func (s *FileMetadataStore) runWorker() {
	for {
		select {
		case r := <-s.requests:
			s.processRequest(r)
		case <-s.stop:
			return
		}
	}
}

// runDeferred hands the deferred requests over to the workers once they are due.
// The requests are due in the order they are queued.
func (s *FileMetadataStore) runDeferred() {
	for {
		select {
		case r := <-s.deferred:
			if s.isWithdrawn(r) {
				continue
			}
			if wait := time.Until(r.due); wait > 0 {
				select {
				case <-time.After(wait):
				case <-s.stop:
					return
				}
			}
			s.send(s.requests, r)
		case <-s.stop:
			return
		}
	}
}

func (s *FileMetadataStore) isWithdrawn(r Request) bool {
	_, ok := s.pending.Load(r.Path)
	return !ok
}

// gc removes entries that have not been accessed within sigTTL.
// It reads the accessed timestamp via an atomic load, so it does not
// need to hold the write lock while computing ages.
func (s *FileMetadataStore) runGC() {
	for {
		select {
		case <-s.purger.C:
			s.gc()
		case <-s.stop:
			return
		}
	}
}

func (s *FileMetadataStore) gc() {
	now := time.Now()

	// collect stale files under a read lock to minimize write-lock hold time
	s.mux.RLock()
	var paths []string
	for path, file := range s.files {
		if file.expired(now) {
			paths = append(paths, path)
		}
	}
	s.mux.RUnlock()

	if len(paths) == 0 {
		return
	}

	s.mux.Lock()
	for _, path := range paths {
		file := s.files[path]
		// re-check under the write lock: the entry may have been
		// refreshed between the RUnlock above and this Lock
		if file != nil && file.expired(now) {
			log.Debugf("evicting file metadata for %s", path)
			fsMetadataCount.Add(-1)
			fsMetadataEvictions.Add(1)
			delete(s.files, path)
		}
	}
	s.mux.Unlock()
}

func (s *FileMetadataStore) processRequest(r Request) {
	// released before the file is read, so the request made after the file
	// has changed isn't taken for this one
	if _, ok := s.pending.LoadAndDelete(r.Path); !ok {
		return
	}
	_ = s.resolve(r)
}

func (s *FileMetadataStore) lookup(path string) (*FileInfo, bool) {
	key := storeKey(path)
	s.mux.RLock()
	f := s.files[key]
	s.mux.RUnlock()
	if f == nil {
		return nil, false
	}
	fsMetadataCacheHits.Add(1)
	f.keepalive()
	if f.negative {
		return nil, true
	}
	return f, true
}

func (s *FileMetadataStore) contains(path string) bool {
	_, contains := s.lookup(path)
	return contains
}

func (s *FileMetadataStore) addDLL(path string) *FileInfo {
	f := &FileInfo{IsDLL: true}
	s.add(path, f)
	return f
}

func (s *FileMetadataStore) addExecutable(path string) *FileInfo {
	f := &FileInfo{IsExecutable: true}
	s.add(path, f)
	return f
}

func (s *FileMetadataStore) get(path string) *FileInfo {
	key := storeKey(path)
	s.mux.RLock()
	f := s.files[key]
	s.mux.RUnlock()
	if f != nil {
		fsMetadataCacheHits.Add(1)
		f.keepalive()
	}
	return f
}

func (s *FileMetadataStore) resolve(r Request) *FileInfo {
	path := r.Path
	if f, ok := s.lookup(r.Path); ok {
		return f
	}

	v, err := s.group.Do(path, func() (res any, err error) {
		defer func() { // a malformed PE must not kill the worker or hang callers
			if rec := recover(); rec != nil {
				err = fmt.Errorf("panic parsing PE %s: %v", r.Path, rec)
			}
		}()

		if f, ok := s.lookup(r.Path); ok {
			return f, nil // a previous flight may have filled it
		}

		parsed, err := s.parsePE(path, r.IsSeed || r.Sync)
		switch {
		case errors.Is(err, errNotPE), errors.Is(err, sys.ErrFileSkipped):
			s.add(r.Path, &FileInfo{negative: true})
			return (*FileInfo)(nil), nil
		case err != nil:
			return nil, err
		}
		f := &FileInfo{
			IsDLL: parsed.IsDLL, IsDriver: parsed.IsDriver,
			IsExecutable: parsed.IsExecutable, IsDotnet: parsed.IsDotnet,
		}
		s.add(r.Path, f)
		fsMetadataCacheMisses.Add(1)
		return f, nil
	})

	if err != nil {
		return nil
	}
	return v.(*FileInfo)
}

func errDesc(err error) string {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return err.Error()
}

// peBufs pools the buffers the PE files are read into. ParseBytes copies all
// it keeps, so the buffer is reused once the file is parsed. A buffer grown
// past maxPooledPEBuf for an outlier file is left to the GC.
var peBufs = sync.Pool{New: func() any { return new([]byte) }}

const maxPooledPEBuf = 2 * 1024 * 1024

func (s *FileMetadataStore) parsePE(path string, noLimit bool) (*pe.PE, error) {
	accept := func(head []byte) error {
		if err := isPE(head); err != nil {
			return err
		}
		// the limiter only guards the expensive full read
		if !noLimit && !s.limiter.Allow() {
			return errRateLimited
		}
		return nil
	}

	const size = 8 * 1024 * 1024 // 8MB
	bp := peBufs.Get().(*[]byte)
	defer peBufs.Put(bp)
	data, err := sys.ReadFileWithPredicate(path, *bp, size, 1024, time.Millisecond*500, accept)
	if cap(data) > cap(*bp) && cap(data) <= maxPooledPEBuf {
		*bp = data[:0]
	}
	switch {
	case err == nil:
	case errors.Is(err, errNotPE), errors.Is(err, errShortFile),
		errors.Is(err, errRateLimited), errors.Is(err, sys.ErrFileSkipped):
		return nil, err
	default:
		fsMetadataFileParseErrors.Add(errDesc(err), 1)
		return nil, err
	}

	parsed, err := pe.ParseBytes(data, pe.WithSections(), pe.WithSymbols(), pe.WithCLR())
	if err != nil {
		fsMetadataFileParseErrors.Add(errDesc(err), 1)
		return nil, err
	}
	return parsed, nil
}

func (s *FileMetadataStore) normalizePath(path string) string {
	return strings.ToLower(path)
}

// storeKey returns the key the metadata of the file is stored under. The digest stands
// in for the outlier path. Programs choose the paths, so with a weaker hash they could
// make two files share the metadata and hide an executable.
func storeKey(path string) string {
	if len(path) <= maxKeyLen {
		return path
	}
	sum := sha256.Sum256([]byte(path))
	return hex.EncodeToString(sum[:])
}

// isPE validates the DOS and NT signatures from the first 1KB.
func isPE(h []byte) error {
	if len(h) < 64 {
		return errShortFile // file may not be written yet
	}
	if h[0] != 'M' || h[1] != 'Z' {
		return errNotPE
	}
	off := binary.LittleEndian.Uint32(h[0x3c:0x40])
	if uint64(off)+4 > uint64(len(h)) {
		return nil // NT header beyond the probe size
	}
	if string(h[off:off+4]) != "PE\x00\x00" {
		return errNotPE
	}
	return nil
}

// GetFileType returns the underlying file type. The opts and status parameters correspond to the NtCreateFile
// CreateOptions argument that specifies the options to be applied when creating or opening the file, and to the
// NT status the call completed with.
func GetFileType(filename string, opts, status uint32) FileType {
	if filename == "" {
		return Other
	}
	// the create with the FILE_DIRECTORY_FILE flag fails unless the target is a directory, so
	// its success proves it. A reparsed create hasn't reached the final target, so it doesn't
	if (opts&directoryFile) != 0 && ntstatus.IsSuccess(status) && windows.NTStatus(status) != windows.STATUS_REPARSE {
		return Directory
	}
	// FILE_DIRECTORY_FILE flag only gives us a hint on the CreateFile op outcome. If this flag is
	// not present in the argument but the file is a directory, we can apply some simple heuristics
	// like checking the extension/suffix, even though they are not bullet-proof
	if filename[:len(filename)-1] == "\\" || filepath.Ext(filename) == "" {
		return Directory
	}
	// non directory file can be a regular file, logical, virtual or physical device or a volume.
	// If the filename doesn't start with a drive letter it's probably not a regular
	// file since we already have mapped the DOS name to drive letter
	if !strings.HasPrefix(filename, "\\Device") {
		return Regular
	}
	// if the filename contains the HardiskVolume string then we assume it is a file. This
	// could happen if we fail to resolve the DOS name
	if strings.HasPrefix(filename, "\\Device\\HarddiskVolume") {
		return Regular
	}
	// logical, virtual, physical device or a volume
	// obtain the device type that is linked to this file object
	return getFileTypeFromVolumeInfo(filename)
}

// queryVolumeCalls represents the number of times the query volume function was called
var queryVolumeCalls = expvar.NewInt("file.query.volume.info.calls")

func getFileTypeFromVolumeInfo(filename string) FileType {
	f, err := sys.OpenFile(filename)
	if err != nil {
		return Other
	}
	defer f.Close()

	queryVolumeCalls.Add(1)

	var (
		iosb windows.IO_STATUS_BLOCK
		dev  sys.FileFsDeviceInformation
	)
	err = sys.NtQueryVolumeInformationFile(
		windows.Handle(f.Fd()),
		&iosb,
		uintptr(unsafe.Pointer(&dev)),
		uint32(unsafe.Sizeof(dev)),
		sys.FileFsDeviceInformationClass,
	)
	if err != nil {
		return Other
	}
	switch dev.Type {
	case deviceCDROM, deviceCDROMFs, deviceController,
		deviceDatalink, deviceDFS, deviceDisk, deviceDiskFs:
		if sys.PathIsDirectory(filename) {
			return Directory
		}
		return Regular
	case devConsole:
		return Console
	case devMailslot:
		return Mailslot
	case devNamedPipe:
		return Pipe
	default:
		return Other
	}
}
