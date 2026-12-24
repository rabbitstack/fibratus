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
	"bytes"
	"encoding/binary"
	"errors"
	"expvar"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/time/rate"
)

func sysRoot(t *testing.T) string {
	t.Helper()
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = os.Getenv("SYSTEMROOT")
	}
	if root == "" {
		t.Skip("SystemRoot/SYSTEMROOT not set; skipping test that requires a real Windows install")
	}
	return root
}

func system32(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(sysRoot(t), "System32", name)
	if _, err := os.Stat(p); err != nil {
		t.Skipf("required system file not present: %s (%v)", p, err)
	}
	return p
}

// newTestStore builds a store without relying on the process-wide singleton
// (GetMetadataStore), so tests don't interfere with each other.
func newTestStore() *FileMetadataStore {
	return newFileMetadataStore()
}

// ---------------------------------------------------------------------
// moduleWildcards (wellKnownDLLs / wellKnownExecutables) — pure string
// matching, no disk I/O required, so these run against synthetic paths.
// ---------------------------------------------------------------------

func TestModuleWildcardsAcceptTrustedDLL(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	tests := []struct {
		name string
		path string
		want bool
	}{
		{"well-known name, System32", `c:\windows\system32\kernel32.dll`, true},
		{"well-known name, SysWOW64", `c:\windows\syswow64\ntdll.dll`, true},
		{"unknown name, System32", `c:\windows\system32\totally-unknown.dll`, false},
		{"well-known name, wrong directory", `c:\temp\kernel32.dll`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := s.wellKnownDLLs.Accept(tt.path); got != tt.want {
				t.Errorf("Accept(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestModuleWildcardsAcceptTrustedExecutable(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	tests := []struct {
		name string
		path string
		want bool
	}{
		{"well-known name, System32", `c:\windows\system32\svchost.exe`, true},
		{
			"well-known name but lives outside System32 (explorer.exe is under %SystemRoot%, not System32)",
			`c:\windows\explorer.exe`,
			false,
		},
		{"unknown name, System32", `c:\windows\system32\notepad.exe`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := s.wellKnownExecutables.Accept(tt.path); got != tt.want {
				t.Errorf("Accept(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestModuleWildcardsRejectsSiblingDirectorySpoof(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	path := `c:\windows\system32fake\kernel32.dll`
	if s.wellKnownDLLs.Accept(path) {
		t.Error("expected sibling-directory path (system32fake) to be rejected")
	}
}

// ---------------------------------------------------------------------
// windowsUpdateWildcards
// ---------------------------------------------------------------------

func TestWindowsUpdateWildcardsAccept(t *testing.T) {
	w := windowsUpdateWildcards{
		`?:\$winreagent\scratch\*`,
		`?:\windows\winsxs\*`,
		`?:\windows\cbstemp\*`,
		`?:\windows\softwaredistribution\*`,
	}

	tests := []struct {
		path string
		want bool
	}{
		{`c:\windows\winsxs\amd64_foo\file.dll`, true},
		{`c:\windows\softwaredistribution\download\update.cab`, true},
		{`c:\windows\system32\kernel32.dll`, false},
		{`c:\users\bob\downloads\evil.exe`, false},
	}

	for _, tt := range tests {
		if got := w.Accept(tt.path); got != tt.want {
			t.Errorf("Accept(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}

func TestNormalizePath(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	got := s.normalizePath(`C:\Windows\System32\KERNEL32.DLL`)
	want := `c:\windows\system32\kernel32.dll`
	if got != want {
		t.Errorf("normalizePath() = %q, want %q", got, want)
	}
}

// ---------------------------------------------------------------------
// FileInfo bookkeeping
// ---------------------------------------------------------------------

func TestFileInfoKeepaliveAndLastAccessed(t *testing.T) {
	f := &FileInfo{}
	before := time.Now()
	f.keepalive()
	after := time.Now()

	got := f.lastAccessed()
	if got.Before(before.Add(-time.Second)) || got.After(after.Add(time.Second)) {
		t.Errorf("lastAccessed() = %v, expected to be between %v and %v", got, before, after)
	}
}

func TestFileMetadataStoreAddAndGet(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	path := s.normalizePath(`C:\Windows\System32\kernel32.dll`)
	s.addDLL(path)

	f := s.get(path)
	if f == nil {
		t.Fatal("expected entry after addDLL, got nil")
	}
	if !f.IsDLL {
		t.Error("expected IsDLL to be true")
	}
	if !s.contains(path) {
		t.Error("expected contains() to be true")
	}
}

func TestFileMetadataStoreAddExecutable(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	path := s.normalizePath(`C:\Windows\System32\svchost.exe`)
	s.addExecutable(path)

	f := s.get(path)
	if f == nil {
		t.Fatal("expected entry after addExecutable, got nil")
	}
	if !f.IsExecutable {
		t.Error("expected IsExecutable to be true")
	}
}

func TestFileMetadataStoreRemoveFile(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	path := `C:\Windows\System32\kernel32.dll`
	s.addDLL(s.normalizePath(path))

	if !s.contains(s.normalizePath(path)) {
		t.Fatal("expected entry to be present before removal")
	}

	s.RemoveFile(path)

	if s.contains(s.normalizePath(path)) {
		t.Error("expected entry to be gone after RemoveFile")
	}
}

func TestFileMetadataStoreGetKeepsAlive(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	path := s.normalizePath(`C:\Windows\System32\kernel32.dll`)
	s.addDLL(path)

	f := s.get(path)
	old := f.lastAccessed()

	time.Sleep(1005 * time.Millisecond)
	f2 := s.get(path)
	if !f2.lastAccessed().After(old) {
		t.Error("expected lastAccessed to advance on repeated get()")
	}
}

func TestDoRequestFastPathTrustedDLL(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	// Relies on the real SystemRoot literally being named "Windows"
	// (true for the overwhelming majority of installs) since the fast
	// path no longer derives the root from the environment -- see the
	// any-drive-letter/hardcoded-root design flaw noted separately.
	path := system32(t, "kernel32.dll")

	f := s.DoRequest(path)
	if f == nil {
		t.Fatal("expected non-nil FileInfo for trusted DLL fast path")
	}
	if !f.IsDLL {
		t.Error("expected IsDLL true via fast path (well-known name + trusted dir), no PE parsing needed")
	}
	if f.IsExecutable || f.IsDriver || f.IsDotnet {
		t.Errorf("fast path should only set IsDLL, got %+v", f)
	}
}

func TestDoRequestFastPathTrustedExecutable(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	path := system32(t, "svchost.exe")

	f := s.DoRequest(path)
	if f == nil {
		t.Fatal("expected non-nil FileInfo for trusted executable fast path")
	}
	if !f.IsExecutable {
		t.Error("expected IsExecutable true via fast path")
	}
}

func TestDoRequestWindowsUpdateWildcardIsSkipped(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	root := sysRoot(t)
	path := filepath.Join(root, "WinSxS", "some-component", "file.dll")

	f := s.DoRequest(path)
	if f != nil {
		t.Errorf("expected nil for a path matching the WinSxS wildcard, got %+v", f)
	}
	if s.contains(s.normalizePath(path)) {
		t.Error("wildcard-matched paths should never be cached")
	}
}

func TestDoRequestRealPEParsingUnlistedDLL(t *testing.T) {
	path := system32(t, "version.dll")

	s := newTestStore()
	defer s.Close()

	if _, known := s.wellKnownDLLs[strings.ToLower(filepath.Base(path))]; known {
		t.Skip("version.dll is now in wellKnownDLLs; pick another unlisted DLL to keep testing the slow path")
	}

	f := s.DoRequest(path)
	if f == nil {
		t.Fatal("expected a resolved FileInfo from real PE parsing")
	}
	if !f.IsDLL {
		t.Error("expected IsDLL true from parsed PE headers")
	}
	if f.IsExecutable {
		t.Error("did not expect IsExecutable true for a DLL")
	}
}

func TestDoRequestRealPEParsingUnlistedExecutable(t *testing.T) {
	path := system32(t, "notepad.exe")

	s := newTestStore()
	defer s.Close()

	if _, known := s.wellKnownExecutables[strings.ToLower(filepath.Base(path))]; known {
		t.Skip("notepad.exe is now in wellKnownExecutables; pick another unlisted exe to keep testing the slow path")
	}

	f := s.DoRequest(path)
	if f == nil {
		t.Fatal("expected a resolved FileInfo from real PE parsing")
	}
	if !f.IsExecutable {
		t.Error("expected IsExecutable true from parsed PE headers")
	}
	if f.IsDLL {
		t.Error("did not expect IsDLL true for a plain executable")
	}
}

func TestDoRequestRealPEParsingDotnetAssembly(t *testing.T) {
	root := sysRoot(t)

	matches, err := filepath.Glob(filepath.Join(root, "Microsoft.NET", "Framework64", "*", "System.IO.dll"))
	if err != nil || len(matches) == 0 {
		t.Skip("no .NET Framework csc.exe found on this machine")
	}

	var path string
	for _, c := range matches {
		if _, err := os.Stat(c); err == nil {
			path = c
			break
		}
	}
	if path == "" {
		t.Skip("no .NET Framework csc.exe found on this machine")
	}

	s := newTestStore()
	defer s.Close()

	f := s.DoRequest(path)
	if f == nil {
		t.Fatal("expected a resolved FileInfo")
	}
	if !f.IsDotnet {
		t.Error("expected IsDotnet true for a managed .NET executable")
	}
}

func TestDoRequestNonexistentFileReturnsNil(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	path := filepath.Join(sysRoot(t), "System32", "this-file-does-not-exist-12345.dll")

	f := s.DoRequest(path)
	if f != nil {
		t.Errorf("expected nil FileInfo for a nonexistent file, got %+v", f)
	}
	if s.contains(s.normalizePath(path)) {
		t.Error("a failed parse should not populate the cache")
	}
}

func TestDoRequestAsyncPopulatesCacheEventually(t *testing.T) {
	path := system32(t, "version.dll")

	s := newTestStore()
	defer s.Close()

	s.DoRequestAsync(path, false)

	deadline := time.Now().Add(2 * time.Second)
	var f *FileInfo
	for time.Now().Before(deadline) {
		if f = s.get(s.normalizePath(path)); f != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if f == nil {
		t.Fatal("expected DoRequestAsync to eventually populate the cache")
	}
	if !f.IsDLL {
		t.Error("expected IsDLL true")
	}
}

func TestDoRequestAsyncIsNoopWhenAlreadyCached(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	path := s.normalizePath(`C:\Windows\System32\kernel32.dll`)
	s.addDLL(path)
	original := s.get(path)

	s.DoRequestAsync(`C:\Windows\System32\kernel32.dll`, false)
	time.Sleep(50 * time.Millisecond)

	if got := s.get(path); got != original {
		t.Error("expected DoRequestAsync to leave an already-cached entry untouched")
	}
}

func TestDoRequestDeferred(t *testing.T) {
	exe := writeTestFile(t, "app.exe", realPE(t))
	gone := filepath.Join(t.TempDir(), "gone.tmp")

	var tests = []struct {
		name   string
		path   string
		events func(s *FileMetadataStore)
		cached bool
		errs   int64
	}{
		{"file stays", exe, func(s *FileMetadataStore) {
			s.DoRequestDeferred(exe)
		}, true, 0},
		{"file is deleted", gone, func(s *FileMetadataStore) {
			s.DoRequestDeferred(gone)
			time.Sleep(settleTime / 2)
			s.RemoveFile(gone)
		}, false, 0},
		{"file is created again", exe, func(s *FileMetadataStore) {
			s.DoRequestDeferred(exe)
			s.RemoveFile(exe)
			s.DoRequestDeferred(exe)
		}, true, 0},
		{"file vanishes", gone, func(s *FileMetadataStore) {
			s.DoRequestDeferred(gone)
		}, false, 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := newTestStore()
				defer s.Close()
				errs := parseErrorTotal()

				tt.events(s)
				synctest.Wait()
				if _, ok := cachedEntry(s, tt.path); ok {
					t.Error("the request must be held back")
				}

				time.Sleep(2 * settleTime)
				synctest.Wait()
				if _, ok := cachedEntry(s, tt.path); ok != tt.cached {
					t.Errorf("cached=%t, want %t", ok, tt.cached)
				}
				if got := parseErrorTotal() - errs; got != tt.errs {
					t.Errorf("got %d failed parses, want %d", got, tt.errs)
				}
				s.pending.Range(func(path, _ any) bool {
					t.Errorf("%v is still pending", path)
					return true
				})
			})
		})
	}
}

// The rule that needs the metadata of the created file doesn't wait for the deferred request.
func TestDoRequestDoesNotWaitForDeferred(t *testing.T) {
	exe := writeTestFile(t, "app.exe", realPE(t))
	synctest.Test(t, func(t *testing.T) {
		s := newTestStore()
		defer s.Close()

		start := time.Now()
		s.DoRequestDeferred(exe)
		if f := s.DoRequest(exe); f == nil || !f.IsExecutable {
			t.Errorf("unexpected metadata %+v", f)
		}
		if d := time.Since(start); d != 0 {
			t.Errorf("waited for %v", d)
		}
	})
}

// The files created faster than their requests can be held back aren't left out.
func TestDoRequestDeferredOverflow(t *testing.T) {
	exe := writeTestFile(t, "app.exe", realPE(t))
	synctest.Test(t, func(t *testing.T) {
		s := newTestStore()
		defer s.Close()
		drops := fsMetadataAsyncRequestDrops.Value()

		// the request being held back is out of the queue
		s.DoRequestDeferred("0.tmp")
		synctest.Wait()
		for i := range metadataStoreQueueSize {
			s.DoRequestDeferred(strconv.Itoa(i+1) + ".tmp")
		}
		s.DoRequestDeferred(exe)
		synctest.Wait()

		if _, ok := cachedEntry(s, exe); !ok {
			t.Error("the workers didn't get the request")
		}
		if got := fsMetadataAsyncRequestDrops.Value() - drops; got != 0 {
			t.Errorf("got %d drops, want 0", got)
		}
	})
}

func TestDoRequestDeferredDropsWhenQueuesFull(t *testing.T) {
	// nothing takes the requests out of the queues
	s := &FileMetadataStore{requests: make(chan Request, 1), deferred: make(chan Request, 1)}
	drops := fsMetadataAsyncRequestDrops.Value()

	for _, path := range []string{"1.tmp", "2.tmp", "3.tmp"} {
		s.DoRequestDeferred(path)
	}
	if got := fsMetadataAsyncRequestDrops.Value() - drops; got != 1 {
		t.Errorf("got %d drops, want 1", got)
	}
	if _, ok := s.pending.Load("3.tmp"); ok {
		t.Error("the dropped request blocks the next one")
	}
}

func TestDoRequestConcurrentSameFileSingleflight(t *testing.T) {
	path := system32(t, "version.dll")

	s := newTestStore()
	defer s.Close()

	const n = 32
	var wg sync.WaitGroup
	results := make([]*FileInfo, n)

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = s.DoRequest(path)
		}(i)
	}
	wg.Wait()

	for i, f := range results {
		if f == nil {
			t.Fatalf("goroutine %d got nil FileInfo", i)
		}
		if !f.IsDLL {
			t.Errorf("goroutine %d: expected IsDLL true", i)
		}
	}
	if final := s.get(s.normalizePath(path)); final == nil {
		t.Fatal("expected a cached entry after concurrent resolution")
	}
}

func TestDoRequestConcurrentDifferentFilesNoRace(t *testing.T) {
	root := sysRoot(t)
	names := []string{"version.dll", "notepad.exe", "kernel32.dll", "svchost.exe"}

	var paths []string
	for _, n := range names {
		p := filepath.Join(root, "System32", n)
		if _, err := os.Stat(p); err == nil {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		t.Skip("none of the candidate files are present")
	}

	s := newTestStore()
	defer s.Close()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		for _, p := range paths {
			wg.Add(1)
			go func(p string) {
				defer wg.Done()
				_ = s.DoRequest(p)
			}(p)
		}
	}
	wg.Wait()
}

// ---------------------------------------------------------------------
// GC / TTL eviction
// ---------------------------------------------------------------------

func TestGCEvictsStaleEntries(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	path := s.normalizePath(`C:\Windows\System32\kernel32.dll`)
	s.addDLL(path)

	f := s.get(path)
	f.accessed.Store(time.Now().Add(-metadataTTL - time.Minute).UnixNano())

	s.gc()

	if s.contains(path) {
		t.Error("expected stale entry to be evicted by gc()")
	}
}

func TestGCKeepsFreshEntries(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	path := s.normalizePath(`C:\Windows\System32\kernel32.dll`)
	s.addDLL(path)
	s.get(path) // refresh accessed timestamp

	s.gc()

	if !s.contains(path) {
		t.Error("expected freshly-accessed entry to survive gc()")
	}
}

func TestGCRacesWithConcurrentAccess(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	path := s.normalizePath(`C:\Windows\System32\kernel32.dll`)
	s.addDLL(path)

	var stop atomic.Bool
	var wg sync.WaitGroup

	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			s.get(path)
		}
	}()

	for i := 0; i < 50; i++ {
		s.gc()
	}
	stop.Store(true)
	wg.Wait()
}

func TestCloseStopsWorkersAndPurger(t *testing.T) {
	s := newTestStore()
	s.Close()

	path := s.normalizePath(`C:\Windows\System32\kernel32.dll`)
	s.addDLL(path)
	if !s.contains(path) {
		t.Error("fast-path cache writes should still work after Close()")
	}
}

func cachedEntry(s *FileMetadataStore, path string) (*FileInfo, bool) {
	s.mux.RLock()
	defer s.mux.RUnlock()
	f, ok := s.files[storeKey(s.normalizePath(path))]
	return f, ok
}

func parseErrorTotal() (n int64) {
	fsMetadataFileParseErrors.Do(func(kv expvar.KeyValue) {
		if v, ok := kv.Value.(*expvar.Int); ok {
			n += v.Value()
		}
	})
	return n
}

func writeTestFile(t *testing.T, name string, content []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, content, 0644); err != nil {
		t.Fatal(err)
	}
	return p
}

// realPE returns the bytes of a genuine PE shipped with Windows.
func realPE(t *testing.T) []byte {
	t.Helper()
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	b, err := os.ReadFile(filepath.Join(root, "System32", "cmd.exe"))
	if err != nil {
		t.Skipf("cannot read cmd.exe: %v", err)
	}
	return b
}

// header builds an n-byte buffer with an MZ magic, e_lfanew=lfanew and, if
// sig is non-empty and fits, sig written at lfanew.
func header(n int, lfanew uint32, sig string) []byte {
	b := make([]byte, n)
	b[0], b[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(b[0x3c:], lfanew)
	if sig != "" && uint64(lfanew)+uint64(len(sig)) <= uint64(n) {
		copy(b[lfanew:], sig)
	}
	return b
}

func TestCheckPEHeader(t *testing.T) {
	const pesig = "PE\x00\x00"
	notMZ := make([]byte, 1024)
	wrongMagic := header(1024, 0x80, pesig)
	wrongMagic[0], wrongMagic[1] = 'Z', 'M'

	var tests = []struct {
		name string
		h    []byte
		err  error
	}{
		{"nil", nil, errShortFile},
		{"empty", []byte{}, errShortFile},
		{"63 bytes", make([]byte, 63), errShortFile},
		{"64 zero bytes", make([]byte, 64), errNotPE},
		{"zeros", notMZ, errNotPE},
		{"swapped magic", wrongMagic, errNotPE},
		{"valid PE signature", header(1024, 0x80, pesig), nil},
		{"valid, header exactly 64 bytes with sig beyond", header(64, 0x80, pesig), nil},
		{"bad NT signature", header(1024, 0x80, "XXXX"), errNotPE},
		{"e_lfanew points inside the DOS header", header(1024, 0, ""), errNotPE},
		{"NT header beyond probe is undecidable", header(1024, 0x2000, ""), nil},
		{"e_lfanew 0xFFFFFFFF does not overflow", header(1024, 0xFFFFFFFF, ""), nil},
		{"sig ends exactly at probe end, valid", header(1024, 1020, pesig), nil},
		{"sig ends exactly at probe end, invalid", header(1024, 1020, "XXXX"), errNotPE},
		{"sig straddles probe end", header(1024, 1021, ""), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := isPE(tt.h)
			if !errors.Is(err, tt.err) {
				t.Fatalf("got %v, want %v", err, tt.err)
			}
		})
	}
}

func TestFileInfoExpired(t *testing.T) {
	now := time.Now()
	age := func(d time.Duration, negative bool) *FileInfo {
		f := &FileInfo{negative: negative}
		f.accessed.Store(now.Add(-d).UnixNano())
		return f
	}

	if age(30*time.Second, true).expired(now) {
		t.Error("negative entry younger than negativeTTL must not be expired")
	}
	if !age(negativeTTL+time.Second, true).expired(now) {
		t.Error("negative entry older than negativeTTL must be expired")
	}
	if age(negativeTTL+time.Second, false).expired(now) {
		t.Error("positive entry must use metadataTTL, not negativeTTL")
	}
	if !age(metadataTTL+time.Second, false).expired(now) {
		t.Error("positive entry older than metadataTTL must be expired")
	}
}

func TestLookup(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	if f, ok := s.lookup(`c:\missing`); f != nil || ok {
		t.Errorf("missing: got (%v, %v), want (nil, false)", f, ok)
	}

	pos := &FileInfo{IsDLL: true}
	s.add(`c:\pos.dll`, pos)
	if f, ok := s.lookup(`c:\pos.dll`); f != pos || !ok {
		t.Errorf("positive: got (%v, %v)", f, ok)
	}

	s.add(`c:\neg.txt`, &FileInfo{negative: true})
	if f, ok := s.lookup(`c:\neg.txt`); f != nil || !ok {
		t.Errorf("negative must be (nil, true), got (%v, %v)", f, ok)
	}
	if !s.contains(`c:\neg.txt`) {
		t.Error("contains must be true for a negative entry so async requests are skipped")
	}
}

func TestAddNegativeSkippedAtCapacity(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	s.mux.Lock()
	for i := 0; i < maxEntries; i++ {
		s.files[fmt.Sprintf(`c:\fill\%d`, i)] = &FileInfo{}
	}
	s.mux.Unlock()

	s.add(`c:\over\neg.txt`, &FileInfo{negative: true})
	if _, ok := cachedEntry(s, `c:\over\neg.txt`); ok {
		t.Error("negative entry must not be added once the map is at maxEntries")
	}

	s.add(`c:\over\pos.dll`, &FileInfo{IsDLL: true})
	if _, ok := cachedEntry(s, `c:\over\pos.dll`); !ok {
		t.Error("positive entries must still be added at capacity")
	}
}

func TestGCEvictsNegativeEntriesEarlier(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	old := time.Now().Add(-(negativeTTL + 30*time.Second)).UnixNano()

	neg, pos := &FileInfo{negative: true}, &FileInfo{IsDLL: true}
	s.add(`c:\gc\neg.txt`, neg)
	s.add(`c:\gc\pos.dll`, pos)
	neg.accessed.Store(old)
	pos.accessed.Store(old)

	s.gc()

	if _, ok := cachedEntry(s, `c:\gc\neg.txt`); ok {
		t.Error("negative entry past negativeTTL should be evicted")
	}
	if _, ok := cachedEntry(s, `c:\gc\pos.dll`); !ok {
		t.Error("positive entry younger than metadataTTL must survive")
	}
}

func TestDoRequestNonPECachedNegative(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	p := writeTestFile(t, "data.log", bytes.Repeat([]byte("x"), 4096))
	errsBefore := parseErrorTotal()

	if f := s.DoRequest(p); f != nil {
		t.Fatalf("non-PE file must return nil, got %+v", f)
	}
	e, ok := cachedEntry(s, p)
	if !ok || !e.negative {
		t.Fatalf("expected negative cache entry, got (%+v, %v)", e, ok)
	}
	if got := parseErrorTotal(); got != errsBefore {
		t.Errorf("non-PE must not count as a parse error, delta=%d", got-errsBefore)
	}
}

func TestDoRequestBadNTSignatureCachedNegative(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	p := writeTestFile(t, "fake.dll", header(512, 0x80, "XXXX"))
	if f := s.DoRequest(p); f != nil {
		t.Fatalf("MZ with bad NT signature must return nil, got %+v", f)
	}
	if e, ok := cachedEntry(s, p); !ok || !e.negative {
		t.Fatalf("expected negative cache entry, got (%+v, %v)", e, ok)
	}
}

func TestOutlierPathsAreNotKept(t *testing.T) {
	dir := t.TempDir()
	for len(dir) <= maxKeyLen {
		dir = filepath.Join(dir, strings.Repeat("d", 200))
	}
	require.NoError(t, os.MkdirAll(dir, 0755))
	// the paths differ only past the limit
	exe, txt := filepath.Join(dir, "app.exe"), filepath.Join(dir, "app.txt")
	require.NoError(t, os.WriteFile(exe, realPE(t), 0644))
	require.NoError(t, os.WriteFile(txt, bytes.Repeat([]byte("x"), 4096), 0644))

	s := newTestStore()
	defer s.Close()

	assert.Nil(t, s.DoRequest(txt))
	f := s.DoRequest(exe)
	require.NotNil(t, f)
	assert.True(t, f.IsExecutable)

	assert.Len(t, s.files, 2)
	for key := range s.files {
		assert.LessOrEqual(t, len(key), maxKeyLen)
	}

	// the metadata is served from the store until the file changes
	require.NoError(t, os.Remove(exe))
	assert.Same(t, f, s.DoRequest(exe))
	s.RemoveFile(exe)
	assert.Nil(t, s.DoRequest(exe))
	_, ok := cachedEntry(s, txt)
	assert.True(t, ok)
}

func TestNegativeEntryServedUntilInvalidated(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	pe := realPE(t)
	p := writeTestFile(t, "later.bin", bytes.Repeat([]byte("x"), 256))

	if f := s.DoRequest(p); f != nil {
		t.Fatalf("first request: expected nil, got %+v", f)
	}

	if err := os.WriteFile(p, pe, 0644); err != nil {
		t.Fatal(err)
	}
	if f := s.DoRequest(p); f != nil {
		t.Fatal("negative entry should still be served from cache before invalidation")
	}

	s.RemoveFile(p)

	f := s.DoRequest(p)
	if f == nil {
		t.Fatal("after RemoveFile the PE must be re-read and classified")
	}
	if !f.IsExecutable || f.negative {
		t.Errorf("unexpected classification: %+v", f)
	}
}

func TestShortFilesNotCached(t *testing.T) {
	pe := realPE(t)

	for _, tt := range []struct {
		name    string
		content []byte
	}{
		{"1 byte", []byte("M")},
		{"63 bytes", bytes.Repeat([]byte("x"), 63)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestStore()
			defer s.Close()

			p := writeTestFile(t, "growing.exe", tt.content)
			errsBefore := parseErrorTotal()

			if f := s.DoRequest(p); f != nil {
				t.Fatalf("expected nil, got %+v", f)
			}
			if _, ok := cachedEntry(s, p); ok {
				t.Fatal("short file must not be cached, positively or negatively")
			}
			if got := parseErrorTotal(); got != errsBefore {
				t.Errorf("short file must not count as parse error, delta=%d", got-errsBefore)
			}

			// the writer finishes: no RemoveFile needed because nothing was cached
			if err := os.WriteFile(p, pe, 0644); err != nil {
				t.Fatal(err)
			}
			if f := s.DoRequest(p); f == nil || !f.IsExecutable {
				t.Fatalf("completed file should classify, got %+v", f)
			}
		})
	}
}

func TestEmptyFileNotCachedNorCounted(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	p := writeTestFile(t, "empty.exe", nil)

	if f := s.DoRequest(p); f != nil {
		t.Fatalf("expected nil, got %+v", f)
	}
	if _, ok := cachedEntry(s, p); ok {
		t.Error("empty file must not be cached")
	}
}

func TestMissingFileCountedNotCached(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	p := filepath.Join(t.TempDir(), "gone.dll")
	errsBefore := parseErrorTotal()

	if f := s.DoRequest(p); f != nil {
		t.Fatalf("expected nil, got %+v", f)
	}
	if _, ok := cachedEntry(s, p); ok {
		t.Error("open failures are transient and must not be cached")
	}
	if got := parseErrorTotal(); got != errsBefore+1 {
		t.Errorf("open failure should count once, delta=%d", got-errsBefore)
	}
}

func TestParseErrorKeyDoesNotContainPath(t *testing.T) {
	s := newTestStore()
	defer s.Close()

	p := filepath.Join(t.TempDir(), "unique-marker-gone.dll")
	s.DoRequest(p)

	fsMetadataFileParseErrors.Do(func(kv expvar.KeyValue) {
		if bytes.Contains([]byte(kv.Key), []byte("unique-marker-gone")) {
			t.Errorf("expvar key leaks the file path: %q", kv.Key)
		}
	})
}

func TestConcurrentRequestsShareOneParse(t *testing.T) {
	for _, tt := range []struct {
		name     string
		content  func(t *testing.T) []byte
		negative bool
	}{
		{"PE", realPE, false},
		{"non-PE", func(*testing.T) []byte { return bytes.Repeat([]byte("x"), 4096) }, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestStore()
			defer s.Close()

			p := writeTestFile(t, "shared.bin", tt.content(t))
			missesBefore := fsMetadataCacheMisses.Value()

			const n = 32
			results := make([]*FileInfo, n)
			var wg sync.WaitGroup
			start := make(chan struct{})
			for i := 0; i < n; i++ {
				wg.Add(1)
				go func(i int) {
					defer wg.Done()
					<-start
					results[i] = s.DoRequest(p)
				}(i)
			}
			close(start)
			wg.Wait()

			for i := 1; i < n; i++ {
				if results[i] != results[0] {
					t.Fatalf("caller %d got a different *FileInfo than caller 0", i)
				}
			}
			if tt.negative {
				if results[0] != nil {
					t.Fatalf("expected nil, got %+v", results[0])
				}
				return
			}
			if results[0] == nil {
				t.Fatal("expected non-nil result")
			}
			if got := fsMetadataCacheMisses.Value() - missesBefore; got != 1 {
				t.Errorf("cache misses = %d, want 1 (one parse for all callers)", got)
			}
		})
	}
}

func TestRateLimiterGuardsOnlyTheFullRead(t *testing.T) {
	pe := realPE(t)
	exhausted := func(s *FileMetadataStore) { s.limiter = rate.NewLimiter(0, 0) }

	t.Run("async PE is rate limited and not cached", func(t *testing.T) {
		s := newTestStore()
		defer s.Close()
		exhausted(s)

		p := writeTestFile(t, "a.exe", pe)
		errsBefore := parseErrorTotal()

		if f := s.resolve(Request{Path: s.normalizePath(p)}); f != nil {
			t.Fatalf("expected nil when rate limited, got %+v", f)
		}
		if _, ok := cachedEntry(s, p); ok {
			t.Error("rate-limited result must not be cached, the next event should retry")
		}
		if got := parseErrorTotal(); got != errsBefore {
			t.Errorf("rate limiting is not a parse error, delta=%d", got-errsBefore)
		}
	})

	t.Run("async non-PE is still classified because the probe is not limited", func(t *testing.T) {
		s := newTestStore()
		defer s.Close()
		exhausted(s)

		p := writeTestFile(t, "a.txt", bytes.Repeat([]byte("x"), 512))
		s.resolve(Request{Path: s.normalizePath(p)})

		if e, ok := cachedEntry(s, p); !ok || !e.negative {
			t.Fatalf("non-PE should be cached negative even when limiter is empty, got (%+v, %v)", e, ok)
		}
	})

	t.Run("sync request bypasses the limiter", func(t *testing.T) {
		s := newTestStore()
		defer s.Close()
		exhausted(s)

		p := writeTestFile(t, "b.exe", pe)
		f := s.resolve(Request{Path: s.normalizePath(p), Sync: true})
		if f == nil || !f.IsExecutable {
			t.Fatalf("sync request must not be rate limited, got %+v", f)
		}
	})

	t.Run("seed request bypasses the limiter", func(t *testing.T) {
		s := newTestStore()
		defer s.Close()
		exhausted(s)

		p := writeTestFile(t, "c.exe", pe)
		f := s.resolve(Request{Path: s.normalizePath(p), IsSeed: true})
		if f == nil || !f.IsExecutable {
			t.Fatalf("seed request must not be rate limited, got %+v", f)
		}
	})
}

func TestGetFileType(t *testing.T) {
	const (
		statusSuccess        = 0x0
		statusReparse        = 0x104
		statusOplockProgress = 0x108
		statusNotADirectory  = 0xC0000103
	)
	var tests = []struct {
		name     string
		filename string
		opts     uint32
		status   uint32
		wants    FileType
	}{
		{"directory create succeeded", `C:\Windows\System32\drivers.d`, 0x21, statusSuccess, Directory},
		{"directory create with informational status", `C:\Windows\System32\drivers.d`, 0x21, statusOplockProgress, Directory},
		{"directory create reparsed", `C:\Users\bunny\link.tmp`, 0x21, statusReparse, Regular},
		{"directory create failed", `C:\Users\bunny\notes.txt`, 0x21, statusNotADirectory, Regular},
		{"no directory flag", `C:\Users\bunny\AppData\Local\Mozilla\Firefox\Profiles\profile1.tmp`, 0x120000, statusSuccess, Regular},
		{"no extension", `C:\Users\bunny\Documents`, 0, statusSuccess, Directory},
		{"empty path", ``, 0x21, statusSuccess, Other},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.wants, GetFileType(tt.filename, tt.opts, tt.status))
		})
	}
}

func BenchmarkGetFileTypeDirectory(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		GetFileType(`C:\Windows\System32`, 0x21, 0)
	}
}

func TestParsePEReusesBuffer(t *testing.T) {
	s := newTestStore()

	exe, err := s.parsePE(system32(t, "cmd.exe"), true)
	require.NoError(t, err)
	want := exe.String()

	// the second file is read into the buffer the first one was parsed from
	dll, err := s.parsePE(system32(t, "kernel32.dll"), true)
	require.NoError(t, err)

	assert.Equal(t, want, exe.String())
	assert.True(t, exe.IsExecutable)
	assert.True(t, dll.IsDLL)
}

func BenchmarkParsePE(b *testing.B) {
	s := newTestStore()
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "kernel32.dll")

	b.ReportAllocs()
	for b.Loop() {
		if _, err := s.parsePE(path, true); err != nil {
			b.Fatal(err)
		}
	}
}

// The files that are deleted right after they were created are never read.
func BenchmarkDeletedFile(b *testing.B) {
	path := filepath.Join(b.TempDir(), "gone.tmp")
	s := newTestStore()
	defer s.Close()

	b.Run("read", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			s.resolve(Request{Path: path})
		}
	})
	b.Run("withdrawn", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			s.DoRequestDeferred(path)
			s.RemoveFile(path)
		}
	})
}
