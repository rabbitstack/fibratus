//go:build linux && integration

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

package probes

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf/btf"
	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// startCallstacks captures the events of the given types and their callstacks.
func startCallstacks(t *testing.T, types ...uint16) *capture {
	t.Helper()
	c := startCapture(t, types...)
	require.NoError(t, Enable(c.manager, withoutApprovers(types...), types...))
	return c
}

// modules returns the names of the files that the frames are in, from the inside to the
// outside and without repetitions.
func (r record) modules() string {
	var names []string
	for i, addr := range r.callstack.Addresses {
		if addr == 0 {
			continue
		}
		name := "?"
		switch reg := r.callstack.RegionOf(i); {
		case reg.Flags&ebpf.RegionAnon != 0:
			name = "unbacked"
		case reg.Path != "":
			name = filepath.Base(reg.Path)
		}
		names = append(names, name)
	}
	return strings.Join(slices.Compact(names), " ")
}

func executable(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	return exe
}

// memory is an area that code can be mapped into at any page.
type memory struct {
	t    *testing.T
	base unsafe.Pointer
	// marker is the name of the memfd that the code creates
	marker string
}

const areaPages, pageSize = 64, 4096

func newMemory(t *testing.T) *memory {
	t.Helper()
	base, err := unix.MmapPtr(-1, 0, nil, areaPages*pageSize, unix.PROT_NONE, unix.MAP_PRIVATE|unix.MAP_ANON)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, unix.MunmapPtr(base, areaPages*pageSize)) })
	m := &memory{t: t, base: base, marker: newMarker()}
	// the last page has the name
	copy(m.anonymous(areaPages-1, unix.PROT_READ|unix.PROT_WRITE), m.marker+"\x00")
	return m
}

func (m *memory) page(n int) unsafe.Pointer { return unsafe.Add(m.base, n*pageSize) }

// anonymous maps a page without a file.
func (m *memory) anonymous(page, prot int) []byte {
	m.t.Helper()
	p, err := unix.MmapPtr(-1, 0, m.page(page), pageSize, prot, unix.MAP_PRIVATE|unix.MAP_ANON|unix.MAP_FIXED)
	require.NoError(m.t, err)
	return unsafe.Slice((*byte)(p), pageSize)
}

// file maps the page from the file.
func (m *memory) file(page, fd int) {
	m.t.Helper()
	_, err := unix.MmapPtr(fd, 0, m.page(page), pageSize, unix.PROT_READ|unix.PROT_EXEC, unix.MAP_PRIVATE|unix.MAP_FIXED)
	require.NoError(m.t, err)
}

// library writes the code to a new file and maps it.
func (m *memory) library(page int, path string, code []byte) {
	m.t.Helper()
	require.NoError(m.t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(m.t, os.WriteFile(path, code, 0o755))
	f, err := os.Open(path)
	require.NoError(m.t, err)
	defer f.Close()
	m.file(page, int(f.Fd()))
}

// run calls the code in the page and returns what the syscall in there returns.
func (m *memory) run(page int) uintptr {
	// a function value points to the address of the code
	code := m.page(page)
	fn := &code
	return (*(*func() uintptr)(unsafe.Pointer(&fn)))()
}

// call runs the code in the page, which has to create the memfd, and returns the record.
func (m *memory) call(c *capture, page int) record {
	m.t.Helper()
	require.NoError(m.t, unix.Close(int(m.run(page))))
	return c.await(m.t, "memfd", func(rec record) bool {
		return rec.Type == unix.SYS_MEMFD_CREATE && strings.HasPrefix(string(rec.params), m.marker+"\x00")
	})
}

// createMemfd returns the code of the syscall.
func (m *memory) createMemfd() []byte {
	return slices.Concat(
		m.loadAddress(areaPages-1),
		[]byte{0x31, 0xf6}, // xor esi, esi
		[]byte{0xb8, unix.SYS_MEMFD_CREATE & 0xff, unix.SYS_MEMFD_CREATE >> 8, 0, 0}, // mov eax, nr
		[]byte{0x0f, 0x05}) // syscall
}

// loadAddress returns the code that makes the page the first argument.
func (m *memory) loadAddress(page int) []byte {
	return binary.LittleEndian.AppendUint64([]byte{0x48, 0xbf}, uint64(uintptr(m.page(page)))) // mov rdi, page
}

// callTo returns the code of a call between two pages. The call is at the given offset.
func callTo(from, offset, to int) []byte {
	return binary.LittleEndian.AppendUint32([]byte{0xe8}, uint32((to-from)*pageSize-offset-5))
}

// The pieces that functions consist of.
var (
	ret       = []byte{0xc3}
	pushFrame = []byte{0x55, 0x48, 0x89, 0xe5}       // push rbp; mov rbp, rsp
	popFrame  = []byte{0x5d, 0xc3}                   // pop rbp; ret
	pushData  = []byte{0x6a, 1, 0x6a, 2}             // push 1; push 2
	popData   = []byte{0x48, 0x83, 0xc4, 0x10, 0xc3} // add rsp, 16; ret
)

// The frames of the test itself come from its frame pointers, so they are all known.
func TestCallstack(t *testing.T) {
	c := startCallstacks(t, unix.SYS_MEMFD_CREATE)
	exe := executable(t)
	var file unix.Stat_t
	require.NoError(t, unix.Stat(exe, &file))

	rec := c.await(t, "memfd", createMemfd(t))
	require.NotZero(t, rec.Flags&ebpf.FlagCallstack)
	assert.Zero(t, rec.Flags&ebpf.FlagCallerGuessed)
	assert.Equal(t, filepath.Base(exe), rec.modules())
	require.Len(t, rec.callstack.Regions, 1)
	region := rec.callstack.Regions[0]
	assert.Equal(t, exe, region.Path)
	assert.Equal(t, file.Ino, region.Ino)
	assert.Equal(t, uint64(file.Ctim.Nano()), region.Ctime)
	assert.Equal(t, uint32(unix.PROT_READ|unix.PROT_EXEC), region.Flags)

	var functions []string
	for _, addr := range rec.callstack.Addresses {
		if addr != 0 {
			functions = append(functions, runtime.FuncForPC(uintptr(addr-1)).Name())
		}
	}
	const pkg = "github.com/rabbitstack/fibratus/internal/ebpf/probes."
	assert.Contains(t, functions[0], "Syscall6")
	assert.Contains(t, strings.Join(functions, " "), pkg+"createMemfd "+pkg+"TestCallstack testing.tRunner ")
	assert.Equal(t, "runtime.goexit", functions[len(functions)-1])
}

func TestCallstackOfLibraries(t *testing.T) {
	c := startCallstacks(t, unix.SYS_MEMFD_CREATE)
	exe := filepath.Base(executable(t))
	const program, library = 1, 3 // the pages

	tests := []struct {
		name    string
		wrapper func(m *memory) []byte
		guessed bool
	}{
		{"without a frame", func(m *memory) []byte { return slices.Concat(m.createMemfd(), ret) }, false},
		{"with a frame", func(m *memory) []byte { return slices.Concat(pushFrame, m.createMemfd(), popFrame) }, false},
		{"with data on the stack", func(m *memory) []byte { return slices.Concat(pushData, m.createMemfd(), popData) }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, dir := newMemory(t), newFileSystem(t, "disk")
			m.library(library, filepath.Join(dir, "library.so"), tt.wrapper(m))
			m.library(program, filepath.Join(dir, "program"), append(callTo(program, 0, library), ret...))

			rec := m.call(c, program)
			assert.Equal(t, "library.so program "+exe, rec.modules())
			assert.Equal(t, tt.guessed, rec.Flags&ebpf.FlagCallerGuessed != 0)
			// the frame is right behind the call
			i := slices.Index(rec.callstack.Addresses, uint64(uintptr(m.page(program)))+5)
			require.Positive(t, i)
			assert.Equal(t, dir+"/program", rec.callstack.RegionOf(i).Path)
		})
	}
}

func TestCallstackRegions(t *testing.T) {
	c := startCallstacks(t, unix.SYS_MEMFD_CREATE)
	const readExec = unix.PROT_READ | unix.PROT_EXEC

	tests := []struct {
		name string
		// load puts the code into the first page and returns the path of the file
		load  func(t *testing.T, m *memory, code []byte) string
		flags uint32
	}{
		{"file", func(t *testing.T, m *memory, code []byte) string {
			path := filepath.Join(newFileSystem(t, "disk"), "library.so")
			m.library(0, path, code)
			return path
		}, readExec},
		{"anonymous memory", func(_ *testing.T, m *memory, code []byte) string {
			copy(m.anonymous(0, unix.PROT_READ|unix.PROT_WRITE|unix.PROT_EXEC), code)
			return ""
		}, readExec | unix.PROT_WRITE | ebpf.RegionAnon},
		{"deleted file", func(t *testing.T, m *memory, code []byte) string {
			path := filepath.Join(newFileSystem(t, "disk"), "library.so")
			m.library(0, path, code)
			require.NoError(t, os.Remove(path))
			return path
		}, readExec | ebpf.RegionDeleted},
		{"memfd", func(t *testing.T, m *memory, code []byte) string {
			fd, err := unix.MemfdCreate("payload", unix.MFD_CLOEXEC)
			require.NoError(t, err)
			_, err = unix.Write(fd, code)
			require.NoError(t, err)
			m.file(0, fd)
			require.NoError(t, unix.Close(fd))
			return "/memfd:payload"
		}, readExec},
		{"long path", func(t *testing.T, m *memory, code []byte) string {
			path := filepath.Join(newFileSystem(t, "disk"), strings.Repeat("a", 100), strings.Repeat("b", 100), "library.so")
			m.library(0, path, code)
			return "..." + path[len(path)-188:]
		}, readExec},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newMemory(t)
			path := tt.load(t, m, append(m.createMemfd(), ret...))
			rec := m.call(c, 0)
			require.NotEmpty(t, rec.callstack.Regions)
			region := rec.callstack.Regions[0]
			assert.Equal(t, region, rec.callstack.RegionOf(0))
			assert.Equal(t, path, region.Path)
			assert.Equal(t, tt.flags, region.Flags)
			assert.Equal(t, uint64(uintptr(m.page(0))), region.Start)
			assert.Equal(t, region.Start+pageSize, region.End)
			assert.Equal(t, path == "", region.Ino == 0)
		})
	}
}

// The syscall can get rid of the code that makes it. The next instruction is somewhere else.
func TestCallstackOfReplacedCode(t *testing.T) {
	c := startCallstacks(t, unix.SYS_MMAP)
	m := newMemory(t)
	code := slices.Concat(
		m.loadAddress(0),
		[]byte{0xbe, 0, pageSize >> 8, 0, 0}, // mov esi, pageSize
		[]byte{0x31, 0xd2},                   // xor edx, edx
		[]byte{0x41, 0xba, unix.MAP_PRIVATE | unix.MAP_FIXED | unix.MAP_ANON, 0, 0, 0}, // mov r10d, flags
		[]byte{0x49, 0x83, 0xc8, 0xff},       // or r8, -1
		[]byte{0x45, 0x31, 0xc9},             // xor r9d, r9d
		[]byte{0xb8, unix.SYS_MMAP, 0, 0, 0}, // mov eax, nr
		[]byte{0x0f, 0x05})                   // syscall
	nops := bytes.Repeat([]byte{0x90}, pageSize-len(code))
	copy(m.anonymous(0, unix.PROT_READ|unix.PROT_WRITE|unix.PROT_EXEC), append(nops, code...))
	copy(m.anonymous(1, unix.PROT_READ|unix.PROT_WRITE|unix.PROT_EXEC), ret)

	next := uint64(uintptr(m.page(1)))
	require.Equal(t, uintptr(m.page(0)), m.run(0))
	rec := c.await(t, "mmap", func(rec record) bool { return slices.Index(rec.callstack.Addresses, next) == 0 })
	assert.Equal(t, ebpf.RegionAnon, rec.callstack.RegionOf(0).Flags)
	assert.Equal(t, next, rec.callstack.RegionOf(0).End)
	assert.Equal(t, "unbacked "+filepath.Base(executable(t)), rec.modules())
}

// Every frame is in a region of its own, and the paths have the largest size.
func TestLargestCallstack(t *testing.T) {
	c := startCallstacks(t, unix.SYS_MEMFD_CREATE)
	m, dir := newMemory(t), filepath.Join(newFileSystem(t, "disk"), strings.Repeat("a", 200))
	const modules = 30
	m.library(0, filepath.Join(dir, "last.so"), slices.Concat(pushFrame, m.createMemfd(), popFrame))
	for i := 1; i < modules; i++ {
		m.library(i, filepath.Join(dir, "library.so"), slices.Concat(pushFrame, callTo(1, len(pushFrame), 0), popFrame))
	}
	before, err := c.manager.Stats()
	require.NoError(t, err)

	rec := m.call(c, modules-1)
	assert.Len(t, rec.callstack.Regions, ebpf.MaxRegions)
	assert.Equal(t, "last.so library.so ?", rec.modules())
	for i, addr := range slices.DeleteFunc(rec.callstack.Addresses, func(addr uint64) bool { return addr == 0 })[1:modules] {
		assert.Equal(t, uint64(uintptr(m.page(i+1)))+uint64(len(pushFrame))+5, addr)
	}
	after, err := c.manager.Stats()
	require.NoError(t, err)
	assert.Greater(t, after.CallstackFailed, before.CallstackFailed)
	t.Logf("the record has %d bytes", rec.Len)
}

func TestDeepCallstack(t *testing.T) {
	c := startCallstacks(t, unix.SYS_MEMFD_CREATE)
	m := newMemory(t)
	growStack()
	// mov eax, 100; f: push rbp; mov rbp, rsp; dec eax; jz syscall; call f; pop rbp; ret
	code := slices.Concat([]byte{0xb8, 100, 0, 0, 0}, pushFrame, []byte{0xff, 0xc8, 0x74, 0x07, 0xe8, 0xf3, 0xff, 0xff, 0xff}, popFrame, m.createMemfd(), popFrame)
	copy(m.anonymous(0, unix.PROT_READ|unix.PROT_WRITE|unix.PROT_EXEC), code)

	rec := m.call(c, 0)
	assert.Len(t, rec.callstack.Addresses, ebpf.MaxFrames)
	assert.Equal(t, "unbacked", rec.modules())
}

// growStack makes room on the stack for code that doesn't ask for it.
//
//go:noinline
func growStack() {
	var room [64 << 10]byte
	runtime.KeepAlive(&room)
}

func TestCallstackOfExecution(t *testing.T) {
	if marker := os.Getenv("EXECUTE_FROM_THREAD"); marker != "" {
		executeFromThread(marker)
	}
	c := startCallstacks(t, unix.SYS_EXECVE, unix.SYS_CLONE)
	exe := executable(t)

	t.Run("child", func(t *testing.T) {
		marker := newMarker()
		require.NoError(t, exec.Command("true", marker).Run())
		forks := make(map[uint32]record)
		execve := c.await(t, "exec", func(rec record) bool {
			if rec.Type == unix.SYS_CLONE {
				forks[rec.PID] = rec
			}
			return executes(marker)(rec)
		})
		// the memory is the one of the program that executes the other one
		assert.NotEqual(t, exe, execve.taskInfo.Exe)
		assert.Equal(t, exe, execve.callstack.RegionOf(0).Path)
		assert.Equal(t, exe, forks[execve.PID].callstack.RegionOf(0).Path)
	})

	t.Run("thread", func(t *testing.T) {
		marker := newMarker()
		cmd := exec.Command(exe, "-test.run=^TestCallstackOfExecution$")
		cmd.Env = append(os.Environ(), "EXECUTE_FROM_THREAD="+marker)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		rec := c.await(t, "exec", executes(marker))
		assert.Equal(t, exe, rec.callstack.RegionOf(0).Path)
	})

	t.Run("failure", func(t *testing.T) {
		path := "/nonexistent/" + newMarker()
		require.ErrorIs(t, unix.Exec(path, []string{path}, nil), unix.ENOENT)
		rec := c.await(t, "exec", func(rec record) bool {
			return rec.Type == unix.SYS_EXECVE && strings.HasPrefix(string(rec.params), path)
		})
		assert.Equal(t, exe, rec.callstack.RegionOf(0).Path)
	})
}

// executeFromThread replaces the process from a thread that isn't the main one. The kernel
// ends all others and gives this one the identifier of the main thread.
func executeFromThread(marker string) {
	runtime.LockOSThread()
	if unix.Gettid() == unix.Getpid() {
		go executeFromThread(marker)
		select {}
	}
	path, err := exec.LookPath("true")
	if err == nil {
		err = syscall.Exec(path, []string{"true", marker}, nil)
	}
	panic(err)
}

// All events that can have a callstack come with one, but only if it is asked for.
func TestCallstackOfSyscalls(t *testing.T) {
	syscalls := map[uint16]func(t *testing.T){
		unix.SYS_MMAP: func(t *testing.T) {
			b, err := unix.Mmap(-1, 0, pageSize, unix.PROT_READ, unix.MAP_PRIVATE|unix.MAP_ANON)
			require.NoError(t, err)
			require.NoError(t, unix.Munmap(b))
		},
		unix.SYS_MPROTECT: func(t *testing.T) {
			b, err := unix.Mmap(-1, 0, pageSize, unix.PROT_READ, unix.MAP_PRIVATE|unix.MAP_ANON)
			require.NoError(t, err)
			require.NoError(t, unix.Mprotect(b, unix.PROT_NONE))
			require.NoError(t, unix.Munmap(b))
		},
		unix.SYS_MEMFD_CREATE: func(t *testing.T) { createMemfd(t) },
		unix.SYS_CONNECT: func(t *testing.T) {
			fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0)
			require.NoError(t, err)
			require.Error(t, unix.Connect(fd, &unix.SockaddrUnix{Name: "/nonexistent"}))
			require.NoError(t, unix.Close(fd))
		},
	}
	types := []uint16{unix.SYS_MMAP, unix.SYS_MPROTECT, unix.SYS_MEMFD_CREATE, unix.SYS_CONNECT}
	c := startCapture(t, types...)
	for _, typ := range types {
		require.NoError(t, Enable(c.manager, withoutApprovers(types...)))
		syscalls[typ](t)
		rec := c.await(t, "syscall", calls(t, typ))
		assert.Zero(t, rec.Flags&ebpf.FlagCallstack, typ)

		require.NoError(t, Enable(c.manager, withoutApprovers(types...), typ))
		syscalls[typ](t)
		withCallstack := func(rec record) bool { return calls(t, typ)(rec) && rec.Flags&ebpf.FlagCallstack != 0 }
		rec = c.await(t, "syscall with a callstack", withCallstack)
		assert.Equal(t, executable(t), rec.callstack.RegionOf(0).Path, typ)
	}
}

// Threads that keep the memory map locked can't hide where a syscall comes from. That takes
// the tree with the regions, which kernels before 6.1 don't have.
func TestCallstackDuringMemoryChanges(t *testing.T) {
	spec, err := btf.LoadKernelSpec()
	require.NoError(t, err)
	var tree *btf.Struct
	if err := spec.TypeByName("maple_tree", &tree); errors.Is(err, btf.ErrNotFound) {
		t.Skip("the kernel has no maple tree")
	}
	c := startCallstacks(t, unix.SYS_MEMFD_CREATE)

	var (
		threads sync.WaitGroup
		stop    atomic.Bool
	)
	for range 3 {
		// the more pages, the longer it takes to change the rights
		b, err := unix.Mmap(-1, 0, 32<<20, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANON)
		require.NoError(t, err)
		require.NoError(t, unix.Madvise(b, unix.MADV_NOHUGEPAGE))
		require.NoError(t, unix.Madvise(b, unix.MADV_POPULATE_WRITE))
		threads.Go(func() {
			for !stop.Load() {
				_ = unix.Mprotect(b, unix.PROT_READ)
				_ = unix.Mprotect(b, unix.PROT_READ|unix.PROT_WRITE)
			}
			_ = unix.Munmap(b)
		})
	}
	defer threads.Wait()
	defer stop.Store(true)

	const n = 500
	found := 0
	for range n {
		if c.await(t, "memfd", createMemfd(t)).callstack.RegionOf(0).Path != "" {
			found++
		}
	}
	t.Logf("%d of %d are known", found, n)
	assert.Greater(t, found, n*8/10)
}
