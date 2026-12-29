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
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/approver"
	"github.com/rabbitstack/fibratus/internal/ebpf/bytecode"
	"github.com/rabbitstack/fibratus/internal/ebpf/ebpftest"
	"github.com/rabbitstack/fibratus/internal/ebpf/kernel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// record is what the tests need to know about a raw record.
type record struct {
	ebpf.Header
	task      ebpf.Task
	taskInfo  ebpftest.TaskInfo
	callstack ebpftest.Callstack
	params    []byte
}

// capture runs the programs and delivers what they report on a channel.
type capture struct {
	manager *ebpf.Manager
	records chan record
	errs    chan error
}

// startManager attaches the probes of the given event types.
func startManager(tb testing.TB, ring ebpf.RingBufferOptions, types ...uint16) *ebpf.Manager {
	tb.Helper()
	require.NoError(tb, kernel.IdentifySensor())
	m := &ebpf.Manager{
		Probes:      All(),
		RingBuffers: []*ebpf.RingBuffer{{Name: EventsRingBuffer, RingBufferOptions: ring}},
	}
	cgroup, err := kernel.TopCgroup()
	require.NoError(tb, err)
	opts, err := Options(cgroup.Path)
	require.NoError(tb, err)
	require.NoError(tb, m.Init(bytes.NewReader(bytecode.Probe), opts))
	tb.Cleanup(func() { assert.NoError(tb, m.Close()) })
	require.NoError(tb, Enable(m, withoutApprovers(types...)))
	require.NoError(tb, m.Start())
	return m
}

// withoutApprovers returns the argument of Enable that lets all events of the given
// types pass.
func withoutApprovers(types ...uint16) map[uint16][]approver.Approver {
	events := make(map[uint16][]approver.Approver, len(types))
	for _, typ := range types {
		events[typ] = nil
	}
	return events
}

func startCapture(t *testing.T, types ...uint16) *capture {
	t.Helper()
	c := &capture{records: make(chan record, 1<<16), errs: make(chan error, 64)}
	c.manager = startManager(t, ebpf.RingBufferOptions{
		RecordHandler: func(rec *ebpf.EventRecord) error {
			params := rec.ReadBytes(ebpf.ParamsOffset, rec.Header.Len-ebpf.ParamsOffset)
			r := record{Header: rec.Header, task: rec.Task, params: bytes.Clone(params)}
			if rec.Header.TaskInfo != 0 {
				r.taskInfo = ebpftest.DecodeTaskInfo(rec)
			}
			if rec.Header.Flags&ebpf.FlagCallstack != 0 {
				r.callstack = ebpftest.DecodeCallstack(rec)
			}
			c.records <- r
			return nil
		},
		ErrChan: c.errs,
	}, types...)
	return c
}

// await returns the first record that satisfies the predicate.
func (c *capture) await(t *testing.T, what string, match func(record) bool) record {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case rec := <-c.records:
			if match(rec) {
				return rec
			}
		case err := <-c.errs:
			t.Fatalf("reading records: %v", err)
		case <-deadline:
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// executes returns the predicate of the execution of the true command with the
// given argument. The processes are recognised by their arguments, because the
// identifiers in the records belong to the initial namespace.
func executes(marker string) func(record) bool {
	return func(rec record) bool {
		return rec.Type == unix.SYS_EXECVE && len(rec.taskInfo.Args) == 2 && rec.taskInfo.Args[1] == marker
	}
}

func newMarker() string { return strconv.FormatInt(time.Now().UnixNano(), 10) }

// calls returns the predicate of the syscalls made by the test process.
func calls(t *testing.T, types ...uint16) func(record) bool {
	comm, err := os.ReadFile("/proc/self/comm")
	require.NoError(t, err)
	return func(rec record) bool {
		return rec.task.Comm() == strings.TrimSpace(string(comm)) && slices.Contains(types, rec.Type)
	}
}

// createMemfd makes a syscall that the Go runtime never makes on its own. It returns the
// predicate of the record, which nobody else on the machine can satisfy.
func createMemfd(t *testing.T) func(record) bool {
	t.Helper()
	name := newMarker()
	fd, err := unix.MemfdCreate(name, 0)
	require.NoError(t, err)
	require.NoError(t, unix.Close(fd))
	return func(rec record) bool {
		return rec.Type == unix.SYS_MEMFD_CREATE && bytes.HasPrefix(rec.params, []byte(name+"\x00"))
	}
}

func TestTaskIterator(t *testing.T) {
	c := startCapture(t)

	wd, err := os.Getwd()
	require.NoError(t, err)
	exe, err := os.Executable()
	require.NoError(t, err)
	var file unix.Stat_t
	require.NoError(t, unix.Stat(exe, &file))
	loginUID := uint64(math.MaxUint32)
	if b, err := os.ReadFile("/proc/self/loginuid"); err == nil {
		loginUID, err = strconv.ParseUint(string(b), 10, 32)
		require.NoError(t, err)
	}

	// every run has to start over
	for range 3 {
		var self *ebpftest.TaskInfo
		var task ebpf.Task
		threads := 0
		require.NoError(t, c.manager.RunIterator(TaskIterator, func(rec *ebpf.EventRecord) error {
			own := rec.Header.PID == kernel.SensorPID()
			assert.Equal(t, own, rec.Header.Ret == int64(os.Getpid()))
			switch rec.Header.Type {
			case ebpf.RecordProcess:
				if own {
					info := ebpftest.DecodeTaskInfo(rec)
					self, task = &info, rec.Task
					assert.Equal(t, rec.Header.PID, rec.Header.TID)
				}
			case ebpf.RecordThread:
				assert.Zero(t, rec.Header.TaskInfo)
				if own {
					threads++
				}
			}
			return nil
		}))
		require.NotNil(t, self, "the test process is missing")
		assert.Positive(t, threads)
		assert.Equal(t, exe, self.Exe)
		assert.Equal(t, os.Args, self.Args)
		assert.Equal(t, os.Environ(), self.Envs)
		assert.Equal(t, wd, self.Cwd)
		assert.Equal(t, capabilities(t), task.CapEffective)
		assert.NotZero(t, task.ExecID)
		assert.NotZero(t, self.ParentStartBootTime)
		assert.LessOrEqual(t, self.ParentStartBootTime, task.StartBootTime)
		assert.Equal(t, uint32(loginUID), self.LoginUID)
		assert.Equal(t, file.Ino, self.ExeIno)
		for fd, stream := range self.Streams {
			assert.Equal(t, fileOf(t, fd), openFile{stream.Mode, stream.Flags, stream.Ino}, fd)
		}
	}
}

// capabilities returns the ones that are in effect for the test.
func capabilities(t *testing.T) uint64 {
	t.Helper()
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var sets [2]unix.CapUserData
	require.NoError(t, unix.Capget(&hdr, &sets[0]))
	return uint64(sets[1].Effective)<<32 | uint64(sets[0].Effective)
}

// openFile is what the kernel tells about a descriptor.
type openFile struct {
	mode  uint16
	flags uint32
	ino   uint64
}

func fileOf(t *testing.T, fd int) openFile {
	t.Helper()
	var st unix.Stat_t
	require.NoError(t, unix.Fstat(fd, &st))
	flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
	require.NoError(t, err)
	return openFile{uint16(st.Mode), uint32(flags), st.Ino}
}

func TestProcessLifecycle(t *testing.T) {
	c := startCapture(t)

	marker := newMarker()
	cmd := exec.Command("true", marker)
	require.NoError(t, cmd.Run())

	// the fork has gone by once the execution shows up, hence the records are kept
	var seen []record
	execve := c.await(t, "exec", func(rec record) bool {
		seen = append(seen, rec)
		return executes(marker)(rec)
	})
	exit := c.await(t, "exit", func(rec record) bool {
		return rec.Type == unix.SYS_EXIT_GROUP && rec.PID == execve.PID
	})
	var fork record
	for _, rec := range seen {
		if rec.Type == unix.SYS_CLONE && rec.PID == execve.PID && rec.TID == execve.PID {
			fork = rec
		}
	}

	assert.Equal(t, int64(cmd.Process.Pid), fork.Ret)
	assert.Equal(t, kernel.InInitialPIDNamespace(), fork.Ret == int64(fork.PID))
	assert.Equal(t, kernel.SensorPID(), fork.PPID)
	assert.Equal(t, fork.task.ExecID+1, execve.task.ExecID)
	assert.Equal(t, execve.task.ExecID, exit.task.ExecID)
	assert.NotZero(t, fork.taskInfo.ParentStartBootTime)
	assert.Equal(t, fork.taskInfo.ParentStartBootTime, execve.taskInfo.ParentStartBootTime)
	assert.Less(t, fork.taskInfo.ParentStartBootTime, fork.task.StartBootTime)
	assert.Empty(t, fork.taskInfo.Envs, "the environment is inherited")
	assert.Zero(t, fork.taskInfo.ExeIno, "the executable is inherited")
	assert.Zero(t, fork.taskInfo.Streams, "the streams are inherited")
	assert.NotZero(t, execve.taskInfo.ExeIno)
	assert.Equal(t, cmd.Environ(), execve.taskInfo.Envs)
	assert.Equal(t, uint16(unix.SYS_EXECVE), execve.Syscall)
	assert.Equal(t, uint16(unix.SYS_EXIT_GROUP), exit.Syscall)

	assert.Equal(t, "true", execve.task.Comm())
	assert.NotZero(t, execve.task.StartBootTime)
	assert.Equal(t, execve.task.StartBootTime, fork.task.StartBootTime)
	assert.Equal(t, execve.task.StartBootTime, exit.task.StartBootTime)
	assert.LessOrEqual(t, fork.Timestamp, execve.Timestamp)
	assert.LessOrEqual(t, execve.Timestamp, exit.Timestamp)
}

// newFileSystem mounts an empty file system that belongs to the test, so the outcome
// doesn't depend on the options that the one of the temporary directory is mounted with. The
// device doesn't have to exist.
func newFileSystem(t *testing.T, device string) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Chmod(filepath.Dir(dir), 0o755))
	require.NoError(t, unix.Mount(device, dir, "tmpfs", 0, "mode=755"))
	t.Cleanup(func() { assert.NoError(t, unix.Unmount(dir, unix.MNT_DETACH)) })
	return dir
}

func TestExecutable(t *testing.T) {
	c := startCapture(t)
	dir := newFileSystem(t, "disk")
	program, err := exec.LookPath("true")
	require.NoError(t, err)
	code, err := os.ReadFile(program)
	require.NoError(t, err)

	// create returns the path of a new executable and a descriptor that outlives it
	create := func(t *testing.T, name string, uid, gid int, mode uint32) (string, int) {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, code, 0o700))
		require.NoError(t, os.Chown(path, uid, gid))
		require.NoError(t, unix.Chmod(path, mode))
		// tells the two timestamps apart, and covers the years before 1970
		require.NoError(t, os.Chtimes(path, time.Time{}, time.Date(1969, 7, 20, 20, 17, 40, 123456789, time.UTC)))
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, unix.Close(fd)) })
		return path, fd
	}
	// check runs the executable and compares the record with the file
	check := func(t *testing.T, path string, fd int, attr *syscall.SysProcAttr, flags uint32) record {
		t.Helper()
		marker := newMarker()
		cmd := exec.Command(path, marker)
		cmd.SysProcAttr = attr
		require.NoError(t, cmd.Run())
		rec := c.await(t, "exec", executes(marker))
		var file unix.Stat_t
		require.NoError(t, unix.Fstat(fd, &file))
		info := rec.taskInfo
		assert.Equal(t, file.Ino, info.ExeIno)
		assert.Equal(t, file.Dev, unix.Mkdev(info.ExeDev>>20, info.ExeDev&0xfffff))
		assert.Equal(t, file.Ctim.Nano(), int64(info.ExeCtime))
		assert.Equal(t, file.Mtim.Nano(), int64(info.ExeMtime))
		assert.Equal(t, flags, info.ExeFlags)
		assert.Equal(t, "tmpfs", info.ExeFSType)
		assert.Empty(t, info.ExeSubtype)
		return rec
	}

	const user, group = 1000, 77
	groups := []uint32{5, 6, group, 900, 901}
	as := func(uid, gid uint32, groups ...uint32) *syscall.SysProcAttr {
		return &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: groups}}
	}
	withCap := func(cap uintptr) *syscall.SysProcAttr {
		attr := as(user, user)
		attr.AmbientCaps = []uintptr{cap}
		return attr
	}

	for _, tt := range []struct {
		name     string
		uid, gid int
		mode     uint32
		attr     *syscall.SysProcAttr
		flags    uint32
	}{
		{"root runs a file of root", 0, 0, 0o500, nil, ebpf.ExeFlagWritable},
		{"root runs a file of the user", user, user, 0o555, nil, ebpf.ExeFlagWritable},
		{"user runs a file of root", 0, 0, 0o775, as(user, user, groups...), 0},
		{"user runs a file of the user", user, user, 0o500, as(user, user), ebpf.ExeFlagWritable},
		{"user runs a file that everybody may write", 0, 0, 0o757, as(user, user, groups...), ebpf.ExeFlagWritable},
		{"group may write", 0, user, 0o775, as(user, user), ebpf.ExeFlagWritable},
		{"supplementary group may write", 0, group, 0o775, as(user, user, groups...), ebpf.ExeFlagWritable},
		{"only group may write", 0, group, 0o775, as(user, user, 5, 6, 900), 0},
		{"everybody except for the group may write", 0, group, 0o757, as(user, user, groups...), 0},
		{"user with the capability to ignore permissions", 0, 0, 0o755, withCap(unix.CAP_DAC_OVERRIDE), ebpf.ExeFlagWritable},
		{"user with the capability to change permissions", 0, 0, 0o755, withCap(unix.CAP_FOWNER), ebpf.ExeFlagWritable},
		{"user with another capability", 0, 0, 0o755, withCap(unix.CAP_NET_RAW), 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path, fd := create(t, strings.ReplaceAll(tt.name, " ", "-"), tt.uid, tt.gid, tt.mode)
			rec := check(t, path, fd, tt.attr, tt.flags)
			assert.Equal(t, path, rec.taskInfo.Exe)
			assert.Equal(t, "disk", rec.taskInfo.ExeDevice)
		})
	}

	t.Run("setuid program of root", func(t *testing.T) {
		path, fd := create(t, "setuid", 0, 0, 0o4755)
		rec := check(t, path, fd, as(user, user), 0)
		assert.Equal(t, uint32(user), rec.task.UID)
		assert.Zero(t, rec.task.EUID)
		assert.NotZero(t, rec.task.CapEffective)
	})
	t.Run("every position in the list of groups", func(t *testing.T) {
		path, fd := create(t, "groups", 0, group, 0o775)
		for n := range 5 {
			for i := range n + 1 {
				list := make([]uint32, n+1)
				for j := range list {
					list[j] = uint32(group + j - i)
				}
				check(t, path, fd, as(user, user, list...), ebpf.ExeFlagWritable)
				list[i] = user
				check(t, path, fd, as(user, user, list...), 0)
			}
		}
	})
	t.Run("root without capabilities", func(t *testing.T) {
		path, fd := create(t, "restricted", user, user, 0o755)
		done := make(chan struct{})
		go func() {
			defer close(done)
			runtime.LockOSThread() // the thread ends with the goroutine
			for _, c := range []uintptr{unix.CAP_DAC_OVERRIDE, unix.CAP_FOWNER} {
				assert.NoError(t, unix.Prctl(unix.PR_CAPBSET_DROP, c, 0, 0, 0))
			}
			check(t, path, fd, nil, 0)
		}()
		<-done
	})
	t.Run("symbolic links", func(t *testing.T) {
		path, fd := create(t, "target", 0, 0, 0o755)
		link := filepath.Join(dir, "link")
		require.NoError(t, os.Symlink("target", link))
		rec := check(t, link, fd, nil, ebpf.ExeFlagWritable)
		assert.Equal(t, path, rec.taskInfo.Exe)
		assert.Equal(t, link, rec.taskInfo.Args[0])
	})
	t.Run("deleted file", func(t *testing.T) {
		path, fd := create(t, "deleted", 0, 0, 0o755)
		require.NoError(t, os.Remove(path))
		check(t, fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), fd), fd, nil, ebpf.ExeFlagWritable)
	})
	t.Run("file in memory", func(t *testing.T) {
		fd, err := unix.MemfdCreate("payload", unix.MFD_CLOEXEC)
		require.NoError(t, err)
		defer unix.Close(fd)
		_, err = unix.Write(fd, code)
		require.NoError(t, err)
		rec := check(t, fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), fd), fd, nil, ebpf.ExeFlagWritable|ebpf.ExeFlagMemfd)
		assert.Equal(t, "/memfd:payload", rec.taskInfo.Exe)
		assert.Equal(t, "tmpfs", rec.taskInfo.ExeDevice)
	})
	for name, tt := range map[string]struct{ mounted, device string }{
		"file system of a named device": {"USB disk", "USB disk"},
		"file system without a name":    {"", ""},
		"file system with a long name":  {strings.Repeat("s", 300), strings.Repeat("s", 255)},
	} {
		t.Run(name, func(t *testing.T) {
			mnt := newFileSystem(t, tt.mounted)
			path := filepath.Join(mnt, "program")
			require.NoError(t, os.WriteFile(path, code, 0o700))
			fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
			require.NoError(t, err)
			defer unix.Close(fd)
			// nobody can look it up anymore, but it exists as long as somebody uses it
			require.NoError(t, unix.Unmount(mnt, unix.MNT_DETACH))
			require.NoError(t, unix.Mount(mnt, mnt, "", unix.MS_BIND, "")) // for the cleanup
			rec := check(t, fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), fd), fd, nil, ebpf.ExeFlagWritable)
			assert.Equal(t, tt.device, rec.taskInfo.ExeDevice)
			assert.Equal(t, tt.device != tt.mounted, rec.Flags&ebpf.FlagTruncated != 0)
		})
	}
	t.Run("file named like one in memory", func(t *testing.T) {
		path, fd := create(t, "memfd:payload", 0, 0, 0o755)
		check(t, path, fd, nil, ebpf.ExeFlagWritable)
	})
	t.Run("immutable file", func(t *testing.T) {
		const immutable = 0x10 // FS_IMMUTABLE_FL
		path, fd := create(t, "immutable", 0, 0, 0o755)
		if err := unix.IoctlSetPointerInt(fd, unix.FS_IOC_SETFLAGS, immutable); err != nil {
			t.Skipf("the file system doesn't support it: %v", err)
		}
		check(t, path, fd, nil, 0)
	})
	t.Run("read-only mount", func(t *testing.T) {
		_, fd := create(t, "bound", 0, 0, 0o755)
		mnt := t.TempDir()
		require.NoError(t, unix.Mount(dir, mnt, "", unix.MS_BIND, ""))
		defer func() { assert.NoError(t, unix.Unmount(mnt, unix.MNT_DETACH)) }()
		require.NoError(t, unix.Mount("", mnt, "", unix.MS_REMOUNT|unix.MS_BIND|unix.MS_RDONLY, ""))
		path := filepath.Join(mnt, "bound")
		rec := check(t, path, fd, nil, 0)
		assert.Equal(t, path, rec.taskInfo.Exe)
	})
	t.Run("read-only file system", func(t *testing.T) {
		path, fd := create(t, "protected", 0, 0, 0o755)
		require.NoError(t, unix.Mount("", dir, "", unix.MS_REMOUNT|unix.MS_RDONLY, ""))
		// the mount itself may be written to, so it is up to the file system
		require.NoError(t, unix.Mount("", dir, "", unix.MS_REMOUNT|unix.MS_BIND, ""))
		check(t, path, fd, nil, 0)
	})
}

func TestStandardStreams(t *testing.T) {
	c := startCapture(t)
	dir := newFileSystem(t, "disk")
	sockaddr := func(ip string, port int) unix.Sockaddr {
		addr := netip.MustParseAddr(ip)
		if addr.Is4() {
			return &unix.SockaddrInet4{Addr: addr.As4(), Port: port}
		}
		return &unix.SockaddrInet6{Addr: addr.As16(), Port: port}
	}
	keep := func(t *testing.T, fd int, err error) int {
		t.Helper()
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, unix.Close(fd)) })
		return fd
	}
	socket := func(t *testing.T, family, typ, proto int) int {
		fd, err := unix.Socket(family, typ|unix.SOCK_CLOEXEC, proto)
		return keep(t, fd, err)
	}
	open := func(t *testing.T, path string, flags int) int {
		fd, err := unix.Open(path, flags|unix.O_CLOEXEC, 0o640)
		return keep(t, fd, err)
	}
	addrPort := func(t *testing.T, sa unix.Sockaddr, err error) netip.AddrPort {
		t.Helper()
		require.NoError(t, err)
		if sa, ok := sa.(*unix.SockaddrInet6); ok {
			return netip.AddrPortFrom(netip.AddrFrom16(sa.Addr), uint16(sa.Port))
		}
		return netip.AddrPortFrom(netip.AddrFrom4(sa.(*unix.SockaddrInet4).Addr), uint16(sa.(*unix.SockaddrInet4).Port))
	}
	// connect returns both ends of a connection to the given address
	connect := func(t *testing.T, family int, addr, server unix.Sockaddr) (client, accepted int) {
		l := socket(t, family, unix.SOCK_STREAM, 0)
		require.NoError(t, unix.Bind(l, addr))
		require.NoError(t, unix.Listen(l, 1))
		if server == nil {
			sa, err := unix.Getsockname(l)
			require.NoError(t, err)
			server = sa
		}
		client = socket(t, family, unix.SOCK_STREAM, 0)
		require.NoError(t, unix.Connect(client, server))
		fd, _, err := unix.Accept4(l, unix.SOCK_CLOEXEC)
		return client, keep(t, fd, err)
	}
	// tcp returns the end of a connection along with the addresses that it has to have
	tcp := func(t *testing.T, client, accepted int, side string) (int, ebpftest.Stream) {
		fd := client
		if side == "server" {
			fd = accepted
		}
		local, err := unix.Getsockname(fd)
		want := ebpftest.Stream{Protocol: unix.IPPROTO_TCP, Local: addrPort(t, local, err)}
		remote, err := unix.Getpeername(fd)
		want.Remote = addrPort(t, remote, err)
		want.Family = unix.AF_INET6
		if want.Local.Addr().Is4() {
			want.Family = unix.AF_INET
		}
		return fd, want
	}
	long := filepath.Join(dir, strings.Repeat(strings.Repeat("d", 250)+"/", 5))
	require.NoError(t, os.MkdirAll(long, 0o755))

	// The mode, the flags and the inode are compared for all of them. The path is only
	// given if it isn't made of the inode number.
	tests := []struct {
		name string
		open func(t *testing.T) (fd int, want ebpftest.Stream)
	}{
		{"file", func(t *testing.T) (int, ebpftest.Stream) {
			path := filepath.Join(dir, "file")
			return open(t, path, unix.O_CREAT|unix.O_WRONLY|unix.O_APPEND), ebpftest.Stream{Path: path}
		}},
		{"deleted file", func(t *testing.T) (int, ebpftest.Stream) {
			path := filepath.Join(dir, "deleted")
			fd := open(t, path, unix.O_CREAT|unix.O_RDWR)
			require.NoError(t, os.Remove(path))
			return fd, ebpftest.Stream{Path: path}
		}},
		{"directory", func(t *testing.T) (int, ebpftest.Stream) {
			return open(t, dir, unix.O_RDONLY), ebpftest.Stream{Path: dir}
		}},
		{"long path", func(t *testing.T) (int, ebpftest.Stream) {
			path := long + "/file"
			return open(t, path, unix.O_CREAT|unix.O_RDONLY), ebpftest.Stream{Path: path[:1023]}
		}},
		{"character device", func(t *testing.T) (int, ebpftest.Stream) {
			return open(t, os.DevNull, unix.O_RDWR), ebpftest.Stream{Path: os.DevNull}
		}},
		{"block device", func(t *testing.T) (int, ebpftest.Stream) {
			path := filepath.Join(dir, "block")
			require.NoError(t, unix.Mknod(path, unix.S_IFBLK|0o600, int(unix.Mkdev(7, 0))))
			t.Cleanup(func() { assert.NoError(t, os.Remove(path)) })
			return open(t, path, unix.O_PATH), ebpftest.Stream{Path: path}
		}},
		{"named pipe", func(t *testing.T) (int, ebpftest.Stream) {
			path := filepath.Join(dir, "fifo")
			require.NoError(t, unix.Mkfifo(path, 0o600))
			t.Cleanup(func() { assert.NoError(t, os.Remove(path)) })
			return open(t, path, unix.O_RDWR), ebpftest.Stream{Path: path}
		}},
		{"pipe", func(t *testing.T) (int, ebpftest.Stream) {
			var fds [2]int
			require.NoError(t, unix.Pipe2(fds[:], unix.O_CLOEXEC|unix.O_NONBLOCK))
			keep(t, fds[0], nil)
			return keep(t, fds[1], nil), ebpftest.Stream{Path: "pipe:[%d]"}
		}},
		{"file in memory", func(t *testing.T) (int, ebpftest.Stream) {
			fd, err := unix.MemfdCreate("input", unix.MFD_CLOEXEC)
			return keep(t, fd, err), ebpftest.Stream{Path: "/memfd:input"}
		}},
		{"eventfd", func(t *testing.T) (int, ebpftest.Stream) {
			fd, err := unix.Eventfd(0, unix.EFD_CLOEXEC)
			return keep(t, fd, err), ebpftest.Stream{Path: "anon_inode:[eventfd]"}
		}},
		{"client", func(t *testing.T) (int, ebpftest.Stream) {
			client, accepted := connect(t, unix.AF_INET, sockaddr("127.0.0.1", 0), nil)
			return tcp(t, client, accepted, "client")
		}},
		{"server", func(t *testing.T) (int, ebpftest.Stream) {
			client, accepted := connect(t, unix.AF_INET, sockaddr("127.0.0.1", 0), nil)
			return tcp(t, client, accepted, "server")
		}},
		{"IPv6 client", func(t *testing.T) (int, ebpftest.Stream) {
			client, accepted := connect(t, unix.AF_INET6, sockaddr("::1", 0), nil)
			return tcp(t, client, accepted, "client")
		}},
		{"IPv4 client of an IPv6 socket", func(t *testing.T) (int, ebpftest.Stream) {
			client, accepted := connect(t, unix.AF_INET6, sockaddr("::ffff:127.0.0.1", 0), nil)
			fd, want := tcp(t, client, accepted, "server")
			assert.Equal(t, "::ffff:127.0.0.1", want.Remote.Addr().String())
			return fd, want
		}},
		{"unconnected datagram socket", func(t *testing.T) (int, ebpftest.Stream) {
			fd := socket(t, unix.AF_INET, unix.SOCK_DGRAM, 0)
			require.NoError(t, unix.Bind(fd, sockaddr("127.0.0.1", 0)))
			sa, err := unix.Getsockname(fd)
			return fd, ebpftest.Stream{
				Family: unix.AF_INET, Protocol: unix.IPPROTO_UDP, Local: addrPort(t, sa, err),
				Remote: netip.MustParseAddrPort("0.0.0.0:0"),
			}
		}},
		{"UNIX client", func(t *testing.T) (int, ebpftest.Stream) {
			path := filepath.Join(dir, "sock")
			t.Cleanup(func() { assert.NoError(t, os.Remove(path)) })
			client, _ := connect(t, unix.AF_UNIX, &unix.SockaddrUnix{Name: path}, nil)
			return client, ebpftest.Stream{Family: unix.AF_UNIX, UnixPath: path}
		}},
		{"UNIX server", func(t *testing.T) (int, ebpftest.Stream) {
			name := "@fibratus-" + newMarker()
			_, accepted := connect(t, unix.AF_UNIX, &unix.SockaddrUnix{Name: name}, nil)
			return accepted, ebpftest.Stream{Family: unix.AF_UNIX, UnixPath: name}
		}},
		{"socket pair", func(t *testing.T) (int, ebpftest.Stream) {
			fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
			keep(t, fds[0], err)
			return keep(t, fds[1], err), ebpftest.Stream{Family: unix.AF_UNIX}
		}},
		{"netlink socket", func(t *testing.T) (int, ebpftest.Stream) {
			return socket(t, unix.AF_NETLINK, unix.SOCK_RAW, unix.NETLINK_KOBJECT_UEVENT),
				ebpftest.Stream{Family: unix.AF_NETLINK, Protocol: unix.NETLINK_KOBJECT_UEVENT}
		}},
	}
	null, err := unix.Open(os.DevNull, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	keep(t, null, err)
	program, err := exec.LookPath("true")
	require.NoError(t, err)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fd, want := tt.open(t)
			file := fileOf(t, fd)
			want.Mode, want.Flags, want.Ino = file.mode, file.flags, file.ino
			if want.Path == "" {
				want.Path = "socket:[%d]"
			}
			want.Path = strings.ReplaceAll(want.Path, "%d", strconv.FormatUint(file.ino, 10))

			for pos := range 3 {
				// one of the other streams is closed
				fds := [3]uintptr{}
				fds[pos], fds[(pos+1)%3], fds[(pos+2)%3] = uintptr(fd), uintptr(null), ^uintptr(0)
				marker := newMarker()
				pid, err := syscall.ForkExec(program, []string{"true", marker}, &syscall.ProcAttr{Files: fds[:]})
				require.NoError(t, err)
				_, err = syscall.Wait4(pid, nil, 0, nil)
				require.NoError(t, err)

				rec := c.await(t, "exec", executes(marker))
				got := rec.taskInfo.Streams
				// kernels since 6.16 only hide the type of these files from userspace
				if strings.HasPrefix(want.Path, "anon_inode:") {
					got[pos].Mode &^= unix.S_IFMT
				}
				assert.Equal(t, want, got[pos], pos)
				assert.Equal(t, os.DevNull, got[(pos+1)%3].Path)
				assert.Zero(t, got[(pos+2)%3])
				assert.Equal(t, len(want.Path) == 1023, rec.Flags&ebpf.FlagTruncated != 0)
			}
		})
	}
}

// The record has room for the task info, no matter how large its fields are.
func TestLargestTaskInfo(t *testing.T) {
	c := startCapture(t, unix.SYS_EXECVE)
	require.NoError(t, Enable(c.manager, withoutApprovers(unix.SYS_EXECVE), unix.SYS_EXECVE))
	program, err := exec.LookPath("true")
	require.NoError(t, err)
	code, err := os.ReadFile(program)
	require.NoError(t, err)
	open := func(dir int, path string, flags int) int {
		fd, err := unix.Openat(dir, path, flags|unix.O_CLOEXEC, 0o755)
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, unix.Close(fd)) })
		return fd
	}

	// no syscall accepts a path of this length, so it takes several to get there
	cwd := newFileSystem(t, strings.Repeat("s", 300))
	dir := open(unix.AT_FDCWD, cwd, unix.O_DIRECTORY)
	const maxLen = 4095
	for maxLen-len(cwd) > 256 {
		name := strings.Repeat("d", 250)
		require.NoError(t, unix.Mkdirat(dir, name, 0o755))
		cwd, dir = cwd+"/"+name, open(dir, name, unix.O_DIRECTORY)
	}
	name := strings.Repeat("x", maxLen-len(cwd)-1)
	out, err := unix.Openat(dir, name, unix.O_CREAT|unix.O_WRONLY|unix.O_CLOEXEC, 0o755)
	require.NoError(t, err)
	_, err = unix.Write(out, code)
	require.NoError(t, err)
	require.NoError(t, unix.Close(out))
	exe := open(dir, name, unix.O_RDONLY)

	link := func(fd int) string { return fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), fd) }
	marker, large := newMarker(), strings.Repeat("a", 100_000)
	pid, err := syscall.ForkExec(link(exe), []string{"true", marker, large}, &syscall.ProcAttr{
		Dir: link(dir), Env: []string{"LARGE=" + large}, Files: []uintptr{uintptr(exe), uintptr(exe), uintptr(exe)},
	})
	require.NoError(t, err)
	_, err = syscall.Wait4(pid, nil, 0, nil)
	require.NoError(t, err)

	rec := c.await(t, "exec", func(rec record) bool {
		return rec.Type == unix.SYS_EXECVE && len(rec.taskInfo.Args) > 1 && rec.taskInfo.Args[1] == marker
	})
	info := rec.taskInfo
	assert.Equal(t, cwd+"/"+name, info.Exe)
	assert.Equal(t, strings.Repeat("s", 255), info.ExeDevice)
	assert.Equal(t, cwd, info.Cwd)
	assert.Len(t, strings.Join(info.Args, "\x00"), 8192)
	assert.Len(t, strings.Join(info.Envs, "\x00"), 8192)
	for _, stream := range info.Streams {
		assert.Equal(t, info.Exe[:1023], stream.Path)
	}
	assert.NotZero(t, rec.Flags&ebpf.FlagTruncated)
	assert.NotEmpty(t, rec.callstack.RegionOf(0).Path)
	t.Logf("the record has %d bytes", rec.Len)
}

// The verifier gives up after a million instructions. How many it has to examine differs
// widely between kernels, so a program that needs a lot here may not load on another one.
func TestVerifierEffort(t *testing.T) {
	programs := func() (ids []cebpf.ProgramID) {
		for id := cebpf.ProgramID(0); ; {
			next, err := cebpf.ProgramGetNextID(id)
			if errors.Is(err, os.ErrNotExist) {
				return ids
			}
			require.NoError(t, err)
			id = next
			ids = append(ids, id)
		}
	}
	others := programs()
	startCapture(t)

	for _, id := range programs() {
		if slices.Contains(others, id) {
			continue
		}
		prog, err := cebpf.NewProgramFromID(id)
		if errors.Is(err, os.ErrNotExist) {
			continue // it belonged to somebody else
		}
		require.NoError(t, err)
		info, err := prog.Info()
		require.NoError(t, prog.Close())
		require.NoError(t, err)
		n, ok := info.VerifiedInstructions()
		assert.True(t, ok)
		assert.Less(t, n, uint32(100_000), info.Name)
	}
}

func TestOnlySelectedSyscallsAreObserved(t *testing.T) {
	c := startCapture(t, unix.SYS_MEMFD_CREATE)

	open := func() {
		f, err := os.Open(os.DevNull)
		require.NoError(t, err)
		require.NoError(t, f.Close())
	}
	both := calls(t, unix.SYS_MEMFD_CREATE, unix.SYS_OPENAT)

	open()
	createMemfd(t)
	assert.Equal(t, uint16(unix.SYS_MEMFD_CREATE), c.await(t, "syscall", both).Type)

	require.NoError(t, Enable(c.manager, withoutApprovers(unix.SYS_OPENAT)))
	createMemfd(t)
	open()
	assert.Equal(t, uint16(unix.SYS_OPENAT), c.await(t, "syscall", both).Type)

	stats, err := c.manager.Stats()
	require.NoError(t, err)
	assert.Zero(t, stats.Lost())
}

// The process state depends on events nobody may have asked for. They are reported
// nevertheless, but the attempts that failed are not.
func TestStateEvents(t *testing.T) {
	c := startCapture(t)

	for _, enabled := range [][]uint16{nil, {unix.SYS_EXECVE}, {unix.SYS_EXIT_GROUP, unix.SYS_CLONE}} {
		require.NoError(t, Enable(c.manager, withoutApprovers(enabled...)))
		marker := newMarker()
		require.NoError(t, exec.Command("sh", "-c", "exec 2>&-; (exec /missing); exec true "+marker).Run())

		var execve record
		var failed bool
		var seen []record
		c.await(t, "exit", func(rec record) bool {
			seen = append(seen, rec)
			failed = failed || rec.Type == unix.SYS_EXECVE && bytes.HasPrefix(rec.params, []byte("/missing\x00"))
			if executes(marker)(rec) {
				execve = rec
			}
			return rec.Type == unix.SYS_EXIT_GROUP && rec.PID == execve.PID
		})
		types := make(map[uint16]struct{})
		for _, rec := range seen {
			if rec.PID == execve.PID {
				types[rec.Type] = struct{}{}
			}
		}
		assert.Contains(t, types, uint16(unix.SYS_CLONE))
		assert.Contains(t, types, uint16(unix.SYS_EXECVE))
		assert.Equal(t, slices.Contains(enabled, unix.SYS_EXECVE), failed)
	}
}

// The sensor makes syscalls to deliver the events. If they were reported, they
// would keep it busy forever.
func TestSyscallsOfSensorAreNotObserved(t *testing.T) {
	c := startCapture(t, unix.SYS_MEMFD_CREATE)
	require.NoError(t, FilterPID(c.manager, kernel.SensorPID()))

	own := createMemfd(t)
	marker := newMarker()
	require.NoError(t, exec.Command("true", marker).Run())
	c.await(t, "exec", func(rec record) bool {
		assert.False(t, own(rec))
		return executes(marker)(rec)
	})
}

// Nobody gets to hide behind the identifier of a filtered process.
func TestFilterEndsWithProcess(t *testing.T) {
	c := startCapture(t)
	marker := newMarker()
	cmd := exec.Command("sh", "-c", "read -r _; exec sleep 60", marker)
	in, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	sh := c.await(t, "exec of sh", func(rec record) bool { return slices.Contains(rec.taskInfo.Args, marker) && rec.task.Comm() == "sh" })

	filtered, err := c.manager.GetMap(pidFilterMap)
	require.NoError(t, err)
	filter := func() {
		require.NoError(t, FilterPID(c.manager, sh.PID))
		require.NoError(t, filtered.Lookup(sh.PID, new(uint8)))
	}
	awaitNext := func(what string, typ uint16) {
		c.await(t, what, func(rec record) bool { return rec.PID == sh.PID && rec.Type == typ })
		require.ErrorIs(t, filtered.Lookup(sh.PID, new(uint8)), cebpf.ErrKeyNotExist)
	}

	filter()
	require.NoError(t, in.Close())
	awaitNext("exec of sleep", unix.SYS_EXECVE)
	filter()
	require.NoError(t, cmd.Process.Kill())
	awaitNext("exit", unix.SYS_EXIT_GROUP)
}

// Close has to hand over the records that are still in the ring buffer.
func TestCloseDrainsRingBuffer(t *testing.T) {
	c := startCapture(t)

	marker := newMarker()
	require.NoError(t, exec.Command("true", marker).Run())
	require.NoError(t, c.manager.Close())
	close(c.records)

	var pid uint32
	var exited bool
	for rec := range c.records {
		if executes(marker)(rec) {
			pid = rec.PID
		}
		exited = exited || (rec.Type == unix.SYS_EXIT_GROUP && rec.PID == pid && pid != 0)
	}
	assert.True(t, exited)
	require.NoError(t, c.manager.Close())
}

// BenchmarkSyscallOverhead measures how much the programs slow down the syscalls
// of a workload, depending on whether somebody is interested in them.
func BenchmarkSyscallOverhead(b *testing.B) {
	file, err := unix.BytePtrFromString("/usr/lib/os-release")
	require.NoError(b, err)
	calls := map[string]func(){
		"getppid": func() { _, _, _ = syscall.RawSyscall(unix.SYS_GETPPID, 0, 0, 0) },
		"open+close": func() {
			cwd := unix.AT_FDCWD
			fd, _, _ := syscall.RawSyscall6(unix.SYS_OPENAT, uintptr(cwd), uintptr(unsafe.Pointer(file)), unix.O_RDONLY, 0, 0, 0)
			_, _, _ = syscall.RawSyscall(unix.SYS_CLOSE, fd, 0, 0)
		},
	}
	run := func(b *testing.B) {
		for _, name := range []string{"getppid", "open+close"} {
			b.Run(name, func(b *testing.B) {
				for b.Loop() {
					calls[name]()
				}
			})
		}
	}

	// the approvers of 100 rules, one of which may be interested in the file
	approvers := func(last approver.Condition) map[uint16][]approver.Approver {
		var approvers []approver.Approver
		for i := range 99 {
			pattern := fmt.Sprintf("/home/*/.config/app%d/*", i)
			approvers = append(approvers, approver.Approver{{Attribute: approver.FilePath, Values: approver.Strings{{Text: pattern}}}})
		}
		return map[uint16][]approver.Approver{unix.SYS_OPENAT: append(approvers, approver.Approver{last})}
	}
	path := func(p string) approver.Condition {
		return approver.Condition{Attribute: approver.FilePath, Values: approver.Strings{{Text: p}}}
	}
	var truncates approver.Flags
	truncates.Accept(1, unix.O_TRUNC>>8)
	flags := approver.Condition{Attribute: approver.FileFlags, Values: truncates}

	b.Run("detached", run)
	for _, bb := range []struct {
		name   string
		events map[uint16][]approver.Approver
	}{
		{"attached", withoutApprovers(unix.SYS_KILL)},
		{"reported", withoutApprovers(unix.SYS_OPENAT)},
		{"approved", approvers(path("*/os-release"))},
		{"rejected-by-path", approvers(path("*/passwd"))},
		{"rejected-by-flags", map[uint16][]approver.Approver{unix.SYS_OPENAT: {{flags}}}},
	} {
		b.Run(bb.name, func(b *testing.B) { benchmarkAttached(b, bb.events, run) })
	}
}

// The dynamic loader changes the protection of memory several times per execution, so
// calls that no rule asks for have to be cheap.
func BenchmarkMprotectOverhead(b *testing.B) {
	page, err := unix.Mmap(-1, 0, unix.Getpagesize(), unix.PROT_READ, unix.MAP_PRIVATE|unix.MAP_ANON)
	require.NoError(b, err)
	b.Cleanup(func() { assert.NoError(b, unix.Munmap(page)) })
	run := func(b *testing.B) {
		for b.Loop() {
			_, _, _ = syscall.RawSyscall(unix.SYS_MPROTECT, uintptr(unsafe.Pointer(&page[0])), uintptr(len(page)), unix.PROT_READ)
		}
	}
	var executable approver.Flags
	executable.Accept(0, unix.PROT_EXEC)
	protection := approver.Condition{Attribute: approver.MemProtection, Values: executable}

	b.Run("detached", run)
	for _, bb := range []struct {
		name   string
		events map[uint16][]approver.Approver
	}{
		{"attached", withoutApprovers(unix.SYS_KILL)},
		{"reported", withoutApprovers(unix.SYS_MPROTECT)},
		{"rejected", map[uint16][]approver.Approver{unix.SYS_MPROTECT: {{protection}}}},
	} {
		b.Run(bb.name, func(b *testing.B) { benchmarkAttached(b, bb.events, run) })
	}
	b.Run("reported-with-callstack", func(b *testing.B) {
		benchmarkAttached(b, withoutApprovers(unix.SYS_MPROTECT), run, unix.SYS_MPROTECT)
	})
}

// benchmarkAttached runs the benchmark while the given events are collected.
func benchmarkAttached(b *testing.B, events map[uint16][]approver.Approver, run func(*testing.B), callstacks ...uint16) {
	b.Helper()
	handler := ebpf.RingBufferOptions{RecordHandler: func(*ebpf.EventRecord) error { return nil }}
	m := startManager(b, handler)
	require.NoError(b, Enable(m, events, callstacks...))
	run(b)
	stats, err := m.Stats()
	require.NoError(b, err)
	assert.Zero(b, stats.Lost())
}
