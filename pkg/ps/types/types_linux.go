//go:build linux

/*
 * Copyright 2026 by Mostafa Moradian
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

package types

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"golang.org/x/sys/unix"
)

const (
	// maxAncestors bounds the length of the parent chain a process retains.
	// Without a bound, a program that keeps forking and exiting would pin the
	// state of every one of its predecessors.
	maxAncestors = 64
	// maxThreads bounds the threads retained per process.
	maxThreads = 1 << 15
)

// NoLoginUID is the login user of the processes that don't stem from a login, such as
// services.
const NoLoginUID = math.MaxUint32

// shells are the names of the programs that count as a shell.
var shells = []string{"ash", "bash", "csh", "dash", "fish", "ksh", "mksh", "pwsh", "rbash", "sh", "tcsh", "zsh"}

// PS is the state of a process as of some point in time. It never changes once it
// was handed to the snapshotter, so it can be read without locking. Changes are
// made on a clone, which takes the place of the original.
type PS struct {
	// PID is the thread group identifier. It is also the thread identifier of the main thread.
	PID uint32 `json:"pid"`

	// Ppid is the thread group identifier of the process that created this one. It
	// stays the same if the parent exits and the kernel hands the orphan over to
	// another process.
	Ppid uint32 `json:"ppid"`

	// ParentStartBootTime is the start time of the process that Ppid refers to. It is
	// zero if nothing but an event tells about this process.
	ParentStartBootTime uint64 `json:"-"`

	// Name is the process name as of the last execution. The process can't disguise
	// itself by changing it later on.
	Name string `json:"name"`

	// Cmdline is the full process command line.
	Cmdline string `json:"cmdline"`

	// Exe is the full path to the process executable.
	Exe string `json:"exe"`

	// Cwd is the current working directory of the process.
	Cwd string `json:"cwd"`
	// Args contains the process command-line arguments.
	Args []string `json:"args"`

	// ExeInode identifies the file of the executable, even if it was renamed or deleted
	// since. It is only known if the execution of the program was observed, or if a scan
	// has found the process.
	ExeInode Inode `json:"exe_inode"`

	// IsExeWritable reports whether the real user was able to alter the executable when
	// the program was executed. Access control lists are not taken into account.
	IsExeWritable bool `json:"is_exe_writable"`

	// IsExeMemfd reports whether the executable only exists in memory, because it was
	// created by memfd_create.
	IsExeMemfd bool `json:"is_exe_memfd"`

	// Stdin, Stdout and Stderr are what the standard streams were connected to when the
	// program was executed. A program may redirect them afterwards.
	Stdin  StreamInfo `json:"stdin"`
	Stdout StreamInfo `json:"stdout"`
	Stderr StreamInfo `json:"stderr"`

	// StartTime is the wall-clock time when the process started.
	StartTime time.Time `json:"started"`

	// ExecTime is the wall-clock time when the program was executed, either by the process
	// or by the ancestor it was forked from. It is zero if the execution was not observed.
	ExecTime time.Time `json:"executed"`

	// StartBootTime is the process start time measured from system boot. Together
	// with the PID, it identifies the process even if the PID gets reused.
	StartBootTime uint64 `json:"start_boot_time"`

	// Credentials tell on whose behalf the process acts. They are the ones of the main
	// thread, unless the state belongs to an event that another thread has caused.
	Credentials Credentials `json:"credentials"`

	// PGID is the process group. It goes by the PID of the process that created it, so
	// it tells which processes a shell has started as one job.
	PGID uint32 `json:"pgid"`

	// SessionID is the session. It goes by the PID of the process that created it, such
	// as the login shell.
	SessionID uint32 `json:"session_id"`

	// TTY is the terminal that controls the session, such as pts/0. It is empty if there
	// is none, as is the case for services. Nothing tells that a process has acquired a
	// terminal until it forks or executes a program.
	TTY string `json:"tty"`

	// LoginUID is the user who logged in, no matter who the process has become since by
	// means of su or the like. It is NoLoginUID if the process doesn't stem from a login.
	LoginUID uint32 `json:"login_uid"`

	// LoginShellID is the PID of the oldest shell among the process and its ancestors, or
	// zero if there is none. It tells which processes belong to the same login.
	LoginShellID uint32 `json:"login_shell_id"`

	// Username is the name of the real user. The snapshotter looks it up. It is empty if
	// the user has no account on the host, which goes for all users of containers but root.
	Username string `json:"username"`

	// InContainer reports whether the process runs in a container other than the one of
	// the sensor. Its user identifiers mean something else than they do on the host.
	InContainer bool `json:"-"`

	// Envs contains process environment variables indexed by name.
	Envs map[string]string `json:"envs"`

	// Parent is the state of the parent at the time it created the process, if it
	// is known. Use SetParent to change it.
	Parent *PS `json:"parent"`

	// Threads contains the threads of the process, except for the main one. It is
	// the only part of the state that changes. The clones share it.
	Threads *Threads `json:"-"`

	// Mmaps contains the executable files in the memory of the process, such as the
	// program itself and the shared objects. They are only tracked if a rule or a filter
	// refers to them. It takes until after the execution of a program to have them complete.
	Mmaps []Mmap `json:"mmaps"`

	// ExecID counts the programs executed by the process and its ancestors. It
	// grows with every execution, so it tells which of two states is the newer
	// one. It is zero if nothing but an event tells about the process.
	ExecID uint64 `json:"-"`

	// CaptureBootTime is when the kernel captured the working directory, measured
	// from system boot. The process was running back then.
	CaptureBootTime uint64 `json:"-"`

	// ancestors is the length of the parent chain
	ancestors int
}

// Inode is a file, no matter where it is.
type Inode struct {
	// Ino is the inode number, or zero if the file is unknown.
	Ino uint64 `json:"ino"`
	// Dev is the device of the file system, as listed in /proc/self/mountinfo. An inode
	// number is only unique per device.
	Dev uint32 `json:"dev"`
	// Ctime is when the content or the attributes of the file, such as its name, owner or
	// permissions, have last changed. In contrast to the other time, nobody can set it.
	Ctime time.Time `json:"ctime"`
	// Mtime is when the content of the file has last changed.
	Mtime time.Time `json:"mtime"`
	// FSType is the type of the file system, such as ext4 or fuse.sshfs.
	FSType string `json:"fstype"`
	// Device is what the file system has been mounted from, such as /dev/sda1. It is merely
	// a name if there is no device.
	Device string `json:"device"`
}

// StreamInfo is what a standard stream is connected to. The zero value stands for a
// stream that is closed or unknown.
type StreamInfo struct {
	// Mode consists of the file type and the permissions.
	Mode uint32 `json:"mode"`
	// Flags are the flags the file was opened with, such as O_APPEND.
	Flags uint32 `json:"flags"`
	// Ino is the inode number.
	Ino uint64 `json:"ino"`
	// Path is the path of the file. Whatever has no place in the file system is named in
	// the same way as in /proc, such as pipe:[4711]. Long paths are cut.
	Path string `json:"path"`
	// Socket is nil unless the stream is a socket.
	Socket *SocketInfo `json:"socket,omitempty"`
}

// SocketInfo describes the ends of a socket.
type SocketInfo struct {
	// Family is the address family, such as AF_INET.
	Family uint16 `json:"family"`
	// Protocol is the protocol within the family, such as IPPROTO_TCP.
	Protocol uint16 `json:"protocol"`
	// Local and Remote are the addresses of an IP socket. The remote one is the zero value
	// if the socket isn't connected.
	Local  netip.AddrPort `json:"local,omitzero"`
	Remote netip.AddrPort `json:"remote,omitzero"`
	// Path is the name of a UNIX socket, or the one of its peer if it has none itself.
	Path string `json:"path,omitempty"`
}

// Type returns the kind of file the stream is connected to. It is empty if the stream is
// closed or unknown.
func (s StreamInfo) Type() string {
	switch s.Mode & unix.S_IFMT {
	case unix.S_IFREG:
		return "file"
	case unix.S_IFDIR:
		return "directory"
	case unix.S_IFIFO:
		return "pipe"
	case unix.S_IFSOCK:
		return "socket"
	case unix.S_IFCHR:
		return "chardev"
	case unix.S_IFBLK:
		return "blockdev"
	}
	if s.Mode != 0 {
		return "anon_inode"
	}
	return ""
}

// Remote returns the address of the other end if the stream is a connected IP socket, or
// the zero value otherwise.
func (s StreamInfo) Remote() netip.AddrPort {
	if s.Socket == nil {
		return netip.AddrPort{}
	}
	return s.Socket.Remote
}

// MarshalJSON renders the mode and the flags in the same way as the parameters of the
// events. The kind of file is told by name instead of being a part of the mode.
func (s StreamInfo) MarshalJSON() ([]byte, error) {
	type info StreamInfo
	return json.Marshal(struct {
		Type  string `json:"type"`
		Mode  string `json:"mode"`
		Flags string `json:"flags"`
		info
	}{
		s.Type(), params.FormatFileMode(uint64(s.Mode &^ unix.S_IFMT)), params.FormatOpenFlags(uint64(s.Flags)), info(s),
	})
}

// MarshalJSON renders the family in the same way as the parameters of the events.
func (s SocketInfo) MarshalJSON() ([]byte, error) {
	type info SocketInfo
	family, ok := params.SocketFamilies[uint32(s.Family)]
	if !ok {
		family = strconv.Itoa(int(s.Family))
	}
	return json.Marshal(struct {
		Family string `json:"family"`
		info
	}{family, info(s)})
}

// Credentials are the user and group identifiers of a process and its capabilities. The
// real identifiers tell who started it, the effective ones decide what it may do, and the
// saved ones are those it can return to.
type Credentials struct {
	RealUID      uint32 `json:"uid"`
	EffectiveUID uint32 `json:"euid"`
	SavedUID     uint32 `json:"suid"`
	RealGID      uint32 `json:"gid"`
	EffectiveGID uint32 `json:"egid"`
	SavedGID     uint32 `json:"sgid"`
	// CapEffective are the capabilities that the process may make use of. They only count
	// in its user namespace.
	CapEffective CapSet `json:"cap_effective"`
}

// CapSet is a set of capabilities.
type CapSet uint64

// MarshalJSON renders the set in the same way as the parameters of the events.
func (s CapSet) MarshalJSON() ([]byte, error) {
	return json.Marshal(params.FormatBits(uint64(s)))
}

// Clone returns a copy of the process state that can be changed. The copy shares
// the threads with the original.
func (ps *PS) Clone() *PS {
	clone := *ps
	return &clone
}

// SetCwd changes the working directory. The time tells when the kernel captured it, in
// nanoseconds since boot.
func (ps *PS) SetCwd(cwd string, bootTime uint64) {
	ps.Cwd, ps.CaptureBootTime = cwd, bootTime
}

// SetCredentials changes the user and the group the process runs as.
func (ps *PS) SetCredentials(creds Credentials) {
	ps.Credentials, ps.Username = creds, ""
}

// SetSession moves the process to another process group and session. A new session
// starts out without a terminal.
func (ps *PS) SetSession(pgid, sessionID uint32) {
	if ps.SessionID != sessionID {
		ps.TTY = ""
	}
	ps.PGID, ps.SessionID = pgid, sessionID
}

// SetParent links the process to its parent, which also gives away the login shell. If
// the chain of the ancestors gets too long, only the nearest ones are kept. The states of
// the ancestors belong to other processes too, so the chain is cut on a copy.
func (ps *PS) SetParent(parent *PS) {
	ps.LoginShellID = 0
	if parent != nil {
		ps.LoginShellID = parent.LoginShellID
	}
	if ps.LoginShellID == 0 && ps.isShell() {
		ps.LoginShellID = ps.PID
	}

	if parent == nil {
		ps.Parent, ps.ancestors = nil, 0
		return
	}
	if parent.ancestors+1 > maxAncestors {
		// Cutting more than necessary spares the next generations the copy.
		parent = parent.withAncestors(maxAncestors / 2)
	}
	ps.Parent, ps.ancestors = parent, parent.ancestors+1
}

// withAncestors returns a copy of the state that only has the n nearest ancestors.
func (ps *PS) withAncestors(n int) *PS {
	first := ps.Clone()
	for cur := first; ; cur = cur.Parent {
		cur.ancestors = n
		if n == 0 {
			cur.Parent = nil
			return first
		}
		cur.Parent = cur.Parent.Clone()
		n--
	}
}

// isShell reports whether the process runs a shell. The name tells which one it is if a
// single executable implements them all, such as busybox. A script has a name of its own.
func (ps *PS) isShell() bool {
	return slices.Contains(shells, ps.Name) || slices.Contains(shells, path.Base(ps.Exe))
}

// IsPartial reports whether it is unknown what the process is running, because its
// creation was missed. The state only contains what some event tells about it.
func (ps *PS) IsPartial() bool { return ps.Exe == "" }

// UUID returns a stable identifier for this process instance.
func (ps *PS) UUID() uint64 {
	var key [12]byte
	binary.LittleEndian.PutUint32(key[:4], ps.PID)
	binary.LittleEndian.PutUint64(key[4:], ps.StartBootTime)
	h := fnv.New64a()
	_, _ = h.Write(key[:])
	return h.Sum64()
}

// String returns a string representation of the process state.
func (ps *PS) String() string {
	return fmt.Sprintf("Pid: %d\nPpid: %d\nName: %s\nCmdline: %s\nExe: %s", ps.PID, ps.Ppid, ps.Name, ps.Cmdline, ps.Exe)
}

// StringShort returns a compact string representation of the process state.
func (ps *PS) StringShort() string {
	return ps.String()
}

// Ancestors returns process ancestors as process name and process identifier pairs.
func (ps *PS) Ancestors() []string {
	var ancestors []string
	Walk(func(parent *PS) {
		ancestors = append(ancestors, fmt.Sprintf("%s (%d)", parent.Name, parent.PID))
	}, ps)
	return ancestors
}

// ThreadCredentials returns the credentials that the thread has as far as they are known.
// Otherwise, it is assumed to have the ones of the main thread.
func (ps *PS) ThreadCredentials(tid uint32) Credentials {
	if thread, ok := ps.Threads.Get(tid); ok {
		return thread.Credentials
	}
	return ps.Credentials
}

// Thread is what tells a thread from the others of the process.
type Thread struct {
	// Credentials tell on whose behalf the thread acts. A syscall only changes the ones of
	// the thread that makes it. It is the C library that makes the others follow.
	Credentials Credentials
}

// Threads holds threads by their identifiers. It is safe for concurrent use. A nil value
// has no threads and stays so.
type Threads struct {
	mu   sync.RWMutex
	tids map[uint32]Thread
}

// NewThreads returns threads that have the given identifiers.
func NewThreads(tids ...uint32) *Threads {
	t := &Threads{}
	for _, tid := range tids {
		t.Add(tid, Thread{})
	}
	return t
}

// Add adds the thread or replaces the one with the same identifier. It is discarded if
// the process already has the maximum number of threads.
func (t *Threads) Add(tid uint32, thread Thread) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.tids[tid]; !ok && len(t.tids) >= maxThreads {
		return
	}
	if t.tids == nil {
		t.tids = make(map[uint32]Thread)
	}
	t.tids[tid] = thread
}

// Update replaces the thread if there is one with the identifier.
func (t *Threads) Update(tid uint32, thread Thread) {
	if known, ok := t.Get(tid); ok && known != thread {
		t.Add(tid, thread)
	}
}

// Remove removes the thread.
func (t *Threads) Remove(tid uint32) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.tids, tid)
}

// Assign replaces the threads with the ones of the other set, which must not be used
// afterwards.
func (t *Threads) Assign(other *Threads) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.tids = other.tids
}

// Get returns the thread with the identifier. It reports false if there is none.
func (t *Threads) Get(tid uint32) (Thread, bool) {
	if t == nil {
		return Thread{}, false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	thread, ok := t.tids[tid]
	return thread, ok
}

// Contains reports whether there is a thread with the identifier.
func (t *Threads) Contains(tid uint32) bool {
	_, ok := t.Get(tid)
	return ok
}

// Len returns the number of threads.
func (t *Threads) Len() int {
	if t == nil {
		return 0
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.tids)
}

// Mmap is a region of the memory that holds a part of a file.
type Mmap struct {
	// BaseAddress is the starting virtual address of the mapping.
	BaseAddress va.Address
	// Size is the mapping size in bytes.
	Size uint64
	// Protection is the mapping protection bitmask.
	Protection uint32
	// Type is SHARED if writing to the memory changes the file, or PRIVATE otherwise.
	Type string
	// File is the path of the file.
	File string
}

// ProtectMask returns the mapping protection in mask notation, such as RX.
func (m *Mmap) ProtectMask() string {
	var mask []byte
	if m.Protection&unix.PROT_READ != 0 {
		mask = append(mask, 'R')
	}
	if m.Protection&unix.PROT_WRITE != 0 {
		mask = append(mask, 'W')
	}
	if m.Protection&unix.PROT_EXEC != 0 {
		mask = append(mask, 'X')
	}
	return string(mask)
}
