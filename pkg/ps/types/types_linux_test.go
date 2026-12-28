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
	"encoding/json"
	"net/netip"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestPSUUID(t *testing.T) {
	process := &PS{PID: 42, StartBootTime: 100}
	reusedPID := &PS{PID: 42, StartBootTime: 200}

	require.Equal(t, process.UUID(), process.UUID())
	require.NotEqual(t, process.UUID(), reusedPID.UUID())
}

// A daemon can keep forking and exiting forever. The nearest ancestors are the ones
// to keep, and the states that others hold on to must stay as they are.
func TestSetParentBoundsAncestors(t *testing.T) {
	ancestorsOf := func(ps *PS) []uint32 {
		var pids []uint32
		Walk(func(ps *PS) { pids = append(pids, ps.PID) }, ps)
		return pids
	}

	var (
		procs []*PS
		want  [][]uint32
		prev  *PS
	)
	for pid := range uint32(maxAncestors * 5) {
		ps := &PS{PID: pid}
		ps.SetParent(prev)
		ancestors := ancestorsOf(ps)

		require.LessOrEqual(t, len(ancestors), maxAncestors)
		require.GreaterOrEqual(t, len(ancestors), min(int(pid), maxAncestors/2))
		for i, ancestor := range ancestors {
			require.Equal(t, pid-uint32(i)-1, ancestor)
		}
		procs, want, prev = append(procs, ps), append(want, ancestors), ps
	}
	for i, ps := range procs {
		require.Equal(t, want[i], ancestorsOf(ps), "process %d was altered", i)
	}

	prev.SetParent(nil)
	assert.Empty(t, prev.Ancestors())
	child := &PS{}
	child.SetParent(prev)
	assert.Len(t, child.Ancestors(), 1)
}

func TestLoginShell(t *testing.T) {
	var parent *PS
	for _, tt := range []struct {
		name, exe string
		want      uint32
	}{
		{"systemd", "/usr/lib/systemd/systemd", 0},
		{"sshd", "/usr/sbin/sshd", 0},
		{"backup.sh", "/usr/bin/bash", 3}, // goes by the name of the script
		{"sudo", "/usr/bin/sudo", 3},
		{"bash", "/usr/bin/bash", 3},
		{"vim", "/usr/bin/vim", 3},
	} {
		child := &PS{PID: 1, Name: tt.name, Exe: tt.exe}
		if parent != nil {
			child.PID = parent.PID + 1
		}
		child.SetParent(parent)
		assert.Equal(t, tt.want, child.LoginShellID, tt.name)
		parent = child
	}

	// the shell counts even if the chain of the ancestors doesn't reach back to it
	for range maxAncestors * 2 {
		child := &PS{Name: "daemon", Exe: "/bin/daemon"}
		child.SetParent(parent)
		parent = child
	}
	assert.NotContains(t, parent.Ancestors(), "backup.sh (3)")
	assert.Equal(t, uint32(3), parent.LoginShellID)

	parent.PID = 9
	parent.SetParent(nil)
	assert.Zero(t, parent.LoginShellID)
	parent.Name, parent.Exe = "ash", "/bin/busybox"
	parent.SetParent(&PS{Name: "flash", Exe: "/bin/flash"})
	assert.Equal(t, uint32(9), parent.LoginShellID)
}

func TestProtectMask(t *testing.T) {
	for mask, protection := range map[string]uint32{
		"": unix.PROT_NONE, "X": unix.PROT_EXEC, "RX": unix.PROT_READ | unix.PROT_EXEC,
		"RWX": unix.PROT_READ | unix.PROT_WRITE | unix.PROT_EXEC,
	} {
		assert.Equal(t, mask, (&Mmap{Protection: protection}).ProtectMask())
	}
}

func TestSetSession(t *testing.T) {
	ps := &PS{PID: 10, PGID: 10, SessionID: 1, TTY: "pts/0"}
	ps.SetSession(11, 1)
	assert.Equal(t, uint32(11), ps.PGID)
	assert.Equal(t, "pts/0", ps.TTY)
	ps.SetSession(10, 10)
	assert.Equal(t, uint32(10), ps.SessionID)
	assert.Empty(t, ps.TTY)
}

func TestStreamType(t *testing.T) {
	for mode, want := range map[uint32]string{
		0:                     "",
		unix.S_IFREG | 0o644:  "file",
		unix.S_IFDIR | 0o755:  "directory",
		unix.S_IFIFO | 0o600:  "pipe",
		unix.S_IFSOCK | 0o777: "socket",
		unix.S_IFCHR | 0o666:  "chardev",
		unix.S_IFBLK | 0o660:  "blockdev",
		0o600:                 "anon_inode",
	} {
		assert.Equal(t, want, StreamInfo{Mode: mode}.Type())
	}
}

func TestMarshalStream(t *testing.T) {
	for want, stream := range map[string]StreamInfo{
		`{"type":"file","mode":"0644","flags":"O_WRONLY|O_APPEND","ino":7,"path":"/var/log/app"}`: {
			Mode: unix.S_IFREG | 0o644, Flags: unix.O_WRONLY | unix.O_APPEND, Ino: 7, Path: "/var/log/app",
		},
		`{"type":"socket","mode":"0777","flags":"O_RDWR","ino":8,"path":"socket:[8]",
			"socket":{"family":"AF_INET","protocol":6,"local":"10.0.0.5:48220","remote":"203.0.113.7:4444"}}`: {
			Mode: unix.S_IFSOCK | 0o777, Flags: unix.O_RDWR, Ino: 8, Path: "socket:[8]", Socket: &SocketInfo{
				Family: unix.AF_INET, Protocol: unix.IPPROTO_TCP,
				Local: netip.MustParseAddrPort("10.0.0.5:48220"), Remote: netip.MustParseAddrPort("203.0.113.7:4444"),
			},
		},
		`{"type":"socket","mode":"0","flags":"O_RDONLY","ino":9,"path":"socket:[9]",
			"socket":{"family":"AF_UNIX","protocol":0,"path":"/run/systemd/journal/stdout"}}`: {
			Mode: unix.S_IFSOCK, Ino: 9, Path: "socket:[9]", Socket: &SocketInfo{Family: unix.AF_UNIX, Path: "/run/systemd/journal/stdout"},
		},
		`{"type":"socket","mode":"0777","flags":"O_RDWR","ino":10,"path":"socket:[10]","socket":{"family":"250","protocol":0}}`: {
			Mode: unix.S_IFSOCK | 0o777, Flags: unix.O_RDWR, Ino: 10, Path: "socket:[10]", Socket: &SocketInfo{Family: 250},
		},
	} {
		b, err := json.Marshal(stream)
		require.NoError(t, err)
		assert.JSONEq(t, want, string(b))
	}
}

func TestThreads(t *testing.T) {
	alice, bob := Thread{Credentials{RealUID: 1000}}, Thread{Credentials{RealUID: 1001}}
	threads := NewThreads(2, 3)
	threads.Add(3, alice)
	assert.Equal(t, 2, threads.Len())
	assert.True(t, threads.Contains(2))
	thread, ok := threads.Get(3)
	assert.True(t, ok)
	assert.Equal(t, alice, thread)

	threads.Remove(2)
	threads.Remove(9)
	assert.Equal(t, 1, threads.Len())
	_, ok = threads.Get(2)
	assert.False(t, ok)
	threads.Update(2, bob)
	assert.False(t, threads.Contains(2), "it has exited")

	for tid := range uint32(maxThreads + 10) {
		threads.Add(tid, alice)
	}
	assert.Equal(t, maxThreads, threads.Len())
	threads.Update(3, bob)
	thread, _ = threads.Get(3)
	assert.Equal(t, bob, thread, "the known ones can still change")
}

func TestThreadCredentials(t *testing.T) {
	alice, bob := Credentials{RealUID: 1000}, Credentials{RealUID: 1001}
	ps := &PS{PID: 1, Credentials: alice}
	assert.Equal(t, alice, ps.ThreadCredentials(2))
	ps.Threads = NewThreads()
	ps.Threads.Add(2, Thread{bob})
	assert.Equal(t, alice, ps.ThreadCredentials(1))
	assert.Equal(t, bob, ps.ThreadCredentials(2))
	assert.Equal(t, alice, ps.ThreadCredentials(3))
}

func TestAssignThreads(t *testing.T) {
	threads := NewThreads(1, 2)
	threads.Assign(NewThreads(3))
	assert.Equal(t, 1, threads.Len())
	assert.True(t, threads.Contains(3))
	threads.Assign(NewThreads())
	threads.Add(4, Thread{})
	assert.Equal(t, 1, threads.Len())
}

func TestNilThreads(t *testing.T) {
	var threads *Threads
	threads.Add(1, Thread{})
	threads.Update(1, Thread{})
	threads.Remove(1)
	assert.False(t, threads.Contains(1))
	assert.Zero(t, threads.Len())
}

func TestThreadsConcurrency(t *testing.T) {
	threads := NewThreads()
	var wg sync.WaitGroup
	for i := range uint32(4) {
		wg.Go(func() {
			for tid := i * 1000; tid < (i+1)*1000; tid++ {
				threads.Add(tid, Thread{})
				threads.Update(tid, Thread{Credentials{RealUID: tid}})
				_ = threads.Len()
				if tid%2 == 0 {
					threads.Remove(tid)
				}
				_ = threads.Contains(tid)
			}
		})
	}
	wg.Wait()
	assert.Equal(t, 2000, threads.Len())
}
