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

package ps

import (
	"fmt"
	"strings"
	"time"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"golang.org/x/sys/unix"
)

// Mapper turns eBPF records and events into the process state types that are
// understood by the snapshotter. It is stateless, except for the clock, and safe
// for concurrent use.
type Mapper struct {
	clock *ebpf.Clock
}

// NewMapper creates a mapper that converts kernel timestamps with the clock.
func NewMapper(clock *ebpf.Clock) *Mapper { return &Mapper{clock: clock} }

// Proc builds the process state from a record that carries the task info. That is
// the case when a process is created, executes a program or is visited by the task
// iterator. The parent is not linked. Nothing in the state aliases the record.
func (m *Mapper) Proc(r *ebpf.EventRecord) (*pstypes.PS, error) {
	if r.Header.TaskInfo == 0 {
		return nil, fmt.Errorf("record type %d of process %d carries no task info", r.Header.Type, r.Header.PID)
	}

	proc := &pstypes.PS{
		PID:             r.Header.PID,
		Ppid:            r.Header.PPID,
		Name:            r.Task.Comm(),
		PGID:            r.Task.PGID,
		SessionID:       r.Task.SID,
		StartBootTime:   r.Task.StartBootTime,
		StartTime:       m.clock.Time(r.Task.StartBootTime),
		CaptureBootTime: r.Header.Timestamp,
		ExecID:          r.Task.ExecID,
		Credentials: pstypes.Credentials{
			RealUID: r.Task.UID, EffectiveUID: r.Task.EUID, SavedUID: r.Task.SUID,
			RealGID: r.Task.GID, EffectiveGID: r.Task.EGID, SavedGID: r.Task.SGID,
		},
	}

	// the order is given by arena__store_task_info in the C source
	cur := event.NewCursor(r, r.Header.TaskInfo)
	proc.Exe = cur.Str()
	proc.Args = cur.Strs()
	proc.Cwd = cur.Str()
	proc.CapEffective = cur.U64()
	proc.ParentStartBootTime = cur.U64()
	proc.TTY = ttyName(cur.Str())
	proc.LoginUID = cur.U32()
	proc.Envs = envs(cur.Strs())
	proc.ExeInode = inode(cur.U64(), cur.U32(), cur.U64(), cur.U64())
	flags := cur.U32()
	proc.IsExeWritable = flags&ebpf.ExeFlagWritable != 0
	proc.IsExeMemfd = flags&ebpf.ExeFlagMemfd != 0
	if err := cur.Err(); err != nil {
		return nil, fmt.Errorf("decoding task info of process %d: %w", r.Header.PID, err)
	}

	proc.Cmdline = strings.Join(proc.Args, " ")
	if r.Header.Type == uint16(event.Execve) {
		proc.ExecTime = m.clock.Time(r.Header.Timestamp)
	}

	return proc, nil
}

// IdentityOf returns the identity of the process that the event is about. The program
// is only part of it if the event came with a process state.
func IdentityOf(e *event.Event) Identity {
	id := Identity{PID: e.PID, StartBootTime: e.Params.GetUint64(params.StartBootTimeIdx)}
	if e.PS != nil {
		id.ExecID = e.PS.ExecID
	}
	return id
}

// CredentialsOf returns the credentials of the thread that generated the event.
func CredentialsOf(e *event.Event) pstypes.Credentials {
	return pstypes.Credentials{
		RealUID:      e.Params.GetUint32(params.UIDIdx),
		EffectiveUID: e.Params.GetUint32(params.EUIDIdx),
		SavedUID:     e.Params.GetUint32(params.SUIDIdx),
		RealGID:      e.Params.GetUint32(params.GIDIdx),
		EffectiveGID: e.Params.GetUint32(params.EGIDIdx),
		SavedGID:     e.Params.GetUint32(params.SGIDIdx),
	}
}

// PartialProc builds the state of a process from what any of its events tells
// about it. The program the process runs is unknown.
func (m *Mapper) PartialProc(e *event.Event) *pstypes.PS {
	start := e.Params.GetUint64(params.StartBootTimeIdx)
	return &pstypes.PS{
		PID:             e.PID,
		Ppid:            e.Params.GetUint32(params.ProcessParentIDIdx),
		Name:            e.Params.Format(params.ProcessNameIdx),
		Credentials:     CredentialsOf(e),
		PGID:            e.Params.GetUint32(params.PGIDIdx),
		SessionID:       e.Params.GetUint32(params.SIDIdx),
		LoginUID:        pstypes.NoLoginUID,
		StartBootTime:   start,
		StartTime:       m.clock.Time(start),
		CaptureBootTime: m.clock.BootTime(e.Timestamp),
	}
}

// Mmap builds the memory mapping from the mmap event of a file.
func (m *Mapper) Mmap(e *event.Event) pstypes.Mmap {
	return pstypes.Mmap{
		BaseAddress: va.Address(e.Params.GetUint64ByName(params.MemBaseAddress)),
		Size:        e.Params.GetUint64ByName(params.MemRegionSize),
		Protection:  e.Params.GetUint32ByName(params.MemProtect),
		Type:        "file",
		File:        e.GetParamAsString(params.FilePath),
	}
}

// ttyName turns the name that the kernel has for a terminal into the path below /dev. The
// pseudoterminals are the only ones that have a directory of their own.
func ttyName(name string) string {
	if n, ok := strings.CutPrefix(name, "pts"); ok {
		return "pts/" + n
	}
	return name
}

// devMinorBits is the number of bits that the minor number takes up in a device number of
// the kernel. The ones that userspace gets to see have another format.
const devMinorBits = 20

// inode describes the file. The times are in nanoseconds since the epoch.
func inode(ino uint64, dev uint32, ctime, mtime uint64) pstypes.Inode {
	if ino == 0 {
		return pstypes.Inode{}
	}
	return pstypes.Inode{
		Ino:   ino,
		Dev:   uint32(unix.Mkdev(dev>>devMinorBits, dev&(1<<devMinorBits-1))),
		Ctime: time.Unix(0, int64(ctime)),
		Mtime: time.Unix(0, int64(mtime)),
	}
}

// envs indexes the environment variables by name. The first definition wins if
// a variable is defined more than once, just like getenv(3) does.
func envs(env []string) map[string]string {
	if len(env) == 0 {
		return nil
	}
	m := make(map[string]string, len(env))
	for _, e := range env {
		k, v, ok := strings.Cut(e, "=")
		if !ok || k == "" {
			continue
		}
		if _, dup := m[k]; !dup {
			m[k] = v
		}
	}
	return m
}
