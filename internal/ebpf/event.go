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

package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// maxSyscall is the size of the range reserved for syscall numbers. It mirrors
// MAX_SYSCALL in c/definitions/events.h.
const maxSyscall = 512

// Record types that don't stem from a syscall. The type of all other records is
// the native number of the syscall.
const (
	// RecordProcessExit signals the termination of a process.
	RecordProcessExit uint32 = maxSyscall + iota
	// RecordThreadExit signals the termination of a thread whose process stays
	// alive.
	RecordThreadExit
	// RecordFork signals the creation of a process or a thread.
	RecordFork
	// RecordExec signals that a process is running a new image.
	RecordExec
	// RecordProcess describes a process found by the task iterator.
	RecordProcess
	// RecordThread describes a thread found by the task iterator.
	RecordThread

	maxRecord
)

// Flags that qualify the parameters of the record.
const (
	// FlagTruncated is set when a parameter hit its size limit.
	FlagTruncated uint32 = 1 << iota
	// FlagUnreadable is set when the memory of a parameter wasn't readable.
	FlagUnreadable
)

const (
	headerSize = 40
	taskSize   = 56
	commLen    = 16

	// maxRecordSize is the largest record the programs are able to assemble.
	maxRecordSize = 32 * 1024
)

var (
	// ErrShortRecord signals a buffer too small to hold a record.
	ErrShortRecord = errors.New("short eBPF record")
	// ErrShortParams is reported when a read would go past the end of the record.
	ErrShortParams = errors.New("eBPF record parameters too short")
)

// Header mirrors struct event_hdr.
type Header struct {
	// Timestamp is the CLOCK_BOOTTIME time of the event in nanoseconds.
	Timestamp uint64
	// Ret is the syscall return value, or the wait status for exits.
	Ret int64
	// PID is the thread group identifier.
	PID uint32
	// TID is the thread identifier.
	TID uint32
	// Type is the syscall number or one of the Record constants.
	Type uint32
	// CPU is the processor that produced the event.
	CPU uint32
	// Flags is the bitmask of the Flag constants.
	Flags uint32
	// Len is the total size of the record.
	Len uint32
}

// Task mirrors struct task_ctx.
type Task struct {
	// CgroupID is the identifier of the cgroup in the unified hierarchy.
	CgroupID uint64
	// StartBootTime is the start time of the process, not of the thread, in
	// nanoseconds since boot. With the PID it identifies a process instance
	// across PID reuse.
	StartBootTime uint64
	// PPID is the thread group identifier of the current parent.
	PPID uint32
	// UID and GID are the real user and group identifiers.
	UID uint32
	GID uint32
	// EUID and EGID are the effective user and group identifiers.
	EUID uint32
	EGID uint32
	comm [commLen]byte
	// LoginUID is the audit login identifier, or the maximum value if unset.
	LoginUID uint32
}

// Comm returns the name of the task.
func (t *Task) Comm() string {
	n := bytes.IndexByte(t.comm[:], 0)
	if n < 0 {
		n = commLen
	}
	return string(t.comm[:n])
}

// EventRecord is the raw event produced by the eBPF programs. It consists of
// the header, the task that originated the event and the parameters, whose
// layout depends on the record type.
type EventRecord struct {
	Header Header
	Task   Task

	params []byte
}

// Decode reads the record from the ring buffer sample or the task iterator
// output. Decoding doesn't allocate. The parameters alias the buffer, so the
// record is only valid until the buffer is reused.
func (r *EventRecord) Decode(b []byte) error {
	if len(b) < headerSize+taskSize {
		return fmt.Errorf("%w: got %d bytes, want %d", ErrShortRecord, len(b), headerSize+taskSize)
	}
	// the programs only run on little-endian x86-64
	le := binary.LittleEndian

	h := &r.Header
	h.Timestamp = le.Uint64(b[0:])
	h.Ret = int64(le.Uint64(b[8:]))
	h.PID = le.Uint32(b[16:])
	h.TID = le.Uint32(b[20:])
	h.Type = le.Uint32(b[24:])
	h.CPU = le.Uint32(b[28:])
	h.Flags = le.Uint32(b[32:])
	h.Len = uint32(recordLen(b))

	if h.Len < headerSize+taskSize || uint64(h.Len) > uint64(len(b)) {
		return fmt.Errorf("%w: got %d bytes, header claims %d", ErrShortRecord, len(b), h.Len)
	}

	t, task := &r.Task, b[headerSize:]
	t.CgroupID = le.Uint64(task[0:])
	t.StartBootTime = le.Uint64(task[8:])
	t.PPID = le.Uint32(task[16:])
	t.UID = le.Uint32(task[20:])
	t.GID = le.Uint32(task[24:])
	t.EUID = le.Uint32(task[28:])
	t.EGID = le.Uint32(task[32:])
	copy(t.comm[:], task[36:])
	t.LoginUID = le.Uint32(task[52:])

	r.params = b[headerSize+taskSize : h.Len]

	return nil
}

// recordLen returns the size of the record at the start of the buffer, which
// must hold at least the header.
func recordLen(b []byte) int { return int(binary.LittleEndian.Uint32(b[36:])) }

// Params returns a cursor positioned at the first parameter.
func (r *EventRecord) Params() Cursor { return Cursor{b: r.params} }

// Cursor reads the parameters in the order they were written. The first read
// past the end of the record sets a sticky error. From then on all reads return
// zero values, so it is enough to check Err once at the end.
type Cursor struct {
	b   []byte
	err error
}

// Err returns the first error encountered, if any.
func (c *Cursor) Err() error { return c.err }

// next consumes n bytes. It returns nil if there are not enough left.
func (c *Cursor) next(n uint32) []byte {
	if c.err != nil {
		return nil
	}
	if uint64(n) > uint64(len(c.b)) {
		c.err = ErrShortParams
		return nil
	}
	b := c.b[:n]
	c.b = c.b[n:]
	return b
}

// U16 reads an unsigned 16-bit integer.
func (c *Cursor) U16() uint16 {
	if b := c.next(2); b != nil {
		return binary.LittleEndian.Uint16(b)
	}
	return 0
}

// U32 reads an unsigned 32-bit integer.
func (c *Cursor) U32() uint32 {
	if b := c.next(4); b != nil {
		return binary.LittleEndian.Uint32(b)
	}
	return 0
}

// U64 reads an unsigned 64-bit integer.
func (c *Cursor) U64() uint64 {
	if b := c.next(8); b != nil {
		return binary.LittleEndian.Uint64(b)
	}
	return 0
}

// I32 reads a signed 32-bit integer.
func (c *Cursor) I32() int32 { return int32(c.U32()) }

// I64 reads a signed 64-bit integer.
func (c *Cursor) I64() int64 { return int64(c.U64()) }

// Bytes reads n raw bytes, which alias the record.
func (c *Cursor) Bytes(n uint32) []byte { return c.next(n) }

// Str reads a NUL-terminated string. The string is copied.
func (c *Cursor) Str() string {
	if c.err != nil {
		return ""
	}
	n := bytes.IndexByte(c.b, 0)
	if n < 0 {
		c.err = ErrShortParams
		return ""
	}
	s := string(c.b[:n])
	c.b = c.b[n+1:]
	return s
}

// Blob reads a length-prefixed buffer, which aliases the record.
func (c *Cursor) Blob() []byte { return c.next(c.U32()) }

// Strs reads a length-prefixed sequence of NUL-terminated strings, such as the
// program arguments. All strings share a single allocation. The last one may
// lack the terminator if the sequence was truncated.
func (c *Cursor) Strs() []string {
	b := c.Blob()
	if len(b) == 0 {
		return nil
	}
	if b[len(b)-1] == 0 {
		b = b[:len(b)-1]
	}
	return strings.Split(string(b), "\x00")
}

// Image describes what a process is running. It is carried by the RecordFork,
// RecordExec and RecordProcess records.
type Image struct {
	// CapEffective is the effective capability set.
	CapEffective uint64
	// Exe is the path of the executable mapped by the kernel.
	Exe string
	// Cwd is the working directory.
	Cwd string
	// Args contains the program arguments.
	Args []string
	// Envs contains the environment in the key=value form. Forks omit it, as
	// the child inherits the environment.
	Envs []string
}

// Image reads the process image.
func (c *Cursor) Image() Image {
	return Image{
		CapEffective: c.U64(),
		Exe:          c.Str(),
		Cwd:          c.Str(),
		Args:         c.Strs(),
		Envs:         c.Strs(),
	}
}

// Fork describes how a task was created.
type Fork struct {
	// Flags are the clone flags. The lowest byte is the signal sent to the
	// parent on exit.
	Flags uint64
	// SyscallID is the native number of the syscall, or zero if the task was
	// created by the kernel.
	SyscallID uint32
}

// Fork reads the fork parameters. If a process was created, they are followed
// by its image.
func (c *Cursor) Fork() Fork { return Fork{Flags: c.U64(), SyscallID: c.U32()} }
