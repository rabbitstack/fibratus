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

// Types of the records written by the task iterator. They describe what is
// running rather than what is happening. The types of all other records are the
// event types, which this package has no knowledge of.
const (
	// RecordProcess describes a process.
	RecordProcess uint16 = 2048 + iota
	// RecordThread describes a thread other than the main one.
	RecordThread
)

// Flags that qualify the record.
const (
	// FlagTruncated is set when a parameter hit its size limit.
	FlagTruncated uint16 = 1 << iota
	// FlagUnreadable is set when the memory of a parameter wasn't readable.
	FlagUnreadable
	// FlagUserPath is set when a path is given the way the caller spelled it. In
	// contrast to the paths resolved by the kernel, it may contain dots, repeated
	// slashes and symbolic links.
	FlagUserPath
	// FlagCallstack is set when the record ends with the callstack.
	FlagCallstack
	// FlagCallerGuessed is set when the second frame was found by searching the stack.
	// It is right in most cases, but not in all of them.
	FlagCallerGuessed
)

// Flags of the executable in the task info.
const (
	// ExeFlagWritable is set when the user who runs the program is able to alter the file.
	ExeFlagWritable uint32 = 1 << iota
	// ExeFlagMemfd is set when the file was created by memfd_create.
	ExeFlagMemfd
)

// Flags of the memory that the frames of the callstack are in. The lowest three bits
// are the access rights in the notation of mmap.
const (
	// RegionAnon is set when there is no file, or one that nobody can open.
	RegionAnon uint32 = 1 << (iota + 3)
	// RegionDeleted is set when the file has been removed since.
	RegionDeleted
	// RegionSpecial is set when the kernel has set up the memory, such as the vDSO.
	RegionSpecial
)

// The limits of the callstack, which mirror the ones in the C source.
const (
	MaxFrames  = 64
	MaxRegions = 12
)

const (
	headerSize = 40
	taskSize   = 72
	commLen    = 16

	// ParamsOffset is the position of the first parameter in the record.
	ParamsOffset = headerSize + taskSize

	// maxRecordSize is the largest record the programs are able to assemble.
	maxRecordSize = 32 * 1024
)

// ErrShortRecord signals a buffer too small to hold a record.
var ErrShortRecord = errors.New("short eBPF record")

// Header mirrors struct event_hdr.
type Header struct {
	// Timestamp is the CLOCK_BOOTTIME time of the event in nanoseconds.
	Timestamp uint64
	// Ret is the return value of the syscall, or the wait status for exits. The task
	// iterator puts the PID in here by which the calling process knows the visited one.
	Ret int64
	// PID is the thread group identifier.
	PID uint32
	// TID is the thread identifier.
	TID uint32
	// PPID is the thread group identifier of the current parent. In the record of
	// a new process, it is the one of the process that created it.
	PPID uint32
	// Len is the total size of the record.
	Len uint16
	// TaskInfo is the offset of the task info, or zero if there is none. The task
	// info tells what the process is running.
	TaskInfo uint16
	// Type is the event type or one of the Record constants.
	Type uint16
	// Syscall is the number of the syscall in the x86-64 table, or zero if the
	// event wasn't caused by a syscall. The syscalls that serve the same purpose
	// share an event type, so this is the only way to tell them apart.
	Syscall uint16
	// CPU is the processor that produced the event.
	CPU uint16
	// Flags is the bitmask of the Flag constants.
	Flags uint16
}

// Task mirrors struct task_ctx.
type Task struct {
	// StartBootTime is the start time of the process, not of the thread, in
	// nanoseconds since boot. With the PID it identifies a process instance
	// across PID reuse.
	StartBootTime uint64
	// ExecID counts the programs that the process and its ancestors have executed. It
	// tells which program of the process the event belongs to.
	ExecID uint64
	// CapEffective is the set of effective capabilities.
	CapEffective uint64
	// UID and GID are the real user and group identifiers.
	UID uint32
	GID uint32
	// EUID and EGID are the effective user and group identifiers.
	EUID uint32
	EGID uint32
	// SUID and SGID are the saved user and group identifiers.
	SUID uint32
	SGID uint32
	// PGID is the process group.
	PGID uint32
	// SID is the session.
	SID  uint32
	comm [commLen]byte
}

// Comm returns the name of the task.
func (t *Task) Comm() string {
	n := bytes.IndexByte(t.comm[:], 0)
	if n < 0 {
		n = commLen
	}
	return string(t.comm[:n])
}

// StackRegion mirrors struct stack_region. It describes the memory that frames of the
// callstack are in, and is followed by the path of the file.
type StackRegion struct {
	Start, End uint64
	// Offset is where the region starts in the file.
	Offset uint64
	Ino    uint64
	// Ctime is in nanoseconds since the epoch. It tells apart the files that had the same
	// inode in turn.
	Ctime uint64
	Dev   uint32
	Flags uint32
}

// EventRecord is the raw event produced by the eBPF programs. It consists of
// the header, the task the event is about and the parameters, whose layout
// depends on the type.
//
// The Read methods give access to the parameters. The offsets count from the
// start of the record. A read that goes past the end of the record returns the
// zero value.
type EventRecord struct {
	Header Header
	Task   Task

	buf []byte
}

// Decode reads the record from the ring buffer sample or the task iterator
// output. Decoding doesn't allocate. The parameters alias the buffer, so the
// record is only valid until the buffer is reused.
func (r *EventRecord) Decode(b []byte) error {
	if len(b) < ParamsOffset {
		return fmt.Errorf("%w: got %d bytes, want %d", ErrShortRecord, len(b), ParamsOffset)
	}
	// the programs only run on little-endian x86-64
	le := binary.LittleEndian

	h := &r.Header
	h.Timestamp = le.Uint64(b[0:])
	h.Ret = int64(le.Uint64(b[8:]))
	h.PID = le.Uint32(b[16:])
	h.TID = le.Uint32(b[20:])
	h.PPID = le.Uint32(b[24:])
	h.Len = recordLen(b)
	h.TaskInfo = le.Uint16(b[30:])
	h.Type = le.Uint16(b[32:])
	h.Syscall = le.Uint16(b[34:])
	h.CPU = le.Uint16(b[36:])
	h.Flags = le.Uint16(b[38:])

	if h.Len < ParamsOffset || int(h.Len) > len(b) {
		return fmt.Errorf("%w: got %d bytes, header claims %d", ErrShortRecord, len(b), h.Len)
	}

	t, task := &r.Task, b[headerSize:]
	t.StartBootTime = le.Uint64(task[0:])
	t.ExecID = le.Uint64(task[8:])
	t.CapEffective = le.Uint64(task[16:])
	t.UID = le.Uint32(task[24:])
	t.GID = le.Uint32(task[28:])
	t.EUID = le.Uint32(task[32:])
	t.EGID = le.Uint32(task[36:])
	t.SUID = le.Uint32(task[40:])
	t.SGID = le.Uint32(task[44:])
	t.PGID = le.Uint32(task[48:])
	t.SID = le.Uint32(task[52:])
	copy(t.comm[:], task[56:])

	r.buf = b[:h.Len]

	return nil
}

// recordLen returns the size of the record at the start of the buffer, which
// must hold at least the header.
func recordLen(b []byte) uint16 { return binary.LittleEndian.Uint16(b[28:]) }

// ReadBytes reads a contiguous block of bytes. The returned slice aliases the
// record. Returns nil if the requested range is out of bounds.
func (r *EventRecord) ReadBytes(offset, count uint16) []byte {
	end := int(offset) + int(count)
	if end > len(r.buf) {
		return nil
	}
	return r.buf[offset:end:end]
}

// ReadUint16 reads the uint16 value at the specified offset.
func (r *EventRecord) ReadUint16(offset uint16) uint16 {
	if int(offset)+2 > len(r.buf) {
		return 0
	}
	return binary.LittleEndian.Uint16(r.buf[offset:])
}

// ReadUint32 reads the uint32 value at the specified offset.
func (r *EventRecord) ReadUint32(offset uint16) uint32 {
	if int(offset)+4 > len(r.buf) {
		return 0
	}
	return binary.LittleEndian.Uint32(r.buf[offset:])
}

// ReadUint64 reads the uint64 value at the specified offset.
func (r *EventRecord) ReadUint64(offset uint16) uint64 {
	if int(offset)+8 > len(r.buf) {
		return 0
	}
	return binary.LittleEndian.Uint64(r.buf[offset:])
}

// ReadString reads the string at the specified offset. Returns a copy of the
// string and the offset right after the NUL terminator. If the string is not
// terminated, the remainder of the record is consumed.
func (r *EventRecord) ReadString(offset uint16) (string, uint16) {
	end := uint16(len(r.buf))
	if offset >= end {
		return "", end
	}
	rest := r.buf[offset:]
	n := bytes.IndexByte(rest, 0)
	if n < 0 {
		return string(rest), end
	}
	return string(rest[:n]), offset + uint16(n) + 1
}

// ReadStrings reads a sequence of NUL-terminated strings, such as the program
// arguments, that is preceded by its uint16 size in bytes. Returns the strings,
// which share a single allocation, and the offset right after the sequence. The
// last string lacks the terminator if the programs had to cut the sequence.
func (r *EventRecord) ReadStrings(offset uint16) ([]string, uint16) {
	end := uint16(len(r.buf))
	if int(offset)+2 > len(r.buf) {
		return nil, end
	}
	offset, size := offset+2, r.ReadUint16(offset)
	b := r.ReadBytes(offset, size)
	if b == nil {
		return nil, end
	}
	offset += size
	if len(b) == 0 {
		return nil, offset
	}
	if b[len(b)-1] == 0 {
		b = b[:len(b)-1]
	}
	return strings.Split(string(b), "\x00"), offset
}
