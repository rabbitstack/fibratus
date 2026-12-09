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

// Package ebpf defines the binary contract between the Linux eBPF programs
// and userspace. It plays the role pkg/sys/etw plays on Windows: it describes
// the raw record, and knows nothing about events or process state.
package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// RecordSnapshot identifies a task iterator record that describes a process
	// which was already running when the instrumentation started. It feeds the
	// process state and is never dispatched as an event.
	RecordSnapshot uint32 = 0
	// RecordThreadExit identifies the termination of a thread whose process
	// stays alive. It only feeds the process state.
	RecordThreadExit uint32 = 254
	// RecordStateCaptured is synthesized in userspace once every snapshot record
	// has been consumed from the ring buffer. The kernel never emits it.
	RecordStateCaptured uint32 = 255
)

const (
	// CommLen is the size of the task command name, TASK_COMM_LEN.
	CommLen = 16
	// FilenameLen is the size of the variable data slots, EVT_FILENAME_LEN.
	FilenameLen = 256
)

// RecordSize is the size in bytes of struct syscall_event.
const RecordSize = 104 + CommLen + 2*FilenameLen

// ErrShortRecord signals a sample too small to hold a record.
var ErrShortRecord = errors.New("short eBPF record")

// EventRecord mirrors struct syscall_event in internal/ebpf/c/common/events.h.
// The generic argument slots are interpreted according to the record type.
type EventRecord struct {
	Type      uint32
	PID       uint32
	TID       uint32
	TGID      uint32
	PPID      uint32
	UID       uint32
	GID       uint32
	SyscallID uint32
	Retval    int64
	Flags     uint64
	Arg0      uint64
	Arg1      uint64
	Arg2      uint64
	Arg3      uint64
	// StartBootTime is the start time of the process (thread group leader),
	// in nanoseconds since boot. Together with the PID it identifies a
	// process instance across PID reuse.
	StartBootTime uint64
	// TimestampNs is the CLOCK_MONOTONIC time at which the record was reserved.
	TimestampNs uint64
	Truncated   uint32
	Pad         uint32
	CommBuf     [CommLen]byte
	// FilenameBuf holds the exec path, or the open/unlink/rename source.
	FilenameBuf [FilenameLen]byte
	// AuxBuf holds the rename destination, or the socket address bytes.
	AuxBuf [FilenameLen]byte
}

// Decode fills the record from a raw ring buffer sample. The sample is copied,
// so the caller is free to reuse it. Decoding doesn't allocate.
func (r *EventRecord) Decode(b []byte) error {
	if len(b) < RecordSize {
		return fmt.Errorf("%w: got %d bytes, want %d", ErrShortRecord, len(b), RecordSize)
	}
	// the programs only run on little-endian x86-64
	le := binary.LittleEndian
	r.Type = le.Uint32(b[0:])
	r.PID = le.Uint32(b[4:])
	r.TID = le.Uint32(b[8:])
	r.TGID = le.Uint32(b[12:])
	r.PPID = le.Uint32(b[16:])
	r.UID = le.Uint32(b[20:])
	r.GID = le.Uint32(b[24:])
	r.SyscallID = le.Uint32(b[28:])
	r.Retval = int64(le.Uint64(b[32:]))
	r.Flags = le.Uint64(b[40:])
	r.Arg0 = le.Uint64(b[48:])
	r.Arg1 = le.Uint64(b[56:])
	r.Arg2 = le.Uint64(b[64:])
	r.Arg3 = le.Uint64(b[72:])
	r.StartBootTime = le.Uint64(b[80:])
	r.TimestampNs = le.Uint64(b[88:])
	r.Truncated = le.Uint32(b[96:])
	r.Pad = le.Uint32(b[100:])
	copy(r.CommBuf[:], b[104:])
	copy(r.FilenameBuf[:], b[104+CommLen:])
	copy(r.AuxBuf[:], b[104+CommLen+FilenameLen:])
	return nil
}

// ProcessID returns the process (thread group) identifier.
func (r *EventRecord) ProcessID() uint32 {
	if r.PID != 0 {
		return r.PID
	}
	return r.TGID
}

// Comm returns the task command name.
func (r *EventRecord) Comm() string { return CString(r.CommBuf[:]) }

// Filename returns the primary path carried by the record.
func (r *EventRecord) Filename() string { return CString(r.FilenameBuf[:]) }

// Aux returns the secondary path carried by the record.
func (r *EventRecord) Aux() string { return CString(r.AuxBuf[:]) }

// CString converts a NUL terminated buffer to a string.
func CString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
