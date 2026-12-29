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

// Package ebpftest builds raw eBPF records for tests, the way the programs do.
package ebpftest

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/stretchr/testify/require"
)

// Strs is a sequence of NUL-terminated strings preceded by its size, such as the
// program arguments.
type Strs []string

// DNSAnswers is a sequence of DNS records preceded by its size.
type DNSAnswers []DNSAnswer

// DNSAnswer is the type and the data of a DNS record.
type DNSAnswer struct {
	Type uint16
	Data string
}

// TaskInfo describes what a process is running.
type TaskInfo struct {
	Exe  string
	Args []string
	Cwd  string
	// ParentStartBootTime is the start time of the process that PPID refers to.
	ParentStartBootTime uint64
	TTY                 string
	LoginUID            uint32
	Envs                []string
	ExeIno              uint64
	ExeDev              uint32
	// ExeCtime and ExeMtime are in nanoseconds since the epoch.
	ExeCtime uint64
	ExeMtime uint64
	// ExeFSType is the type of the file system, and ExeSubtype tells apart the ones that
	// are implemented in user space.
	ExeFSType, ExeSubtype string
	// ExeDevice is what the file system has been mounted from.
	ExeDevice string
	ExeFlags  uint32
	// Container is the inode number of the PID namespace if the process runs in a
	// container.
	Container uint32
	// Streams are the standard input, output and error.
	Streams [3]Stream
}

// The address families whose sockets have an address. This package has to build on all
// platforms, which number them differently.
const (
	afUnix  = 1
	afInet  = 2
	afInet6 = 10
)

// Stream describes what a standard stream is connected to. The mode is zero if the stream
// is closed, and the family is zero unless it is a socket.
type Stream struct {
	Mode             uint16
	Flags            uint32
	Ino              uint64
	Path             string
	Family, Protocol uint16
	UnixPath         string
	Local, Remote    netip.AddrPort
}

// params returns the fields that are encoded.
func (s Stream) params() []any {
	pars := []any{s.Mode}
	if s.Mode == 0 {
		return pars
	}
	pars = append(pars, s.Flags, s.Ino, s.Path, s.Family)
	switch s.Family {
	case 0:
		return pars
	case afUnix:
		return append(pars, s.Protocol, s.UnixPath)
	case afInet, afInet6:
		return append(pars, s.Protocol, s.Local.Addr().AsSlice(), s.Local.Port(), s.Remote.Addr().AsSlice(), s.Remote.Port())
	default:
		return append(pars, s.Protocol)
	}
}

func decodeStream(r *ebpf.EventRecord, off uint16) (Stream, uint16) {
	s := Stream{Mode: r.ReadUint16(off)}
	off += 2
	if s.Mode == 0 {
		return s, off
	}
	s.Flags = r.ReadUint32(off)
	s.Ino = r.ReadUint64(off + 4)
	s.Path, off = r.ReadString(off + 12)
	s.Family = r.ReadUint16(off)
	off += 2
	if s.Family == 0 {
		return s, off
	}
	s.Protocol = r.ReadUint16(off)
	off += 2
	size := map[uint16]uint16{afInet: 4, afInet6: 16}[s.Family]
	switch {
	case s.Family == afUnix:
		s.UnixPath, off = r.ReadString(off)
	case size != 0:
		for _, addr := range []*netip.AddrPort{&s.Local, &s.Remote} {
			ip, _ := netip.AddrFromSlice(r.ReadBytes(off, size))
			*addr = netip.AddrPortFrom(ip, r.ReadUint16(off+size))
			off += size + 2
		}
	}
	return s, off
}

// DecodeTaskInfo reads the task info the record carries. It is the inverse of
// what Encode does.
func DecodeTaskInfo(r *ebpf.EventRecord) TaskInfo {
	var info TaskInfo
	off := r.Header.TaskInfo
	info.Exe, off = r.ReadString(off)
	info.Args, off = r.ReadStrings(off)
	info.Cwd, off = r.ReadString(off)
	info.ParentStartBootTime = r.ReadUint64(off)
	info.TTY, off = r.ReadString(off + 8)
	info.LoginUID = r.ReadUint32(off)
	info.Envs, off = r.ReadStrings(off + 4)
	info.ExeIno = r.ReadUint64(off)
	info.ExeDev = r.ReadUint32(off + 8)
	info.ExeCtime = r.ReadUint64(off + 12)
	info.ExeMtime = r.ReadUint64(off + 20)
	info.ExeFSType, off = r.ReadString(off + 28)
	info.ExeSubtype, off = r.ReadString(off)
	info.ExeDevice, off = r.ReadString(off)
	info.ExeFlags = r.ReadUint32(off)
	info.Container = r.ReadUint32(off + 4)
	off += 8
	for i := range info.Streams {
		info.Streams[i], off = decodeStream(r, off)
	}
	return info
}

// Region is the memory that frames of the callstack are in.
type Region struct {
	ebpf.StackRegion
	Path string
}

// Callstack is the last part of the record.
type Callstack struct {
	Regions []Region
	// Addresses has the innermost frame first.
	Addresses []uint64
}

// RegionOf returns the region of the frame with the given index. It has no path if the
// frame or its region is missing.
func (c Callstack) RegionOf(i int) Region {
	if i < len(c.Addresses) {
		for _, reg := range c.Regions {
			if ip := c.Addresses[i] - 1; ip >= reg.Start && ip < reg.End {
				return reg
			}
		}
	}
	return Region{}
}

// DecodeCallstack reads the callstack at the end of the record. It is the inverse of what
// Encode does.
func DecodeCallstack(r *ebpf.EventRecord) Callstack {
	var cs Callstack
	end := r.Header.Len - 4
	frames, off := r.ReadUint16(end), r.ReadUint16(end+2)
	end -= frames * 8
	for i := range frames {
		cs.Addresses = append(cs.Addresses, r.ReadUint64(end+i*8))
	}
	for off < end {
		reg := Region{StackRegion: ebpf.StackRegion{
			Start: r.ReadUint64(off), End: r.ReadUint64(off + 8), Offset: r.ReadUint64(off + 16), Ino: r.ReadUint64(off + 24),
			Ctime: r.ReadUint64(off + 32), Dev: r.ReadUint32(off + 40), Flags: r.ReadUint32(off + 44),
		}}
		reg.Path, off = r.ReadString(off + 48)
		cs.Regions = append(cs.Regions, reg)
	}
	return cs
}

// Record describes a record to be encoded.
type Record struct {
	Header ebpf.Header
	Task   ebpf.Task
	Comm   string
	// Params are encoded in order. Integers are stored with their natural
	// width, strings are terminated by NUL.
	Params []any
	// TaskInfo follows the parameters, and the header refers to it.
	TaskInfo *TaskInfo
	// Callstack is the last part, and the flags in the header tell that it is there.
	Callstack *Callstack
}

// Encode returns the wire representation. The length and the position of the
// task info are computed.
func (r Record) Encode() []byte {
	le := binary.LittleEndian

	b := le.AppendUint64(nil, r.Header.Timestamp)
	b = le.AppendUint64(b, uint64(r.Header.Ret))
	b = le.AppendUint32(b, r.Header.PID)
	b = le.AppendUint32(b, r.Header.TID)
	b = le.AppendUint32(b, r.Header.PPID)
	b = le.AppendUint32(b, 0) // patched below
	b = le.AppendUint16(b, r.Header.Type)
	b = le.AppendUint16(b, r.Header.Syscall)
	b = le.AppendUint16(b, r.Header.CPU)
	b = le.AppendUint16(b, r.Header.Flags)

	b = le.AppendUint64(b, r.Task.StartBootTime)
	b = le.AppendUint64(b, r.Task.ExecID)
	b = le.AppendUint64(b, r.Task.CapEffective)
	b = le.AppendUint32(b, r.Task.UID)
	b = le.AppendUint32(b, r.Task.GID)
	b = le.AppendUint32(b, r.Task.EUID)
	b = le.AppendUint32(b, r.Task.EGID)
	b = le.AppendUint32(b, r.Task.SUID)
	b = le.AppendUint32(b, r.Task.SGID)
	b = le.AppendUint32(b, r.Task.PGID)
	b = le.AppendUint32(b, r.Task.SID)
	var comm [16]byte
	copy(comm[:15], r.Comm)
	b = append(b, comm[:]...)

	b = appendParams(b, r.Params...)
	if info := r.TaskInfo; info != nil {
		le.PutUint16(b[30:], uint16(len(b)))
		b = appendParams(b, info.Exe, Strs(info.Args), info.Cwd, info.ParentStartBootTime, info.TTY, info.LoginUID,
			Strs(info.Envs), info.ExeIno, info.ExeDev, info.ExeCtime, info.ExeMtime, info.ExeFSType, info.ExeSubtype,
			info.ExeDevice, info.ExeFlags, info.Container)
		for _, s := range info.Streams {
			b = appendParams(b, s.params()...)
		}
	}

	if cs := r.Callstack; cs != nil {
		le.PutUint16(b[38:], r.Header.Flags|ebpf.FlagCallstack)
		start := uint16(len(b))
		for _, reg := range cs.Regions {
			b = appendParams(b, reg.Start, reg.End, reg.Offset, reg.Ino, reg.Ctime, reg.Dev, reg.Flags, reg.Path)
		}
		for _, addr := range cs.Addresses {
			b = le.AppendUint64(b, addr)
		}
		b = appendParams(b, uint16(len(cs.Addresses)), start)
	}

	le.PutUint16(b[28:], uint16(len(b)))
	return b
}

func appendParams(b []byte, pars ...any) []byte {
	le := binary.LittleEndian
	for _, p := range pars {
		switch v := p.(type) {
		case uint16:
			b = le.AppendUint16(b, v)
		case uint32:
			b = le.AppendUint32(b, v)
		case int32:
			b = le.AppendUint32(b, uint32(v))
		case uint64:
			b = le.AppendUint64(b, v)
		case []byte:
			b = append(b, v...)
		case string:
			b = append(append(b, v...), 0)
		case Strs:
			var blob []byte
			for _, s := range v {
				blob = append(append(blob, s...), 0)
			}
			b = append(le.AppendUint16(b, uint16(len(blob))), blob...)
		case DNSAnswers:
			var blob []byte
			for _, a := range v {
				blob = le.AppendUint16(blob, a.Type)
				blob = append(le.AppendUint16(blob, uint16(len(a.Data))), a.Data...)
			}
			b = append(le.AppendUint16(b, uint16(len(blob))), blob...)
		default:
			panic(fmt.Sprintf("unsupported parameter type %T", p))
		}
	}
	return b
}

// Decode encodes the record and decodes it back.
func (r Record) Decode(t testing.TB) *ebpf.EventRecord {
	t.Helper()
	rec := &ebpf.EventRecord{}
	require.NoError(t, rec.Decode(r.Encode()))
	return rec
}
