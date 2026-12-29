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

package event

import (
	"errors"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/util/va"
)

// errMalformedCallstack is reported when the parts of the callstack contradict each other.
var errMalformedCallstack = errors.New("malformed callstack")

// protections are the access rights in mask notation. The index is the lowest three bits
// of the region flags.
var protections = [...]string{"", "R", "W", "RW", "X", "RX", "WX", "RWX"}

// region is the memory that frames are in, and what these frames have in common.
type region struct {
	start, end uint64
	frame      callstack.Frame
}

// decodeCallstack reads the callstack from the end of the record, where the programs put
// the number of the frames and the position of the first region. The record begins with
// the innermost frame, and the callstack ends with it.
func decodeCallstack(r *ebpf.EventRecord, e *Event) error {
	const trailer, addrSize = 4, 8
	if r.Header.Flags&ebpf.FlagCallstack == 0 {
		return nil
	}
	end := r.Header.Len - trailer
	frames, start := r.ReadUint16(end), r.ReadUint16(end+2)
	if frames > ebpf.MaxFrames || start < ebpf.ParamsOffset || int(start) > int(end)-int(frames)*addrSize {
		return errMalformedCallstack
	}
	addrs := end - frames*addrSize

	var regions [ebpf.MaxRegions]region
	n := 0
	for c := (Cursor{r: r, off: start, size: addrs}); c.Remaining() > 0; n++ {
		if n == len(regions) {
			return errMalformedCallstack
		}
		regions[n] = readRegion(&c)
		if err := c.Err(); err != nil {
			return err
		}
	}

	e.Callstack.Init(int(frames))
	for i := int(frames) - 1; i >= 0; i-- {
		addr := r.ReadUint64(addrs + uint16(i)*addrSize)
		if addr == 0 {
			continue // the caller wasn't found
		}
		f := frameAt(addr, regions[:n])
		f.Guessed = i == 1 && r.Header.Flags&ebpf.FlagCallerGuessed != 0
		e.Callstack.PushFrame(f)
	}
	return nil
}

// readRegion reads the description of the memory and the path that follows it.
func readRegion(c *Cursor) region {
	r := region{start: c.U64(), end: c.U64()}
	offset := c.U64()
	file := callstack.FileID{Ino: c.U64(), Ctime: c.U64(), Dev: c.U32()}
	flags, path := c.U32(), c.Str()

	r.frame = callstack.Frame{Symbol: callstack.Unknown, Protection: protections[flags&7]}
	switch {
	case flags&ebpf.RegionAnon != 0:
		// a frame without a module is unbacked
	case flags&ebpf.RegionSpecial != 0:
		r.frame.Module = callstack.VDSO
	case path == "":
		r.frame.Module = callstack.Unknown
	default:
		if flags&ebpf.RegionDeleted != 0 {
			path += " (deleted)"
		}
		r.frame.Module, r.frame.File, r.frame.FileOffset = path, file, offset
	}
	return r
}

// frameAt returns the frame with the return address. The byte in front of it belongs to
// the call, while the address itself can be in the next region.
func frameAt(addr uint64, regions []region) callstack.Frame {
	for i := range regions {
		if r := &regions[i]; addr-1 >= r.start && addr-1 < r.end {
			f := r.frame
			f.Addr = va.Address(addr)
			f.FileOffset += addr - r.start
			return f
		}
	}
	return callstack.Frame{Addr: va.Address(addr), Module: callstack.Unknown, Symbol: callstack.Unknown}
}
