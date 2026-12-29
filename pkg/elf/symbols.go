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

// Package elf reads ELF files that nobody vouches for. The parser of the standard library
// trusts them, and allocates gigabytes for a small file that lies about its sizes.
package elf

import (
	"bytes"
	"cmp"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"slices"
	"sort"
	"unicode"
)

// The limits of what is read from a file. The largest programs that come with symbols,
// such as Node.js, stay below them.
const (
	maxSegments    = 128
	maxSections    = 4096
	maxSymbolsSize = 8 << 20
	maxNamesSize   = 24 << 20
	maxNameLen     = 512
)

var errMalformed = errors.New("malformed ELF file")

// Symbols are the functions of a file.
type Symbols struct {
	segments  []segment
	functions []function // sorted by the address, which is unique
	names     []byte
}

// segment is a part of the file that is code.
type segment struct{ offset, size, addr uint64 }

type function struct {
	addr uint64
	size uint32 // zero if the file doesn't tell
	name uint32 // position in the names
}

// file reads the parts of a file, which may not be where the file claims.
type file struct {
	io.ReaderAt
	size uint64
}

func (f file) read(offset, size, limit uint64) ([]byte, error) {
	if size > limit || offset > f.size || size > f.size-offset {
		return nil, errMalformed
	}
	b := make([]byte, size)
	if n, err := f.ReadAt(b, int64(offset)); n < len(b) {
		return nil, err
	}
	return b, nil
}

// readHeaders reads consecutive headers of the same kind.
func readHeaders[T any](f file, offset uint64, count, limit int) ([]T, error) {
	if count > limit {
		return nil, errMalformed
	}
	headers := make([]T, count)
	size := uint64(binary.Size(headers))
	b, err := f.read(offset, size, size)
	if err != nil {
		return nil, err
	}
	_, err = binary.Decode(b, binary.LittleEndian, headers)
	return headers, err
}

// ReadSymbols reads the functions of an x86-64 file with the given size. If the file has
// been stripped, these are the ones that it exports.
func ReadSymbols(r io.ReaderAt, size uint64) (*Symbols, error) {
	f := file{r, size}
	hdrs, err := readHeaders[elf.Header64](f, 0, 1, 1)
	if err != nil {
		return nil, err
	}
	hdr := &hdrs[0]
	if !bytes.HasPrefix(hdr.Ident[:], []byte(elf.ELFMAG+"\x02\x01")) || elf.Machine(hdr.Machine) != elf.EM_X86_64 {
		return nil, errMalformed
	}
	progs, err := readHeaders[elf.Prog64](f, hdr.Phoff, int(hdr.Phnum), maxSegments)
	if err != nil {
		return nil, err
	}
	sections, err := readHeaders[elf.Section64](f, hdr.Shoff, int(hdr.Shnum), maxSections)
	if err != nil {
		return nil, err
	}

	s := &Symbols{}
	for _, p := range progs {
		if elf.ProgType(p.Type) == elf.PT_LOAD && elf.ProgFlag(p.Flags)&elf.PF_X != 0 {
			s.segments = append(s.segments, segment{offset: p.Off, size: p.Filesz, addr: p.Vaddr})
		}
	}
	// the first table has the symbols of the second one and the internal ones
	for _, typ := range []elf.SectionType{elf.SHT_SYMTAB, elf.SHT_DYNSYM} {
		for _, sh := range sections {
			if elf.SectionType(sh.Type) == typ && s.readFunctions(f, sh, sections) == nil {
				return s, nil
			}
		}
	}
	return s, nil
}

// readFunctions reads the functions in the symbol table and their names.
func (s *Symbols) readFunctions(f file, table elf.Section64, sections []elf.Section64) error {
	if uint64(table.Link) >= uint64(len(sections)) {
		return errMalformed
	}
	b, err := f.read(table.Off, table.Size/elf.Sym64Size*elf.Sym64Size, maxSymbolsSize)
	if err != nil {
		return err
	}
	names := sections[table.Link]
	if s.names, err = f.read(names.Off, names.Size, maxNamesSize); err != nil {
		return err
	}

	le := binary.LittleEndian
	functions := make([]function, 0, len(b)/elf.Sym64Size)
	for sym := range slices.Chunk(b, elf.Sym64Size) {
		name, typ, addr, size := le.Uint32(sym), elf.ST_TYPE(sym[4]), le.Uint64(sym[8:]), le.Uint64(sym[16:])
		// the address of an imported function is zero
		if (typ == elf.STT_FUNC || typ == elf.STT_GNU_IFUNC) && addr != 0 {
			functions = append(functions, function{addr: addr, size: uint32(min(size, math.MaxUint32)), name: name})
		}
	}
	slices.SortFunc(functions, func(a, b function) int { return cmp.Compare(a.addr, b.addr) })

	// a function can have many names, but has to be found in no time
	n := 0
	for _, fn := range functions {
		if n == 0 || functions[n-1].addr != fn.addr {
			functions[n] = fn
			n++
			continue
		}
		prev := &functions[n-1]
		prev.size = max(prev.size, fn.size)
		if s.isPublic(fn.name, prev.name) {
			prev.name = fn.name
		}
	}
	s.functions = slices.Clone(functions[:n])
	return nil
}

// isPublic reports whether the first name of a function is rather the one that programs
// use than the second one. The C library puts something in front of the internal names.
func (s *Symbols) isPublic(pos, other uint32) bool {
	a, b := s.nameAt(pos), s.nameAt(other)
	return len(a) > 0 && (len(b) == 0 || cmp.Or(cmp.Compare(len(a), len(b)), bytes.Compare(a, b)) < 0)
}

func (s *Symbols) nameAt(pos uint32) []byte {
	name := s.names[min(int(pos), len(s.names)):]
	name = name[:min(len(name), maxNameLen)]
	if end := bytes.IndexByte(name, 0); end >= 0 {
		name = name[:end]
	}
	return name
}

// Lookup returns the name of the function that has the byte at the offset in the file,
// and the distance of the byte from the start of the function. The name is empty if the
// file doesn't tell.
func (s *Symbols) Lookup(offset uint64) (name string, distance uint64) {
	i := slices.IndexFunc(s.segments, func(seg segment) bool { return offset-seg.offset < seg.size })
	if i < 0 {
		return "", 0
	}
	addr := offset - s.segments[i].offset + s.segments[i].addr
	n := sort.Search(len(s.functions), func(i int) bool { return s.functions[i].addr > addr })
	if n == 0 {
		return "", 0
	}
	fn := s.functions[n-1]
	if distance = addr - fn.addr; fn.size != 0 && distance >= uint64(fn.size) {
		return "", 0
	}
	b := s.nameAt(fn.name)
	// anything else could mess with the terminals and logs that the name ends up in
	if len(b) == 0 || bytes.ContainsFunc(b, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", 0
	}
	return string(b), distance
}

// Size returns how many bytes the symbols take up.
func (s *Symbols) Size() int {
	if s == nil {
		return 0
	}
	return len(s.names) + len(s.functions)*binary.Size(function{})
}
