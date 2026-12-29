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

// Package elftest builds ELF files for the tests.
package elftest

import (
	"debug/elf"
	"encoding/binary"
)

// The code is at this offset and address. The file ends before it, because nobody reads it.
const (
	CodeOffset  = 0x1000
	CodeAddress = 0x402000
	CodeSize    = 0x1000
)

// Symbol is an entry of a symbol table.
type Symbol struct {
	Name string
	Type elf.SymType
	Addr uint64
	Size uint64
}

// Func returns the symbol of a function.
func Func(name string, addr, size uint64) Symbol {
	return Symbol{Name: name, Type: elf.STT_FUNC, Addr: addr, Size: size}
}

// Object describes the file to be built.
type Object struct {
	Dynsym, Symtab []Symbol
	// Change is given the headers before they are written.
	Change func(hdr *elf.Header64, progs []elf.Prog64, sections []elf.Section64)
}

// Build returns the contents of the file.
func (o Object) Build() []byte {
	le := binary.LittleEndian
	b := make([]byte, binary.Size(elf.Header64{}))
	progs := []elf.Prog64{
		{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R), Vaddr: 0x400000, Filesz: 0x1000},
		{Type: uint32(elf.PT_LOAD), Flags: uint32(elf.PF_R | elf.PF_X), Off: CodeOffset, Vaddr: CodeAddress, Filesz: CodeSize},
	}
	sections := []elf.Section64{{}}
	add := func(typ elf.SectionType, symbols []Symbol) {
		if symbols == nil {
			return
		}
		table, names := make([]byte, elf.Sym64Size), []byte{0}
		for _, s := range symbols {
			sym := elf.Sym64{Name: uint32(len(names)), Info: elf.ST_INFO(elf.STB_GLOBAL, s.Type), Shndx: 1, Value: s.Addr, Size: s.Size}
			table, _ = binary.Append(table, le, sym)
			names = append(append(names, s.Name...), 0)
		}
		sections = append(sections,
			elf.Section64{Type: uint32(typ), Off: uint64(len(b)), Size: uint64(len(table)), Link: uint32(len(sections) + 1), Entsize: elf.Sym64Size},
			elf.Section64{Type: uint32(elf.SHT_STRTAB), Off: uint64(len(b) + len(table)), Size: uint64(len(names))})
		b = append(append(b, table...), names...)
	}
	add(elf.SHT_DYNSYM, o.Dynsym)
	add(elf.SHT_SYMTAB, o.Symtab)

	hdr := elf.Header64{Machine: uint16(elf.EM_X86_64), Phoff: uint64(len(b)), Phnum: uint16(len(progs)), Shnum: uint16(len(sections))}
	hdr.Shoff = hdr.Phoff + uint64(binary.Size(progs))
	copy(hdr.Ident[:], elf.ELFMAG+"\x02\x01\x01")
	if o.Change != nil {
		o.Change(&hdr, progs, sections)
	}
	b, _ = binary.Append(b, le, progs)
	b, _ = binary.Append(b, le, sections)
	_, _ = binary.Encode(b, le, hdr)
	return b
}
