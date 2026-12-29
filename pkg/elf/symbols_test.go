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

package elf

import (
	"bytes"
	"debug/elf"
	"fmt"
	"math"
	"strings"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/elf/elftest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func readSymbols(b []byte) (*Symbols, error) { return ReadSymbols(bytes.NewReader(b), uint64(len(b))) }

func TestLookup(t *testing.T) {
	syms, err := readSymbols(elftest.Object{Symtab: []elftest.Symbol{
		elftest.Func("last", 0x402800, 0),
		elftest.Func("__connect", 0x402100, 0x20),
		elftest.Func("connect", 0x402100, 0),
		elftest.Func("", 0x402100, 0x20),
		elftest.Func("__libc_connect", 0x402100, 0x20),
		{Name: "memcpy", Type: elf.STT_GNU_IFUNC, Addr: 0x402200, Size: 0x10},
		{Name: "table", Type: elf.STT_OBJECT, Addr: 0x402300, Size: 0x100},
		elftest.Func("imported", 0, 0),
		elftest.Func("first", 0x402010, 0x10),
		elftest.Func("\x1b[31mred", 0x402500, 0x10),
		elftest.Func(strings.Repeat("n", 2*maxNameLen), 0x402600, 0x10),
	}}.Build())
	require.NoError(t, err)

	tests := []struct {
		name     string
		offset   uint64
		function string
		distance uint64
	}{
		{"start of a function", 0x1010, "first", 0},
		{"last byte of a function", 0x101f, "first", 0xf},
		{"behind a function", 0x1020, "", 0},
		{"in front of all functions", 0x1000, "", 0},
		{"several names", 0x1117, "connect", 0x17},
		{"behind a function with several names", 0x1120, "", 0},
		{"function picked by the loader", 0x1208, "memcpy", 8},
		{"data", 0x1300, "", 0},
		{"control characters", 0x1500, "", 0},
		{"long name", 0x1601, strings.Repeat("n", maxNameLen), 1},
		{"function of unknown size", 0x1fff, "last", 0x7ff},
		{"behind the code", 0x2000, "", 0},
		{"in front of the code", 0xfff, "", 0},
		{"largest offset", math.MaxUint64, "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			function, distance := syms.Lookup(tt.offset)
			assert.Equal(t, tt.function, function)
			assert.Equal(t, tt.distance, distance)
		})
	}
}

func TestReadSymbols(t *testing.T) {
	internal := []elftest.Symbol{elftest.Func("internal", 0x402100, 0x10)}
	exported := []elftest.Symbol{elftest.Func("exported", 0x402100, 0x10)}
	// the sections of the object with both tables
	const dynsym, dynstr, symtab, strtab = 1, 2, 3, 4

	tests := []struct {
		name string
		obj  elftest.Object
		want string
	}{
		{"all symbols", elftest.Object{Symtab: internal, Dynsym: exported}, "internal"},
		{"stripped", elftest.Object{Dynsym: exported}, "exported"},
		{"no symbols", elftest.Object{}, ""},
		{"no section headers", elftest.Object{Symtab: internal, Change: func(hdr *elf.Header64, _ []elf.Prog64, _ []elf.Section64) {
			hdr.Shoff, hdr.Shnum = 0, 0
		}}, ""},
		{"no code", elftest.Object{Symtab: internal, Change: func(_ *elf.Header64, progs []elf.Prog64, _ []elf.Section64) {
			progs[1].Flags = uint32(elf.PF_R)
		}}, ""},
		{"table outside of the file", elftest.Object{Symtab: internal, Dynsym: exported, Change: func(_ *elf.Header64, _ []elf.Prog64, s []elf.Section64) {
			s[symtab].Off = 1 << 40
		}}, "exported"},
		{"table with too many symbols", elftest.Object{Symtab: internal, Dynsym: exported, Change: func(_ *elf.Header64, _ []elf.Prog64, s []elf.Section64) {
			s[symtab].Size = math.MaxUint64
		}}, "exported"},
		{"names outside of the file", elftest.Object{Symtab: internal, Dynsym: exported, Change: func(_ *elf.Header64, _ []elf.Prog64, s []elf.Section64) {
			s[strtab].Off = math.MaxUint64
		}}, "exported"},
		{"names larger than the file", elftest.Object{Symtab: internal, Dynsym: exported, Change: func(_ *elf.Header64, _ []elf.Prog64, s []elf.Section64) {
			s[strtab].Size = maxNamesSize
		}}, "exported"},
		{"names in no section", elftest.Object{Symtab: internal, Dynsym: exported, Change: func(_ *elf.Header64, _ []elf.Prog64, s []elf.Section64) {
			s[symtab].Link = math.MaxUint32
		}}, "exported"},
		{"name without an end", elftest.Object{Symtab: internal, Change: func(_ *elf.Header64, _ []elf.Prog64, s []elf.Section64) {
			s[dynstr].Size = 4
		}}, "int"},
		{"name outside of the names", elftest.Object{Symtab: internal, Change: func(_ *elf.Header64, _ []elf.Prog64, s []elf.Section64) {
			s[dynstr].Size = 0
		}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			syms, err := readSymbols(tt.obj.Build())
			require.NoError(t, err)
			name, _ := syms.Lookup(0x1100)
			assert.Equal(t, tt.want, name)
		})
	}
}

func TestReadSymbolsRejectsMalformedFiles(t *testing.T) {
	change := func(f func(hdr *elf.Header64)) []byte {
		return elftest.Object{Change: func(hdr *elf.Header64, _ []elf.Prog64, _ []elf.Section64) { f(hdr) }}.Build()
	}
	tests := []struct {
		name string
		file []byte
	}{
		{"empty", nil},
		{"script", []byte("#!/bin/sh\n" + strings.Repeat("#", 100))},
		{"only the magic", []byte(elf.ELFMAG)},
		{"32-bit file", change(func(hdr *elf.Header64) { hdr.Ident[elf.EI_CLASS] = byte(elf.ELFCLASS32) })},
		{"big-endian file", change(func(hdr *elf.Header64) { hdr.Ident[elf.EI_DATA] = byte(elf.ELFDATA2MSB) })},
		{"another machine", change(func(hdr *elf.Header64) { hdr.Machine = uint16(elf.EM_AARCH64) })},
		{"too many segments", change(func(hdr *elf.Header64) { hdr.Phnum = maxSegments + 1 })},
		{"segments outside of the file", change(func(hdr *elf.Header64) { hdr.Phoff = math.MaxUint64 - 8 })},
		{"too many sections", change(func(hdr *elf.Header64) { hdr.Shnum = math.MaxUint16 })},
		{"sections outside of the file", change(func(hdr *elf.Header64) { hdr.Shoff -= 8; hdr.Shnum = 1000 })},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			syms, err := readSymbols(tt.file)
			require.ErrorIs(t, err, errMalformed)
			assert.Nil(t, syms)
			assert.Zero(t, syms.Size())
		})
	}

	// the file has become shorter in the meantime
	b := elftest.Object{}.Build()
	_, err := ReadSymbols(bytes.NewReader(b[:len(b)-8]), uint64(len(b)))
	require.Error(t, err)
}

// functions returns as many functions as the larger ones of the programs have.
func functions(n int) []elftest.Symbol {
	symbols := make([]elftest.Symbol, n)
	for i := range symbols {
		symbols[i] = elftest.Func(fmt.Sprintf("_ZN4node9inspector8protocol%dfunctionEv", i), elftest.CodeAddress+uint64(i*7919%n), 1)
	}
	return symbols
}

func FuzzReadSymbols(f *testing.F) {
	f.Add(elftest.Object{}.Build(), uint64(0x100))
	f.Add(elftest.Object{Symtab: functions(20), Dynsym: functions(3)}.Build(), uint64(5))
	f.Fuzz(func(t *testing.T, b []byte, offset uint64) {
		syms, err := readSymbols(b)
		if err != nil {
			return
		}
		// what it takes up is limited by the size of the file
		assert.LessOrEqual(t, syms.Size(), 2*len(b))
		for _, seg := range syms.segments {
			syms.Lookup(seg.offset + offset)
		}
		for _, fn := range syms.functions {
			assert.LessOrEqual(t, len(syms.nameAt(fn.name)), maxNameLen)
		}
	})
}

func BenchmarkReadSymbols(b *testing.B) {
	for _, bm := range []struct {
		name      string
		functions int
	}{{"library", 3000}, {"large program", 150_000}} {
		b.Run(bm.name, func(b *testing.B) {
			file := elftest.Object{Symtab: functions(bm.functions)}.Build()
			b.ReportAllocs()
			for b.Loop() {
				if _, err := readSymbols(file); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkLookup(b *testing.B) {
	syms, err := readSymbols(elftest.Object{Symtab: functions(3000)}.Build())
	require.NoError(b, err)
	b.ReportAllocs()
	for b.Loop() {
		if name, _ := syms.Lookup(0x1500); name == "" {
			b.Fatal("no name")
		}
	}
}
