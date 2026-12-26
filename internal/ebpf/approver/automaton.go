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

package approver

import (
	"cmp"
	"encoding/binary"
	"math"
	"slices"
	"unicode/utf8"
)

// The programs look for all patterns in a single pass over the string. A deterministic
// automaton finds the pieces between the asterisks. It can't find the whole patterns,
// because a state for every combination of pieces that have been seen would take far too
// much space. The programs keep track of the pieces instead, with a bit for each.

// maxPieceLen is the number of elements of a piece that are considered at most. No file
// name is longer.
const maxPieceLen = 255

// uncleanPaths match the paths userspace is going to clean. The rules get to see the
// result, so the programs can't tell whether they match. The kernel never yields such a
// path. It is the spelling of a caller whose syscall failed. The root directory is the
// only clean path that ends in a slash.
var uncleanPaths = []Pattern{
	{Text: "*//*"}, {Text: "*/./*"}, {Text: "*/../*"},
	{Text: "*?/"}, {Text: "*/."}, {Text: "*/.."}, {Text: "./*"},
}

// slotBits holds bits of approvers for each condition they can put on a string.
type slotBits [stringSlots]uint64

// stringTable collects what the approvers demand of a string.
type stringTable struct {
	index    *uint8   // where the index of the automaton belongs
	exempt   slotBits // of the approvers without such a condition
	patterns map[Pattern]*slotBits
}

func newStringTable(index *uint8, attr Attribute, conditions [][]Values) *stringTable {
	s := &stringTable{index: index, patterns: make(map[Pattern]*slotBits)}
	for i, c := range conditions {
		for slot := range stringSlots {
			if slot >= len(c) {
				s.exempt[slot] |= 1 << i
				continue
			}
			patterns := c[slot].(Strings)
			if attr != NetUnixPath {
				patterns = slices.Concat(patterns, uncleanPaths)
			}
			for _, p := range patterns {
				if s.patterns[p] == nil {
					s.patterns[p] = new(slotBits)
				}
				s.patterns[p][slot] |= 1 << i
			}
		}
	}
	return s
}

func (s *stringTable) size() int {
	n := 0
	for p := range s.patterns {
		n += len(p.Text)
	}
	return n
}

// addAutomata builds the automata, the small ones first. The patterns are cut until the
// automaton fits into the space that is left.
func (c *compiler) addAutomata() {
	slices.SortStableFunc(c.strings, func(a, b *stringTable) int { return cmp.Compare(a.size(), b.size()) })
	cells, outputs := c.table.Cells[:], c.table.Outputs[:]
	for i, s := range c.strings[:min(len(c.strings), stringTables-1)] {
		for n := maxPieceLen; n > 0; n /= 2 {
			m := newMachine(s, n)
			if !m.build(len(cells), len(outputs)) {
				continue
			}
			cellBase, outputBase := maxCells-len(cells), maxOutputs-len(outputs)
			m.relocate(uint32(cellBase), uint32(outputBase))
			cells = cells[copy(cells, m.cells):]
			outputs = outputs[copy(outputs, m.outputs):]
			c.table.Strings[i+1] = m.automaton
			*s.index = uint8(i + 1)
			break
		}
	}
}

// machine is an automaton under construction.
type machine struct {
	automaton Automaton
	pieces    []piece
	indexes   map[string]int     // of the pieces by content
	reports   []Output           // what each piece reports once it is found
	progress  [progressWords]int // number of bits in use

	stride  int      // cells of a state, namely the index of its output and its successors
	cells   []uint32 // of all states
	outputs []Output
}

// newMachine prepares the search for the patterns, whose pieces are cut to the given
// number of elements.
func newMachine(s *stringTable, maxLen int) *machine {
	m := &machine{indexes: make(map[string]int, len(s.patterns))}
	m.automaton.Approvers = s.exempt
	patterns := make([]Pattern, 0, len(s.patterns))
	for p := range s.patterns {
		patterns = append(patterns, p)
	}
	slices.SortFunc(patterns, Pattern.compare)
	for _, p := range patterns {
		m.addPattern(p, *s.patterns[p], maxLen)
	}
	return m
}

func (m *machine) addPattern(p Pattern, approvers slotBits, maxLen int) {
	pieces := p.pieces()
	if len(pieces) == 0 {
		for i := range approvers {
			m.automaton.Approvers[i] |= approvers[i]
		}
		return
	}
	for i := range pieces {
		pieces[i] = pieces[i].cut(maxLen)
	}
	first, ok := 0, true
	if len(pieces) > 1 {
		first, ok = m.reserve(len(pieces) + 1)
	}
	if !ok {
		// make do with the piece that says the most
		pieces = []piece{slices.MaxFunc(pieces, func(a, b piece) int { return len(a.elements) - len(b.elements) })}
	}
	if len(pieces) == 1 {
		report := m.addPiece(pieces[0])
		bits := &report.Approvers
		if pieces[0].end {
			bits = &report.End
		}
		for i := range approvers {
			bits[i] |= approvers[i]
		}
		return
	}

	// A piece only counts if its bit is open, and then it opens the next one. The bit
	// behind the last piece tells that the pattern is complete.
	word, bit := first/64, uint64(1)<<(first%64)
	m.automaton.Open[word] |= bit
	for _, p := range pieces {
		report := m.addPiece(p)
		if p.end {
			report.Tails[word] |= bit
		} else {
			report.Pieces[word] |= bit
		}
		bit <<= 1
	}
	m.automaton.Complete[word] |= bit
	m.automaton.Patterns[first+len(pieces)] = approvers
}

// reserve returns the first of n consecutive progress bits in the same word.
func (m *machine) reserve(n int) (int, bool) {
	for word, used := range m.progress {
		if used+n <= 64 {
			m.progress[word] += n
			return word*64 + used, true
		}
	}
	return 0, false
}

// addPiece returns what the piece reports. The patterns share the pieces they have in
// common.
func (m *machine) addPiece(p piece) *Output {
	key := p.key()
	i, ok := m.indexes[key]
	if !ok {
		i = len(m.pieces)
		m.indexes[key] = i
		m.pieces = append(m.pieces, p)
		m.reports = append(m.reports, Output{})
	}
	return &m.reports[i]
}

// position tells how much of a piece has been found. The lowest bit is set as long as the
// remaining bytes of a character are skipped.
type position uint32

func newPosition(piece, elements int, skips bool) position {
	p := position(piece<<16 | elements<<1)
	if skips {
		p |= 1
	}
	return p
}

func (p position) piece() int    { return int(p >> 16) }
func (p position) elements() int { return int(p&math.MaxUint16) >> 1 }
func (p position) skips() bool   { return p&1 != 0 }

// build creates the states. A state is the set of the pieces that may be underway. Those
// that aren't bound to the start of the string can begin anywhere, which goes without
// saying. It returns false if there are more cells or outputs than allowed.
func (m *machine) build(maxCells, maxOutputs int) bool {
	if len(m.pieces) > math.MaxUint16 {
		return false // a position can't refer to them
	}
	classes := m.classify()
	m.stride = len(classes) + 1

	// the pieces that begin with a byte of the class
	begun := make([][]position, len(classes))
	for i, p := range m.pieces {
		if p.start {
			continue
		}
		for class, b := range classes {
			if p.elements[0].accepts(b) {
				begun[class] = append(begun[class], newPosition(i, 1, p.elements[0].skips(b)))
			}
		}
	}

	var (
		sets    [][]position
		states  = make(map[string]uint32)
		outputs = make(map[Output]uint32)
		key     []byte
	)
	// state returns the state with the given set, creating it if necessary
	state := func(set []position) (uint32, bool) {
		key = key[:0]
		for _, p := range set {
			key = binary.LittleEndian.AppendUint32(key, uint32(p))
		}
		if s, ok := states[string(key)]; ok {
			return s, true
		}

		var out Output
		for _, p := range set {
			if p.elements() == len(m.pieces[p.piece()].elements) {
				out.merge(&m.reports[p.piece()])
			}
		}
		index, ok := outputs[out]
		if !ok {
			index = uint32(len(m.outputs))
			outputs[out] = index
			m.outputs = append(m.outputs, out)
		}

		s := uint32(len(m.cells))
		m.cells = append(m.cells, make([]uint32, m.stride)...)
		m.cells[s] = index
		if out != (Output{}) {
			s |= StateOutput
		}
		states[string(key)] = s
		sets = append(sets, slices.Clone(set))
		return s, len(m.cells) <= maxCells && len(m.outputs) <= maxOutputs
	}

	var set []position
	for i, p := range m.pieces {
		if p.start {
			set = append(set, newPosition(i, 0, false))
		}
	}
	ok := false
	if m.automaton.Start, ok = state(set); !ok {
		return false
	}
	for n := 0; n < len(sets); n++ {
		for class, b := range classes {
			set = append(set[:0], begun[class]...)
			for _, p := range sets[n] {
				if p.skips() && !utf8.RuneStart(b) {
					set = append(set, p)
				}
				elements := m.pieces[p.piece()].elements
				if i := p.elements(); i < len(elements) && elements[i].accepts(b) {
					set = append(set, newPosition(p.piece(), i+1, elements[i].skips(b)))
				}
			}
			slices.Sort(set)
			next, ok := state(slices.Compact(set))
			if !ok {
				return false
			}
			m.cells[n*m.stride+class+1] = next
		}
	}
	return true
}

// relocate moves the automaton to its place in the tables.
func (m *machine) relocate(cells, outputs uint32) {
	m.automaton.Start += cells
	for i := range m.cells {
		if i%m.stride == 0 {
			m.cells[i] += outputs
		} else {
			m.cells[i] += cells
		}
	}
}

// classify puts the bytes that make no difference into the same class, and returns a byte
// of each class. The classes count from one. The byte that ends the string has none.
func (m *machine) classify() []byte {
	elements := make(map[element]struct{})
	for _, p := range m.pieces {
		for _, e := range p.elements {
			elements[e] = struct{}{}
		}
	}

	// characters outside of ASCII have bytes that begin and bytes that continue them
	var classes [256]int
	for b := utf8.RuneSelf; b < len(classes); b++ {
		if utf8.RuneStart(byte(b)) {
			classes[b] = 1
		} else {
			classes[b] = 2
		}
	}
	n := 3
	for e := range elements {
		split := make(map[int]int)
		for b, class := range classes {
			if !e.accepts(byte(b)) {
				continue
			}
			if _, ok := split[class]; !ok {
				split[class] = n
				n++
			}
			classes[b] = split[class]
		}
	}

	var representatives []byte
	renumbered := make(map[int]uint8)
	for b := 1; b < len(classes); b++ {
		class, ok := renumbered[classes[b]]
		if !ok {
			representatives = append(representatives, byte(b))
			class = uint8(len(representatives))
			renumbered[classes[b]] = class
		}
		m.automaton.Classes[b] = class
	}
	return representatives
}

func (o *Output) merge(other *Output) {
	for i := range o.Approvers {
		o.Approvers[i] |= other.Approvers[i]
		o.End[i] |= other.End[i]
	}
	for i := range o.Pieces {
		o.Pieces[i] |= other.Pieces[i]
		o.Tails[i] |= other.Tails[i]
	}
}
