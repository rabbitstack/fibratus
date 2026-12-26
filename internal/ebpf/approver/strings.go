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
	"slices"
	"strings"
	"unicode/utf8"
)

// Strings is a set of strings, namely the ones that match any of the patterns.
type Strings []Pattern

// Pattern describes strings. An asterisk stands for any number of characters, and a
// question mark for a single one. A backslash takes the special meaning away from the
// next character.
//
// The programs don't know the characters outside of ASCII. If the case is ignored, such
// a character in the pattern matches every one, and in the string, it matches the
// letters that have counterparts outside of ASCII.
type Pattern struct {
	Text string
	Fold bool // whether to ignore the case
}

var quoter = strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`)

// Quote returns the text of the pattern that only matches the string itself.
func Quote(s string) string { return quoter.Replace(s) }

func (s Strings) union(v Values) Values {
	out := slices.Concat(s, v.(Strings))
	slices.SortFunc(out, Pattern.compare)
	return slices.Compact(out)
}

func (s Strings) compare(v Values) int {
	return slices.CompareFunc(s, v.(Strings), Pattern.compare)
}

func (p Pattern) compare(o Pattern) int {
	if p.Fold != o.Fold {
		if p.Fold {
			return 1
		}
		return -1
	}
	return cmp.Compare(p.Text, o.Text)
}

// element is what a pattern accepts in a certain place.
type element struct {
	kind elementKind
	char byte
}

type elementKind uint8

const (
	exact   elementKind = iota // the byte itself
	letter                     // the ASCII letter in either case
	anyChar                    // every character
)

func (e element) accepts(b byte) bool {
	switch e.kind {
	case exact:
		return b == e.char
	case letter:
		return b|0x20 == e.char || b >= utf8.RuneSelf && e.wide()
	default:
		return b != 0
	}
}

// wide tells whether the element accepts characters outside of ASCII. Some of them are the
// counterparts of ASCII letters, such as the Kelvin sign.
func (e element) wide() bool {
	return e.kind == anyChar || e.kind == letter && (e.char == 'i' || e.char == 'k' || e.char == 's')
}

// skips tells whether the bytes that continue the character have to be skipped, given
// that the element has accepted the first one.
func (e element) skips(b byte) bool { return b >= utf8.RuneSelf && e.wide() }

// piece is a part of a pattern between two asterisks.
type piece struct {
	elements []element
	start    bool // it has to be at the start of the string
	end      bool // it has to be at the end of the string
}

// pieces splits the pattern at the asterisks. There are none if it matches everything.
func (p Pattern) pieces() []piece {
	var pieces []piece
	cur := piece{start: true}
	for i := 0; i < len(p.Text); {
		r, size := utf8.DecodeRuneInString(p.Text[i:])
		switch r {
		case '*':
			if len(cur.elements) > 0 {
				pieces = append(pieces, cur)
			}
			cur = piece{}
		case '?':
			cur.elements = append(cur.elements, element{kind: anyChar})
		default:
			if r == '\\' && i+1 < len(p.Text) {
				i++
				r, size = utf8.DecodeRuneInString(p.Text[i:])
			}
			cur.elements = append(cur.elements, p.literal(r, p.Text[i:i+size])...)
		}
		i += size
	}
	if cur.start || len(cur.elements) > 0 {
		cur.end = true
		pieces = append(pieces, cur)
	}
	return pieces
}

// literal returns the elements for a character without a special meaning.
func (p Pattern) literal(r rune, encoded string) []element {
	if p.Fold {
		switch lower := byte(r) | 0x20; {
		case r >= utf8.RuneSelf:
			return []element{{kind: anyChar}}
		case 'a' <= lower && lower <= 'z':
			return []element{{kind: letter, char: lower}}
		}
	}
	elements := make([]element, len(encoded))
	for i := range elements {
		elements[i].char = encoded[i]
	}
	return elements
}

// cut shortens the piece to n elements, so it matches more.
func (p piece) cut(n int) piece {
	switch {
	case len(p.elements) <= n:
	case p.end && !p.start:
		p.elements = p.elements[len(p.elements)-n:]
	default:
		p.elements, p.end = p.elements[:n], false
	}
	return p
}

// key identifies the piece.
func (p piece) key() string {
	b := make([]byte, 0, 2*len(p.elements)+2)
	for _, anchored := range []bool{p.start, p.end} {
		if anchored {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
	}
	for _, e := range p.elements {
		b = append(b, byte(e.kind), e.char)
	}
	return string(b)
}
