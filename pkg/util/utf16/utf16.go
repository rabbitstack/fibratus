//go:build windows
// +build windows

/*
 * Copyright 2019-2020 by Nedim Sabic Sabic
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

package utf16

import (
	"encoding/binary"
	"unicode/utf8"
	"unsafe"
)

const (
	// 0xd800-0xdc00 encodes the high 10 bits of a pair.
	surr1 = 0xd800
	// 0xdc00-0xe000 encodes the low 10 bits of a pair.
	surr2 = 0xdc00
)

func isHighSurrogate(r rune) bool { return r >= surr1 && r <= 0xdbff }
func isLowSurrogate(r rune) bool  { return r >= surr2 && r <= 0xdfff }

// Decode decodes the UTF16-encoded string to UTF-8 string using fast ASCII path.
// It sizes the string exactly and builds it in a single allocation.
func Decode(p []uint16) string {
	return DecodePrefixed("", p)
}

// DecodePrefixed returns prefix followed by the UTF-8 form of p. It sizes the
// string exactly and builds it in a single allocation, where concatenating
// the prefix with the decoded string would take three.
func DecodePrefixed(prefix string, p []uint16) string {
	if len(p) == 0 {
		return prefix
	}
	n := decodedLen(p)
	b := make([]byte, len(prefix)+n)
	copy(b, prefix)
	if dst := b[len(prefix):]; n == len(p) {
		// all ASCII, the common case for paths and names
		for i, u := range p {
			dst[i] = byte(u)
		}
	} else {
		appendDecoded(dst[:0], p)
	}
	// b is not reachable from anywhere else, so it can't change under the string
	return unsafe.String(unsafe.SliceData(b), len(b))
}

// decodedLen returns the length of the UTF-8 form of p. It mirrors
// appendDecoded, unpaired surrogates included.
func decodedLen(p []uint16) int {
	i := 0
	for i < len(p) && p[i] <= 0x7F {
		i++
	}
	n := i
	for ; i < len(p); i++ {
		r := rune(p[i])
		switch {
		case r <= 0x7F:
			n++
		case isHighSurrogate(r) && i+1 < len(p) && isLowSurrogate(rune(p[i+1])):
			i++
			n += 4
		case r < 0x800:
			n += 2
		default:
			n += 3 // the rest of the BMP, and utf8.RuneError for a lone surrogate
		}
	}
	return n
}

// appendDecoded appends the UTF-8 form of p to s.
func appendDecoded(s []byte, p []uint16) []byte {
	n := len(p)
	for i := 0; i < n; i++ {
		// ascii fast-path (0x0000–0x007F)
		if p[i] <= 0x7F {
			s = append(s, byte(p[i]))
			continue
		}

		r1 := rune(p[i])

		// surrogate pair handling
		if isHighSurrogate(r1) && i+1 < n {
			r2 := rune(p[i+1])
			if isLowSurrogate(r2) {
				i++
				r := 0x10000 + (r1-surr1)<<10 + (r2 - surr2)
				s = utf8.AppendRune(s, r)
				continue
			}
		}

		// non-surrogate BMP code point or malformed surrogate
		if !isLowSurrogate(r1) {
			s = utf8.AppendRune(s, r1)
		} else {
			// lone low surrogate to replacement char
			s = utf8.AppendRune(s, utf8.RuneError)
		}
	}
	return s
}

// BytesToString converts the UTF16-encoded byte buffer to string.
func BytesToString(b []byte, o binary.ByteOrder) string {
	utf := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u := o.Uint16(b[i:])
		if u == 0 {
			break // stop at null terminator
		}
		utf = append(utf, u)
	}
	return Decode(utf)
}
