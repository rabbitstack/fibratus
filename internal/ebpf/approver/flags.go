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

import "slices"

// Flags is a set of bitmasks. It is described byte by byte: a bitmask belongs to the
// set if any of its lowest four bytes has one of the values accepted there.
type Flags [4][4]uint64

// Accept adds all bitmasks that have the value in the byte with the given index.
func (f *Flags) Accept(index int, value uint8) {
	f[index][value/64] |= 1 << (value % 64)
}

func (f Flags) accepts(index int, value uint8) bool {
	return f[index][value/64]>>(value%64)&1 != 0
}

func (f Flags) union(v Values) Values {
	o := v.(Flags)
	for i := range f {
		for j := range f[i] {
			f[i][j] |= o[i][j]
		}
	}
	return f
}

func (f Flags) compare(v Values) int {
	o := v.(Flags)
	return slices.CompareFunc(f[:], o[:], func(a, b [4]uint64) int { return slices.Compare(a[:], b[:]) })
}

func compileFlags(conditions [][]Values) FlagBits {
	var bits FlagBits
	for i, c := range conditions {
		for index := range bits {
			for value := range bits[index] {
				// the programs consider the bits of all four bytes
				if len(c) == 0 || c[0].(Flags).accepts(index, uint8(value)) {
					bits[index][value] |= 1 << i
				}
			}
		}
	}
	return bits
}
