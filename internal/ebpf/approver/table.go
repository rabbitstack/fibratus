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

// The dimensions mirror the ones in c/definitions/approvers.h.
const (
	maxEventType  = 512 // only the events named after a syscall can have approvers
	maxAttributes = 16
	maxApprovers  = 64 // bits of a word

	numberTables = 32
	numberRanges = 128

	flagTables = 8

	stringTables  = 16
	stringSlots   = 2 // conditions an approver can put on the same string
	progressWords = 4 // words that keep track of the pieces found in a string
	maxOutputs    = 2048
	maxCells      = 1 << 18

	// StateOutput is set in the states that patterns or pieces of them end in.
	StateOutput = 1 << 31
	// StateCell masks the index of the first cell of a state.
	StateCell = maxCells - 1
)

// Table is what the programs consult. It mirrors struct approver_table in the C source.
type Table struct {
	Filters [maxEventType]Filter
	Numbers [numberTables][numberRanges]NumberRange
	Flags   [flagTables]FlagBits
	Strings [stringTables]Automaton
	Outputs [maxOutputs]Output
	Cells   [maxCells]uint32
}

// IsFiltered reports whether approvers decide on the events of the type.
func (t *Table) IsFiltered(typ uint16) bool {
	return typ < maxEventType && t.Filters[typ].Approvers != 0
}

// Filter tells how the events of a type are checked.
type Filter struct {
	Approvers uint64               // bits of all approvers, zero if the type isn't restricted
	Tables    [maxAttributes]uint8 // table of every attribute, zero if nobody cares
}

// NumberRange holds the approvers that accept the numbers from Start up to the start of
// the next range.
type NumberRange struct {
	Start     int64
	Approvers uint64
}

// FlagBits holds the approvers that accept a bitmask by each value of its four bytes.
type FlagBits [4][256]uint64

// Automaton finds patterns in a string.
type Automaton struct {
	Start     uint32 // initial state
	_         uint32
	Approvers [stringSlots]uint64                     // the ones that have no such condition
	Open      [progressWords]uint64                   // pieces that can be found from the beginning
	Complete  [progressWords]uint64                   // bits that stand for a complete pattern
	Patterns  [progressWords * 64][stringSlots]uint64 // approvers by these bits
	Classes   [256]uint8                              // bytes of the same class lead to the same state
}

// Output is what a state reports.
type Output struct {
	Approvers [stringSlots]uint64   // whose pattern has been found
	End       [stringSlots]uint64   // whose pattern has been found if the string ends here
	Pieces    [progressWords]uint64 // pieces of patterns that have been found
	Tails     [progressWords]uint64 // the ones that have been found if the string ends here
}
