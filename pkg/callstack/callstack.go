/*
 * Copyright 2021-present by Nedim Sabic Sabic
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

package callstack

import (
	"path/filepath"
	"strconv"
	"strings"
)

// FrameProvenance designates the frame provenance
type FrameProvenance uint8

const (
	Kernel FrameProvenance = iota
	System
	User
)

// SummaryMode defines the callstack summary mode
type SummaryMode uint8

const (
	UserSummary SummaryMode = iota
	KernelSummary
)

// unbacked represents the identifier for unbacked regions in stack frames
const unbacked = "unbacked"

// Provenance resolves the frame provenance.
func (f Frame) Provenance() FrameProvenance {
	if f.Addr.InSystemRange() {
		return Kernel
	}

	if f.isSystem() {
		return System
	}

	return User
}

// IsUnbacked returns true if this frame is originated
// from unbacked memory section
func (f Frame) IsUnbacked() bool { return f.Module == unbacked }

// Callstack is a sequence of stack frames
// representing function executions.
type Callstack []Frame

// PushFrame pushes a new from to the call stack.
func (s *Callstack) PushFrame(f Frame) {
	if f.Module == "" {
		f.Module = unbacked
	}
	*s = append(*s, f)
}

// FrameAt returns the stack frame at the specified index. The empty frame
// is returned if the index is out of range.
func (s *Callstack) FrameAt(i int) Frame {
	if i < 0 || i >= len(*s) {
		return Frame{}
	}
	return (*s)[i]
}

// Depth returns the number of frames in the call stack.
func (s *Callstack) Depth() int { return len(*s) }

// IsEmpty returns true if the callstack has no frames.
func (s *Callstack) IsEmpty() bool { return s.Depth() == 0 }

// Summary returns a sequence of non-repeated module names.
func (s Callstack) Summary(mode SummaryMode) string {
	var b strings.Builder
	b.Grow(len(s) * 16) // preallocate the buffer

	var prev string

	for i := range s {
		frame := s[len(s)-i-1]
		switch mode {
		case UserSummary:
			if frame.Addr.InSystemRange() {
				continue
			}
		case KernelSummary:
			if !frame.Addr.InSystemRange() {
				return b.String()
			}
		}

		var n string
		if frame.IsUnbacked() {
			n = unbacked
		} else {
			n = filepath.Base(frame.Module)
		}

		if n == prev {
			continue
		}

		if b.Len() > 0 {
			b.WriteRune('|')
		}
		b.WriteString(n)

		prev = n
	}

	return b.String()
}

func (s Callstack) String() string {
	var b strings.Builder

	for i := range s {
		frame := s[len(s)-i-1]
		b.WriteString("0x")
		b.WriteString(frame.Addr.String())
		b.WriteString(" ")

		if frame.Addr.InSystemRange() && frame.Module == unbacked {
			b.WriteString("?")
		} else {
			b.WriteString(frame.Module)
		}

		b.WriteRune('!')
		if frame.Symbol != "" && frame.Symbol != "?" {
			b.WriteString(frame.Symbol)
		} else {
			b.WriteRune('?')
		}

		if frame.Offset != 0 {
			b.WriteString("+0x")
			b.WriteString(strconv.FormatUint(frame.Offset, 16))
		}
		b.WriteString(frame.Caveat())

		if i != len(s)-1 {
			b.WriteRune('|')
		}
	}
	return b.String()
}

// ContainsUnbacked returns true if there is a frame
// pertaining to the function call initiated from the
// unbacked memory section. This method only checks
// user space frames for such a condition.
func (s Callstack) ContainsUnbacked() bool {
	for _, frame := range s {
		if !frame.Addr.InSystemRange() && frame.IsUnbacked() {
			return true
		}
	}
	return false
}

// ContainsSymbol checks if the supplied symbol name is present in the callstack.
func (s Callstack) ContainsSymbol(sym string) bool {
	for _, frame := range s {
		if frame.Symbol == sym {
			return true
		}
	}
	return false
}

// Addresses returns stack retrun addresses.
func (s Callstack) Addresses() []string {
	addrs := make([]string, len(s))
	for i, frame := range s {
		addrs[i] = frame.Addr.String()
	}
	return addrs
}

// Modules returns all modules comprising the thread stack.
func (s Callstack) Modules() []string {
	mods := make([]string, len(s))
	for i, f := range s {
		mods[i] = f.Module
	}
	return mods
}

// Symbols returns all symbols comprising the call stack.
// Each symbol name is prefixed with the source module.
func (s Callstack) Symbols() []string {
	// the symbols are slices of one string instead of a string per frame
	syms := make([]string, len(s))
	var n int
	for i, f := range s {
		syms[i] = filepath.Base(f.Module)
		n += len(syms[i]) + 1 + len(f.Symbol)
	}
	var b strings.Builder
	b.Grow(n)
	for i, f := range s {
		b.WriteString(syms[i])
		b.WriteByte('!')
		b.WriteString(f.Symbol)
	}
	buf := b.String()
	for i, f := range s {
		n = len(syms[i]) + 1 + len(f.Symbol)
		syms[i], buf = buf[:n], buf[n:]
	}
	return syms
}
