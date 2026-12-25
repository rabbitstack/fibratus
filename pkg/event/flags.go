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

import "strconv"

// Flags is the bitmask of the traits detected on the event.
type Flags uint64

const (
	// DirectSyscall marks the event triggered by a direct syscall.
	DirectSyscall Flags = 1 << iota
	// IndirectSyscall marks the event triggered by an indirect syscall.
	IndirectSyscall
)

// String returns the names of the flags separated by the pipe symbol, or the
// hexadecimal value if the bitmask has unknown bits.
func (f Flags) String() string {
	switch f {
	case 0:
		return ""
	case DirectSyscall:
		return "direct_syscall"
	case IndirectSyscall:
		return "indirect_syscall"
	case DirectSyscall | IndirectSyscall:
		return "direct_syscall|indirect_syscall"
	default:
		return "0x" + strconv.FormatUint(uint64(f), 16)
	}
}
