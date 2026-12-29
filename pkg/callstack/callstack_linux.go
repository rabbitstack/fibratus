//go:build linux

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

package callstack

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/util/va"
)

// Unknown stands for the module or the symbol of a frame that couldn't be found out. An
// unknown module must not pass for unbacked, or else whoever provokes it sets off the rules.
const Unknown = "?"

// VDSO is the module of the code that the kernel puts into every process.
const VDSO = "[vdso]"

// FileID identifies a file regardless of the path under which a process sees it.
type FileID struct {
	Ino uint64
	// Ctime is in nanoseconds since the epoch. It tells apart the files that had the same
	// inode in turn.
	Ctime uint64
	Dev   uint32
}

// Frame describes a single stack frame.
type Frame struct {
	Addr       va.Address // return address
	Offset     uint64     // symbol offset
	Symbol     string     // symbol name
	Module     string     // path of the file the code is from
	Protection string     // access rights of the memory, such as RX

	File       FileID
	FileOffset uint64 // where the return address is in the file

	// Guessed is set if the frame was found by searching the stack, so it may be wrong.
	Guessed bool
}

// Caveat returns what the text has to tell about a frame that may be wrong.
func (f *Frame) Caveat() string {
	if f.Guessed {
		return " (guessed)"
	}
	return ""
}

// The names of the C library and the loader, which are the same file in some distributions,
// and the directories they are in. Anybody can use the names elsewhere.
var (
	systemModules = []string{"libc.so", "libc-2.", "libpthread", "ld-"}
	systemDirs    = []string{"/lib", "/usr/lib", "/nix/store/", "/gnu/store/", "/snap/"}
)

// isSystem reports whether the frame is in one of the modules that most syscalls pass
// through.
func (f *Frame) isSystem() bool {
	if f.Module == VDSO {
		return true
	}
	dir, name := filepath.Split(f.Module)
	return slices.ContainsFunc(systemModules, func(prefix string) bool { return strings.HasPrefix(name, prefix) }) &&
		slices.ContainsFunc(systemDirs, func(prefix string) bool { return strings.HasPrefix(dir, prefix) })
}

// FinalUserFrame returns the innermost frame outside of the system modules. This is the
// code that asked for the syscall. It returns nil if that is unknown.
func (s *Callstack) FinalUserFrame() *Frame {
	for i := s.Depth() - 1; i >= 0; i-- {
		f := &(*s)[i]
		if f.Module == Unknown {
			return nil
		}
		if !f.isSystem() {
			return f
		}
	}
	return nil
}

// Protections returns the access rights of the memory of every frame.
func (s Callstack) Protections() []string {
	prots := make([]string, len(s))
	for i, f := range s {
		prots[i] = f.Protection
	}
	return prots
}
