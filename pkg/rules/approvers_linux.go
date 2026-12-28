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
package rules

import (
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
)

// syscallCaps returns the capabilities of the event that stands for a syscall. The
// return value is an attribute of all of them.
func syscallCaps(names ...fields.Field) EventCaps {
	keys := []eval.Field{field(fields.EvtRetval, "")}
	for _, name := range names {
		keys = append(keys, field(name, ""))
	}
	return unscoped(keys...)
}

// fileCaps returns the capabilities of the event about a file.
func fileCaps(names ...fields.Field) EventCaps {
	return syscallCaps(append(names, fields.FilePath, fields.FilePathStem, fields.FileName, fields.FileExtension)...)
}

// DefaultApproverCaps returns the capabilities of the event source. The eBPF programs
// evaluate the approvers, so the attributes have to match the checks they make. The
// events the process state depends on are never narrowed down. Neither are the ones that
// hardly ever occur, nor munmap, which has nothing that tells one event from another.
func DefaultApproverCaps() ApproverCaps {
	return ApproverCaps{
		Events: map[event.Type]EventCaps{
			event.Openat:   fileCaps(fields.FileFlags),
			event.Unlink:   fileCaps(),
			event.Rmdir:    fileCaps(),
			event.Mkdir:    fileCaps(),
			event.Rename:   fileCaps(fields.FilePathTarget),
			event.Symlink:  fileCaps(fields.FilePathTarget),
			event.Dup:      fileCaps(fields.FileFDTarget, fields.NetFamily),
			event.Mmap:     fileCaps(fields.MemProtection, fields.MemMmapFlags),
			event.Mprotect: fileCaps(fields.MemProtection),
			event.Connect:  syscallCaps(fields.NetFamily, fields.NetDport, fields.NetSport, fields.NetUnixPath),
			event.Accept:   syscallCaps(fields.NetFamily, fields.NetDport, fields.NetSport, fields.NetUnixPath),
			event.Kill:     syscallCaps(fields.PsSignal),
			event.Ptrace:   syscallCaps(fields.PsPtraceRequest),
			event.Prctl:    syscallCaps(fields.PsPrctlOption),
			event.BPF:      syscallCaps(fields.BPFCmd),
		},
	}
}
