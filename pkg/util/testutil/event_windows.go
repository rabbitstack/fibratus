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

package testutil

import (
	"hash/fnv"
	"strings"
	"time"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/pe"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/signature"
	"github.com/rabbitstack/fibratus/pkg/util/va"
)

// ts is the default timestamp of the events built by MakeEvent.
var ts = time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

// BaseTime returns the default timestamp of the events built by MakeEvent.
func BaseTime() time.Time { return ts }

// EventOption customizes the event built by MakeEvent.
type EventOption func(*event.Event)

// MakeEvent builds the event of the given type. The event name, category
// and description are derived from the type metadata. By default, the event
// has no params, no process state and the timestamp is BaseTime.
func MakeEvent(t event.Type, opts ...EventOption) *event.Event {
	e := &event.Event{
		Type:      t,
		Timestamp: ts,
		Metadata:  make(event.Metadata),
	}
	for _, opt := range opts {
		opt(e)
	}
	return e
}

// WithPID sets the identifier of the process that generated the event.
func WithPID(pid uint32) EventOption { return func(e *event.Event) { e.PID = pid } }

// WithTID sets the identifier of the thread that generated the event.
func WithTID(tid uint32) EventOption { return func(e *event.Event) { e.Tid = tid } }

// WithSeq sets the event sequence number.
func WithSeq(seq uint64) EventOption { return func(e *event.Event) { e.Seq = seq } }

// WithTimestamp sets the event timestamp.
func WithTimestamp(ts time.Time) EventOption { return func(e *event.Event) { e.Timestamp = ts } }

// WithOffset sets the event timestamp relative to BaseTime.
func WithOffset(d time.Duration) EventOption {
	return func(e *event.Event) { e.Timestamp = ts.Add(d) }
}

// WithParams sets the event parameters. The parameters declared by the event schema are
// stored at their schema position, as the probe does. Others are appended.
func WithParams(params ...event.Param) EventOption {
	return func(e *event.Event) {
		e.Params = event.NewParams(e.Type)
		for _, p := range params {
			if i := e.Params.Index(p.Name()); i >= 0 {
				e.Params.Set(i, p.Value)
				continue
			}
			e.Params.Append(p.Name(), p.Type(), p.Value)
		}
	}
}

// WithMetadata attaches the metadata tag to the event.
func WithMetadata(key event.MetadataKey, value any) EventOption {
	return func(e *event.Event) { e.Metadata[key] = value }
}

// WithPS sets the process state of the event. If the event
// has no pid, it is taken from the process state.
func WithPS(ps *pstypes.PS) EventOption {
	return func(e *event.Event) {
		e.PS = ps
		if e.PID == 0 && ps != nil {
			e.PID = ps.PID
		}
	}
}

// PSOption customizes the process state built by MakePS.
type PSOption func(*pstypes.PS)

// MakePS builds the process state with the given pid and image name.
func MakePS(pid uint32, name string, opts ...PSOption) *pstypes.PS {
	ps := &pstypes.PS{
		PID:       pid,
		Name:      name,
		StartTime: ts,
		Threads:   make(map[uint32]pstypes.Thread),
		Modules:   make([]pstypes.Module, 0),
	}
	for _, opt := range opts {
		opt(ps)
	}
	return ps
}

// PSPpid sets the parent process identifier.
func PSPpid(ppid uint32) PSOption { return func(ps *pstypes.PS) { ps.Ppid = ppid } }

// PSExe sets the full path of the process executable.
func PSExe(exe string) PSOption { return func(ps *pstypes.PS) { ps.Exe = exe } }

// PSCmdline sets the process command line.
func PSCmdline(cmdline string) PSOption { return func(ps *pstypes.PS) { ps.Cmdline = cmdline } }

// PSSID sets the security identifier of the process.
func PSSID(sid string) PSOption { return func(ps *pstypes.PS) { ps.SID = sid } }

// PSParent sets the parent process state.
func PSParent(parent *pstypes.PS) PSOption {
	return func(ps *pstypes.PS) {
		ps.Parent = parent
		if ps.Ppid == 0 && parent != nil {
			ps.Ppid = parent.PID
		}
	}
}

// WithCallstack sets the callstack of the event. The frames are listed as a debugger
// shows them, the frame closest to the syscall first and the thread start frame last.
// The event stores them in the opposite order, so the callstack fields behave as they
// do for the events delivered by the trace session.
func WithCallstack(frames ...callstack.Frame) EventOption {
	return func(e *event.Event) {
		e.Callstack.Init(len(frames))
		for i := len(frames) - 1; i >= 0; i-- {
			e.Callstack.PushFrame(frames[i])
		}
	}
}

// frameBase derives the stable module base address from the module path.
func frameBase(module string) uint64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.ToLower(module)))
	return 0x7ff800000000 + uint64(h.Sum32()&0xFFFF)<<16
}

// UserFrame builds the user space frame of the symbol exported by the module. The
// module is the full path, and the symbol is the bare function name.
func UserFrame(module, symbol string) callstack.Frame {
	base := frameBase(module)
	return callstack.Frame{
		PID:           1,
		Addr:          va.Address(base + 0x1234),
		ModuleAddress: va.Address(base),
		Module:        module,
		Symbol:        symbol,
	}
}

// KernelFrame builds the kernel space frame.
func KernelFrame(module, symbol string) callstack.Frame {
	base := 0xfffff80000000000 + frameBase(module)&0xFFFFFFFFF
	return callstack.Frame{
		PID:           1,
		Addr:          va.Address(base + 0x1234),
		ModuleAddress: va.Address(base),
		Module:        module,
		Symbol:        symbol,
	}
}

// UnbackedFrame builds the user space frame that isn't backed by any module.
func UnbackedFrame() callstack.Frame {
	return callstack.Frame{PID: 1, Addr: va.Address(0x1f0000001234)}
}

// SystemFrames returns the frames the thread start routine contributes. They are
// typically the outermost frames of every callstack.
func SystemFrames() []callstack.Frame {
	return []callstack.Frame{
		UserFrame(`C:\Windows\System32\kernel32.dll`, "BaseThreadInitThunk"),
		UserFrame(`C:\Windows\System32\ntdll.dll`, "RtlUserThreadStart"),
	}
}

// PSIntegrity sets the integrity level of the process token.
func PSIntegrity(level string) PSOption {
	return func(ps *pstypes.PS) { ps.TokenIntegrityLevel = level }
}

// PSSignature marks the process image as signed or trusted. The certificate
// subject is optional.
func PSSignature(exists, trusted bool, subject string) PSOption {
	return func(ps *pstypes.PS) {
		ps.PE = &pe.PE{}
		ps.PE.VerifySignature(func() (bool, bool, *sys.Cert) {
			return exists, trusted, &sys.Cert{Subject: subject}
		})
	}
}

// seedModule derives the identity of the module image and seeds the signature store
// if the module is signed by Microsoft. Otherwise, the module is looked up on the
// disk, which for the made up paths means that it is unsigned.
func seedModule(path string, signed bool) (size uint64, sum uint32) {
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.ToLower(path)))
	sum, size = h.Sum32()|1, 0x10000
	// the store is process wide, so the signed and unsigned variants of the same
	// path must not share the cache entry
	if signed {
		size += 0x1000
		key := signature.MakeKey(path, size, sum, sum)
		signature.GetSignatures().PutSignature(key, signature.TypeEmbedded, signature.LevelWindows)
	}
	return size, sum
}

// ModuleParams builds the parameters of the module load event.
func ModuleParams(path string, signed bool) []event.Param {
	size, sum := seedModule(path, signed)
	return []event.Param{
		event.NewParam(params.ModulePath, params.DOSPath, params.Str(path)),
		event.NewParam(params.ModuleSize, params.Uint64, params.U64(size)),
		event.NewParam(params.ModuleCheckSum, params.Uint32, params.U32(sum)),
		event.NewParam(params.ModuleTimeDateStamp, params.Uint32, params.U32(sum)),
	}
}

// PSFrameModule adds the module that backs the frame to the process state, so the
// signature of the final user module of the callstack can be resolved. The signed
// module is trusted, but carries no certificate.
func PSFrameModule(frame callstack.Frame, signed bool) PSOption {
	return func(ps *pstypes.PS) {
		size, sum := seedModule(frame.Module, signed)
		ps.Modules = append(ps.Modules, pstypes.Module{
			Name:          frame.Module,
			BaseAddress:   frame.ModuleAddress,
			Size:          size,
			Checksum:      sum,
			TimedateStamp: sum,
		})
	}
}
