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

package rulemodel

import (
	"path/filepath"
	"slices"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/pe"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/util/signature"
	"golang.org/x/sys/windows"
)

var procAttrs = eval.Attributes[*pstypes.PS]{
	fields.SIDSegment:                 attr(func(p *pstypes.PS) any { return p.SID }),
	fields.SessionIDSegment:           attr(func(p *pstypes.PS) any { return p.SessionID }),
	fields.DomainSegment:              attr(func(p *pstypes.PS) any { return p.Domain }),
	fields.TokenIntegrityLevelSegment: attr(func(p *pstypes.PS) any { return p.TokenIntegrityLevel }),
	fields.TokenIsElevatedSegment:     attr(func(p *pstypes.PS) any { return p.IsTokenElevated }),
	fields.TokenElevationTypeSegment:  attr(func(p *pstypes.PS) any { return p.TokenElevationType }),
}

// ancestorIterator walks over the ancestors of the process of the event, the
// parent first. The tree is walked once per event.
var ancestorIterator = eval.Iterated(func(ctx *eval.Context) []*pstypes.PS {
	if ctx.Evt.PS == nil {
		return nil
	}
	ancestors := make([]*pstypes.PS, 0, 4)
	pstypes.Walk(func(proc *pstypes.PS) {
		if proc != nil {
			ancestors = append(ancestors, proc)
		}
	}, ctx.Evt.PS)
	return ancestors
})

// moduleIterator walks over the modules loaded by the process of the event.
var moduleIterator = eval.Iterated(func(ctx *eval.Context) []pstypes.Module {
	if ctx.Evt.PS == nil {
		return nil
	}
	return ctx.Evt.PS.Modules
})

// threadIterator walks over the threads of the process of the event. The
// process keeps them in a map, so they are sorted by the identifier, which
// makes the walk, and the rule that stops at the first thread, deterministic.
var threadIterator = eval.Iterated(func(ctx *eval.Context) []pstypes.Thread {
	if ctx.Evt.PS == nil || len(ctx.Evt.PS.Threads) == 0 {
		return nil
	}
	threads := make([]pstypes.Thread, 0, len(ctx.Evt.PS.Threads))
	for _, thread := range ctx.Evt.PS.Threads {
		threads = append(threads, thread)
	}
	slices.SortFunc(threads, func(a, b pstypes.Thread) int {
		switch {
		case a.Tid < b.Tid:
			return -1
		case a.Tid > b.Tid:
			return 1
		}
		return 0
	})
	return threads
})

// frameIterator walks over the frames of the callstack of the event.
var frameIterator = eval.Iterated(func(ctx *eval.Context) []callstack.Frame {
	return ctx.Evt.Callstack
})

func newModuleAttrs() eval.Attributes[pstypes.Module] {
	return eval.Attributes[pstypes.Module]{
		fields.PathSegment:     attr(func(m pstypes.Module) any { return m.Name }),
		fields.NameSegment:     attr(func(m pstypes.Module) any { return filepath.Base(m.Name) }),
		fields.AddressSegment:  attr(func(m pstypes.Module) any { return m.BaseAddress.String() }),
		fields.SizeSegment:     attr(func(m pstypes.Module) any { return m.Size }),
		fields.ChecksumSegment: attr(func(m pstypes.Module) any { return m.Checksum }),
	}
}

func newThreadAttrs() eval.Attributes[pstypes.Thread] {
	return eval.Attributes[pstypes.Thread]{
		fields.TidSegment:              attr(func(t pstypes.Thread) any { return t.Tid }),
		fields.StartAddressSegment:     attr(func(t pstypes.Thread) any { return t.StartAddress.String() }),
		fields.UserStackBaseSegment:    attr(func(t pstypes.Thread) any { return t.UstackBase.String() }),
		fields.UserStackLimitSegment:   attr(func(t pstypes.Thread) any { return t.UstackLimit.String() }),
		fields.KernelStackBaseSegment:  attr(func(t pstypes.Thread) any { return t.KstackBase.String() }),
		fields.KernelStackLimitSegment: attr(func(t pstypes.Thread) any { return t.KstackLimit.String() }),
	}
}

func newSectionAttrs() eval.Attributes[pe.Sec] {
	return eval.Attributes[pe.Sec]{
		fields.NameSegment:    attr(func(s pe.Sec) any { return s.Name }),
		fields.SizeSegment:    attr(func(s pe.Sec) any { return s.Size }),
		fields.EntropySegment: attr(func(s pe.Sec) any { return s.Entropy }),
		fields.MD5Segment:     attr(func(s pe.Sec) any { return s.Md5 }),
	}
}

// procHandle is the handle of the process the attributes of the frames are
// read from. It is open for the duration of the walk over the frames.
type procHandle struct{ h windows.Handle }

func (p *procHandle) Reset() { p.h = 0 }

// frameProcOwner is the owner of the process handle in the iterator cache.
var frameProcOwner byte

func frameProc(ctx *eval.Context) *procHandle {
	return eval.IteratorState(ctx, &frameProcOwner, func() *procHandle { return new(procHandle) })
}

// beginFrames opens the process the attributes of the frames are read from,
// provided the predicate reads one of them, e.g. the allocation size or the
// assembly of the callsite. They are read from the memory of the process, so
// the predicate doesn't hold if the process can't be opened.
func beginFrames(ctx *eval.Context, segments []fields.Segment) (func(), bool) {
	var desiredAccess uint32
loop:
	for _, seg := range segments {
		switch seg {
		case fields.CallsiteLeadingAssemblySegment, fields.CallsiteTrailingAssemblySegment:
			desiredAccess = windows.PROCESS_QUERY_INFORMATION | windows.PROCESS_VM_READ
			break loop
		case fields.AllocationSizeSegment, fields.ProtectionSegment:
			desiredAccess = windows.PROCESS_QUERY_INFORMATION
		}
	}
	if desiredAccess == 0 {
		return nil, true
	}
	var pid uint32
	if !ctx.Evt.Callstack.IsEmpty() {
		pid = ctx.Evt.Callstack.FrameAt(0).PID
	}
	proc, err := windows.OpenProcess(desiredAccess, false, pid)
	if err != nil {
		return nil, false
	}
	h := frameProc(ctx)
	h.h = proc
	return func() {
		windows.Close(proc)
		h.h = 0
	}, true
}

func newFrameAttrs() eval.Attributes[callstack.Frame] {
	return eval.Attributes[callstack.Frame]{
		fields.AddressSegment:    attr(func(f callstack.Frame) any { return f.Addr.String() }),
		fields.OffsetSegment:     attr(func(f callstack.Frame) any { return f.Offset }),
		fields.IsUnbackedSegment: attr(func(f callstack.Frame) any { return f.IsUnbacked() }),
		fields.ModuleSegment:     attr(func(f callstack.Frame) any { return f.Module }),
		fields.SymbolSegment:     attr(func(f callstack.Frame) any { return f.Module + "!" + f.Symbol }),
		fields.AllocationSizeSegment: func(ctx *eval.Context, f callstack.Frame) any {
			return f.AllocationSize(frameProc(ctx).h)
		},
		fields.ProtectionSegment: func(ctx *eval.Context, f callstack.Frame) any {
			return f.Protection(frameProc(ctx).h)
		},
		fields.CallsiteTrailingAssemblySegment: func(ctx *eval.Context, f callstack.Frame) any {
			return f.CallsiteAssembly(frameProc(ctx).h, false)
		},
		fields.CallsiteLeadingAssemblySegment: func(ctx *eval.Context, f callstack.Frame) any {
			return f.CallsiteAssembly(frameProc(ctx).h, true)
		},
		fields.ModuleSignatureExistsSegment:  signatureOf(func(s *signature.Signature) any { return s.Exists() }),
		fields.ModuleSignatureTrustedSegment: signatureOf(func(s *signature.Signature) any { return s.IsTrusted() }),
		fields.ModuleSignatureIssuerSegment: signatureOf(func(s *signature.Signature) any {
			if cert := s.LoadCert(); cert != nil {
				return cert.Issuer
			}
			return nil
		}),
		fields.ModuleSignatureSubjectSegment: signatureOf(func(s *signature.Signature) any {
			if cert := s.LoadCert(); cert != nil {
				return cert.Subject
			}
			return nil
		}),
	}
}

// signatureOf reads the property of the signature of the module of the frame.
// The attribute has no value if the signature isn't known.
func signatureOf(get func(*signature.Signature) any) func(*eval.Context, callstack.Frame) any {
	return func(ctx *eval.Context, f callstack.Frame) any {
		if ctx.Resolvers == nil {
			return nil
		}
		sign := ctx.Resolvers.Signature.Of(ctx, signature.MakeKey(f.Module, 0, 0, 0))
		if sign == nil {
			return nil
		}
		return get(sign)
	}
}
