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
	"maps"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/eval"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

// The collections the foreach function walks over. A collection is an iterator
// over the elements that the evaluated event carries, and the table of the
// attributes of the element, which the segments of the bound variable denote,
// e.g. the path segment of $mod.path. The iterators are shared by all the
// evaluators, since they keep no state: the elements and the position live in
// the context of the event.

// attr is the attribute of the element, as the table of the element lists them.
func attr[T any](get func(T) any) func(*eval.Context, T) any {
	return func(_ *eval.Context, e T) any { return get(e) }
}

// newProcessAttrs returns the attributes of the process, that is the element of
// the ancestors. Besides the ones every platform has, there are the ones that
// only the platform has.
func newProcessAttrs() eval.Attributes[*pstypes.PS] {
	attrs := eval.Attributes[*pstypes.PS]{
		fields.PIDSegment:       attr(func(p *pstypes.PS) any { return p.PID }),
		fields.NameSegment:      attr(func(p *pstypes.PS) any { return p.Name }),
		fields.ExeSegment:       attr(func(p *pstypes.PS) any { return p.Exe }),
		fields.CmdlineSegment:   attr(func(p *pstypes.PS) any { return p.Cmdline }),
		fields.ArgsSegment:      attr(func(p *pstypes.PS) any { return p.Args }),
		fields.CwdSegment:       attr(func(p *pstypes.PS) any { return p.Cwd }),
		fields.UsernameSegment:  attr(func(p *pstypes.PS) any { return p.Username }),
		fields.SessionIDSegment: attr(func(p *pstypes.PS) any { return p.SessionID }),
	}
	maps.Copy(attrs, procAttrs)
	return attrs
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

// newMmapAttrs returns the attributes of the memory mapping.
func newMmapAttrs() eval.Attributes[pstypes.Mmap] {
	return eval.Attributes[pstypes.Mmap]{
		fields.AddressSegment:    attr(func(m pstypes.Mmap) any { return m.BaseAddress.String() }),
		fields.SizeSegment:       attr(func(m pstypes.Mmap) any { return m.Size }),
		fields.ProtectionSegment: attr(func(m pstypes.Mmap) any { return m.ProtectMask() }),
		fields.TypeSegment:       attr(func(m pstypes.Mmap) any { return m.Type }),
		fields.PathSegment:       attr(func(m pstypes.Mmap) any { return m.File }),
	}
}

// mmapIterator walks over the memory mappings of the process.
var mmapIterator = eval.Iterated(func(ctx *eval.Context) []pstypes.Mmap {
	if ctx.Evt.PS == nil {
		return nil
	}
	return ctx.Evt.PS.Mmaps
})

// frameIterator walks over the frames of the callstack of the event.
var frameIterator = eval.Iterated(func(ctx *eval.Context) []callstack.Frame {
	return ctx.Evt.Callstack
})

// newFrameAttrs returns the attributes of the stack frame. Besides the ones every
// platform has, there are the ones that only the platform has.
func newFrameAttrs() eval.Attributes[callstack.Frame] {
	attrs := eval.Attributes[callstack.Frame]{
		fields.AddressSegment:    attr(func(f callstack.Frame) any { return f.Addr.String() }),
		fields.OffsetSegment:     attr(func(f callstack.Frame) any { return f.Offset }),
		fields.IsUnbackedSegment: attr(func(f callstack.Frame) any { return f.IsUnbacked() }),
		fields.ModuleSegment:     attr(func(f callstack.Frame) any { return f.Module }),
		fields.SymbolSegment:     attr(func(f callstack.Frame) any { return f.Module + "!" + f.Symbol }),
	}
	maps.Copy(attrs, frameAttrs)
	return attrs
}
