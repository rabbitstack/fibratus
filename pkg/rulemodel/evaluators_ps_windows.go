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
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

// processEvaluator returns the ps.* and ps.parent.* evaluator of the fields that
// only exist on Windows, or nil if the field isn't one of them. The fields every
// platform has are read by sharedProcessEvaluator. A ps.* field and its ps.parent.*
// twin are read by the same evaluator, see processOf.
func processEvaluator(f eval.Field) eval.Evaluator {
	ps := processOf(f)
	switch f.Name {
	case fields.PsComm, fields.PsParentComm:
		return &eval.StringEvaluator{Field: f.Name, Get: fromPS(ps, func(p *pstypes.PS) string { return p.Cmdline })}
	case fields.PsSID, fields.PsParentSID:
		return &eval.StringEvaluator{Field: f.Name, Get: fromPS(ps, func(p *pstypes.PS) string { return p.SID })}
	case fields.PsDomain, fields.PsParentDomain:
		return &eval.StringEvaluator{Field: f.Name, Get: fromPS(ps, func(p *pstypes.PS) string { return p.Domain })}
	case fields.PsSessionID, fields.PsParentSessionID:
		return &eval.Uint32Evaluator{Field: f.Name, Get: fromPS(ps, func(p *pstypes.PS) uint32 { return p.SessionID })}
	case fields.PsIsWOW64Field, fields.PsParentIsWOW64Field:
		return &eval.BoolEvaluator{Field: f.Name, Get: fromPS(ps, func(p *pstypes.PS) bool { return p.IsWOW64 })}
	case fields.PsIsPackagedField, fields.PsParentIsPackagedField:
		return &eval.BoolEvaluator{Field: f.Name, Get: fromPS(ps, func(p *pstypes.PS) bool { return p.IsPackaged })}
	case fields.PsIsProtectedField, fields.PsParentIsProtectedField:
		return &eval.BoolEvaluator{Field: f.Name, Get: fromPS(ps, func(p *pstypes.PS) bool { return p.IsProtected })}
	case fields.PsTokenIntegrityLevel, fields.PsParentTokenIntegrityLevel:
		return &eval.StringEvaluator{Field: f.Name, Get: fromPS(ps, func(p *pstypes.PS) string { return p.TokenIntegrityLevel })}
	case fields.PsTokenElevationType, fields.PsParentTokenElevationType:
		return &eval.StringEvaluator{Field: f.Name, Get: fromPS(ps, func(p *pstypes.PS) string { return p.TokenElevationType })}
	case fields.PsTokenIsElevated, fields.PsParentTokenIsElevated:
		return &eval.BoolEvaluator{Field: f.Name, Get: fromPS(ps, func(p *pstypes.PS) bool { return p.IsTokenElevated })}
	}
	return processCollectionEvaluator(f)
}

// Slots of the memoized process iterators. The key of a result is the process
// it was computed for, so the process and its parent don't share one.
var (
	ancestorsSlot     = new(byte)
	ancestorNamesSlot = new(byte)
	handleNamesSlot   = new(byte)
	handleTypesSlot   = new(byte)
	moduleNamesSlot   = new(byte)
)

// ancestors walks up the process tree once per event, whichever of the
// ancestor fields asks for it.
func ancestors(ctx *eval.EvalCtx, ps *pstypes.PS) []*pstypes.PS {
	return eval.Memoize(ctx, ancestorsSlot, ps, func() []*pstypes.PS {
		ancestors := make([]*pstypes.PS, 0)
		pstypes.Walk(func(proc *pstypes.PS) {
			if proc != nil {
				ancestors = append(ancestors, proc)
			}
		}, ps)
		return ancestors
	})
}

// ancestorNames returns the names of the ancestors in the order of the walk.
func ancestorNames(ctx *eval.EvalCtx, ps *pstypes.PS) []string {
	return eval.Memoize(ctx, ancestorNamesSlot, ps, func() []string {
		names := make([]string, 0)
		for _, a := range ancestors(ctx, ps) {
			names = append(names, a.Name)
		}
		return names
	})
}

func handleNames(ctx *eval.EvalCtx, ps *pstypes.PS) []string {
	return eval.Memoize(ctx, handleNamesSlot, ps, func() []string {
		names := make([]string, len(ps.Handles))
		for i, handle := range ps.Handles {
			names[i] = handle.Name
		}
		return names
	})
}

func handleTypes(ctx *eval.EvalCtx, ps *pstypes.PS) []string {
	return eval.Memoize(ctx, handleTypesSlot, ps, func() []string {
		types := make([]string, len(ps.Handles))
		for i, handle := range ps.Handles {
			types[i] = handle.Type
		}
		return types
	})
}

func moduleNames(ctx *eval.EvalCtx, ps *pstypes.PS) []string {
	return eval.Memoize(ctx, moduleNamesSlot, ps, func() []string {
		n := moduleIterator.Len(ctx)
		mods := make([]string, 0, n)
		for i := 0; i < n; i++ {
			m, _ := moduleIterator.At(ctx, i)
			mods = append(mods, m.Name)
		}
		return mods
	})
}

// processCollectionEvaluator returns the evaluator of the fields that are
// collections of the process state: the ancestors, the handles and the modules.
// They are iterators whose results are computed once per event, since several
// fields, and several rules, read the same one.
func processCollectionEvaluator(f eval.Field) eval.Evaluator {
	name := f.Name
	self := func(e *event.Event) *pstypes.PS { return e.PS }
	switch f.Name {
	// the process of the event and its parent have the same fields for the handles
	case fields.PsHandleNames:
		return psList(f, self, handleNames)
	case fields.PsHandleTypes:
		return psList(f, self, handleTypes)
	case fields.PsModuleNames:
		return psList(f, self, moduleNames)
	case fields.PsParentHandles:
		return psList(f, getParentPs, handleNames)
	case fields.PsParentHandleTypes:
		return psList(f, getParentPs, handleTypes)

	case fields.PsAncestors:
		return &eval.IteratorEvaluator[*pstypes.PS]{Iter: ancestorIterator, Attrs: newProcessAttrs()}
	case fields.PsAncestor:
		// ps.ancestor[n] is the name of the ancestor at the level, and ps.ancestor
		// is the names of all of them
		return &eval.AnyEvaluator{Field: name, Get: func(ctx *eval.EvalCtx) (any, bool) {
			ps := ctx.Evt.PS
			if ps == nil {
				return nil, false
			}
			n := -1
			if f.Arg != "" {
				var err error
				n, err = f.IntArg()
				if err != nil {
					return nil, false
				}
			}
			names := ancestorNames(ctx, ps)
			if n < 0 {
				return names, true
			}
			if n < len(names) {
				return names[n], true
			}
			return "", true
		}}

	case fields.PsModules:
		return &eval.IteratorEvaluator[pstypes.Module]{Iter: moduleIterator, Attrs: newModuleAttrs()}
	case fields.PsThreads:
		return &eval.IteratorEvaluator[pstypes.Thread]{Iter: threadIterator, Attrs: newThreadAttrs()}
	case fields.PsMmaps:
		return &eval.IteratorEvaluator[pstypes.Mmap]{Iter: mmapIterator, Attrs: newMmapAttrs()}

	// the access to a process is reported by the events that open one
	case fields.PsAccessMask:
		return &eval.StringEvaluator{Field: name, Get: optional(func(e *event.Event) (string, bool) {
			if e.Type != event.OpenProcess {
				return "", false
			}
			return param(e, params.DesiredAccess, event.Params.GetStringByName), true
		})}
	case fields.PsAccessMaskNames:
		return &eval.StringSliceEvaluator{Field: name, Get: optional(func(e *event.Event) ([]string, bool) {
			if e.Type != event.OpenProcess {
				return nil, false
			}
			return e.GetFlagsAsSlice(params.DesiredAccess), true
		})}
	case fields.PsAccessStatus:
		return &eval.StringEvaluator{Field: name, Get: optional(func(e *event.Event) (string, bool) {
			if e.Type != event.OpenProcess {
				return "", false
			}
			return e.GetParamAsString(params.NTStatus), true
		})}
	}
	return nil
}

// psList reads a list computed from the state of the process, once per event.
func psList(f eval.Field, ps func(*event.Event) *pstypes.PS, get func(*eval.EvalCtx, *pstypes.PS) []string) eval.Evaluator {
	return &eval.StringSliceEvaluator{Field: f.Name, Get: func(ctx *eval.EvalCtx) ([]string, bool) {
		p := ps(ctx.Evt)
		if p == nil {
			return nil, false
		}
		return get(ctx, p), true
	}}
}
