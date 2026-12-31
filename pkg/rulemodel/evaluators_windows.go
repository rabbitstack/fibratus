/*
 * Copyright 2021-2026 by Nedim Sabic Sabic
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
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/fs"
	"github.com/rabbitstack/fibratus/pkg/network"
	"github.com/rabbitstack/fibratus/pkg/pe"
	psnap "github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/signature"
)

// Positions of the parameters in the event schemas, so the hot evaluators skip the
// name scan. The positions must match the descriptors in the params package.
const (
	createFileOperationIdx = 4
	createFileAttrsIdx     = 6
	createFileShareIdx     = 7
	createFilePathIdx      = 8
	createFileStatusIdx    = 9

	moduleBaseIdx        = 0
	moduleSigLevelIdx    = 5
	moduleSigTypeIdx     = 6
	moduleDefBaseIdx     = 8
	modulePathIdx        = 13
	moduleCertIssuerIdx  = 15
	moduleCertSubjectIdx = 16
	moduleCertSerialIdx  = 17

	regStatusIdx        = 1
	regKCBIdx           = 3
	regPathIdx          = 4
	regSetValuePathIdx  = 5
	regSetValueValueIdx = 4
	regSetValueDataIdx  = 7
)

// finalFrames are the final user and kernel frames of the callstack.
type finalFrames struct {
	user, kernel *callstack.Frame
}

// finalFramesResolver finds the final frames of the callstack of the event, so
// they are found once for all the fields that describe them.
var finalFramesResolver = eval.NewResolver("callstack.final_frames", func(e *event.Event) finalFrames {
	return finalFrames{user: e.Callstack.FinalUserFrame(), kernel: e.Callstack.FinalKernelFrame()}
})

func callstackOf(ctx *eval.Context) finalFrames { return finalFramesResolver.Of(ctx, ctx.Evt) }

// callstackModulesResolver and callstackSymbolsResolver build the modules and
// the symbols of the callstack once per event. Many rules of the same bucket
// read them, and each build walks every frame.
var (
	callstackModulesResolver = eval.NewResolver("callstack.modules", func(e *event.Event) []string {
		return e.Callstack.Modules()
	})
	callstackSymbolsResolver = eval.NewResolver("callstack.symbols", func(e *event.Event) []string {
		return e.Callstack.Symbols()
	})
)

// finalUserSignature resolves the signature of the module that backs the final
// user frame. It returns nil if there is no frame, no module or no signature,
// and when the process state is missing.
func finalUserSignature(ctx *eval.Context) *signature.Signature {
	frame := callstackOf(ctx).user
	if frame == nil || frame.ModuleAddress.IsZero() || ctx.Evt.PS == nil || ctx.Resolvers == nil {
		return nil
	}
	mod := ctx.Evt.PS.FindModuleByVa(frame.Addr)
	if mod == nil {
		return nil
	}
	return ctx.Resolvers.Signature.Of(ctx, signature.MakeKey(mod.Name, mod.Size, mod.Checksum, mod.TimedateStamp))
}

// framePID returns the process that owns the callstack frames.
func framePID(e *event.Event) uint32 {
	if !e.Callstack.IsEmpty() && e.Callstack.FrameAt(0).PID != 0 {
		return e.Callstack.FrameAt(0).PID
	}
	return e.PID
}

// moduleSignature resolves the signature of the module that is being loaded.
// The certificate details are stored in the event parameters, if they are known.
// The signature is resolved once per event, no matter how many fields or rules
// ask for it.
func moduleSignature(ctx *eval.Context) *signature.Signature {
	if ctx.Resolvers == nil {
		return nil
	}
	sign := ctx.Resolvers.Signature.Of(ctx, ctx.Evt.SignatureKey())
	if sign != nil {
		setModuleCert(ctx.Evt, sign.Cert())
	}
	return sign
}

// loadModuleCert makes sure the certificate details of the module that is being
// loaded are in the event parameters, since the certificate fields are read from
// them.
func loadModuleCert(ctx *eval.Context) {
	if sign := moduleSignature(ctx); sign != nil {
		setModuleCert(ctx.Evt, sign.LoadCert())
	}
}

func setModuleCert(e *event.Event, cert *sys.Cert) {
	if cert == nil || e.Params.Contains(params.ModuleCertIssuer) {
		return
	}
	e.SetParam(params.ModuleCertIssuer, params.Str(cert.Issuer))
	e.SetParam(params.ModuleCertSubject, params.Str(cert.Subject))
	e.SetParam(params.ModuleCertSerial, params.Str(cert.SerialNumber))
	e.SetParam(params.ModuleCertNotAfter, params.Timestamp(cert.NotAfter))
	e.SetParam(params.ModuleCertNotBefore, params.Timestamp(cert.NotBefore))
}

// processPE returns the PE metadata of the process that generated the event.
// The metadata is loaded lazily with the parts the expressions of the model read.
// The PE enrichment may have parsed fewer of them. The parse happens through
// the PE resolver, outside the critical section since it is slow, once per
// event for all the fields that read the PE. The process state is shared by all
// the events of the process, and other goroutines may populate the metadata, so
// the state is only read and written while holding the process lock.
func processPE(ctx *eval.Context) *pe.PE {
	ps := ctx.Evt.PS
	if ps == nil {
		return nil
	}
	ps.RLock()
	p, exe := ps.PE, ps.Exe
	ps.RUnlock()
	if exe == "" || ctx.Resolvers == nil {
		return p
	}
	parts := pe.Parts(ctx.Resolvers.PEParts.Load())
	if p != nil {
		if !p.Lacks(parts) {
			return p
		}
		parts |= p.Parts()
	}
	res := ctx.Resolvers.PE.Of(ctx, eval.PEKey{PID: ps.PID, Path: exe, Parts: parts})
	if res.Err != nil || res.PE == nil {
		return p
	}
	ps.Lock()
	defer ps.Unlock()
	// someone else may have set the PE metadata in the meantime
	if ps.PE == nil || ps.PE.Lacks(parts) {
		ps.PE = res.PE
	}
	return ps.PE
}

// peOf returns the PE the field is read from. The fields that tell about the
// signature need it verified, which looks the signature up through its resolver.
func peOf(ctx *eval.Context, f fields.Field) *pe.PE {
	e := ctx.Evt
	// ignore System process
	if e.PID == psnap.SystemPID {
		return nil
	}
	p := processPE(ctx)
	if p == nil {
		return nil
	}
	if f.IsPeSignature() && !p.IsSignatureVerified() {
		if ctx.Resolvers == nil {
			return nil
		}
		// the signature key of the module event belongs to the module.
		e.PS.RLock()
		exe := e.PS.Exe
		e.PS.RUnlock()
		sign := ctx.Resolvers.Signature.Of(ctx, signature.MakeKey(exe, uint64(p.ImageSize), p.ImageChecksum, p.TimedateStamp))
		if sign == nil {
			return nil
		}
		cert := sign.Cert()
		if f.IsPeCert() {
			cert = sign.LoadCert()
		}
		// the PE may be shared with the other processes started from the file
		signed := *p
		signed.VerifySignature(func() (bool, bool, *sys.Cert) {
			return sign.Exists(), sign.IsTrusted(), cert
		})
		p = &signed
		// as long as the certificate isn't parsed, the next field has to look again
		if cert != nil || !p.IsTrusted() {
			e.PS.Lock()
			e.PS.PE = p
			e.PS.Unlock()
		}
	}
	return p
}

// ancestorsResolver and moduleNamesResolver build the names of the ancestors
// and the modules of the process once per event. Several rules of the same
// bucket read them, and each build walks the process tree or the modules.
var (
	ancestorsResolver = eval.NewResolver("ps.ancestors", func(e *event.Event) []string {
		if e.PS == nil {
			return nil
		}
		names := make([]string, 0, 4)
		pstypes.Walk(func(proc *pstypes.PS) {
			if proc != nil {
				names = append(names, proc.Name)
			}
		}, e.PS)
		return names
	})
	moduleNamesResolver = eval.NewResolver("ps.modules", func(e *event.Event) []string {
		if e.PS == nil {
			return nil
		}
		names := make([]string, len(e.PS.Modules))
		for i, mod := range e.PS.Modules {
			names[i] = mod.Name
		}
		return names
	})
)

// hasTargetProc tells if the event acts on a process, which is identified by the
// process id parameter. The process that generates the event may act on itself. The
// process creation has no target, since it already belongs to the new process.
func hasTargetProc(e *event.Event) bool {
	switch e.Type {
	case event.OpenProcess, event.OpenThread,
		event.CreateThread, event.ThreadRundown, event.TerminateThread,
		event.VirtualAlloc, event.VirtualFree,
		event.MapViewOfSection, event.UnmapViewOfSection,
		event.LoadModule, event.UnloadModule:
		return true
	}
	return false
}

// targetProcOf returns the state of the process the event acts on. It is nil if
// the event has no target or the target isn't known.
func targetProcOf(ctx *eval.Context) *pstypes.PS {
	if !hasTargetProc(ctx.Evt) {
		return nil
	}
	switch pid := ctx.Evt.Params.GetPid(); {
	case pid == 0 || pid == sys.InvalidProcessID:
		return nil
	// the process mostly acts on itself, and its state is already known
	case pid == ctx.Evt.PID && ctx.Evt.PS != nil:
		return ctx.Evt.PS
	case ctx.Resolvers == nil:
		return nil
	default:
		return ctx.Resolvers.Process.Of(ctx, pid)
	}
}

// accessMask returns the access rights that were asked for in hexadecimal notation.
func accessMask(e *event.Event) string {
	return "0x" + strconv.FormatUint(uint64(e.Params.GetUint32ByName(params.DesiredAccess)), 16)
}

func init() {
	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			return ctx.Evt.Flags&event.DirectSyscall != 0
		},
		Field: fields.EvtIsDirectSyscall,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			return ctx.Evt.Flags&event.IndirectSyscall != 0
		},
		Field: fields.EvtIsIndirectSyscall,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.SID
			}
			return ""
		},
		Field: fields.PsSID,
	})
	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := parentOf(ctx); ps != nil {
				return ps.SID
			}
			return ""
		},
		Field: fields.PsParentSID,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.Domain
			}
			return ""
		},
		Field: fields.PsDomain,
	})
	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := parentOf(ctx); ps != nil {
				return ps.Domain
			}
			return ""
		},
		Field: fields.PsParentDomain,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.SessionID
			}
			return 0
		},
		Field: fields.PsSessionID,
	})
	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			if ps := parentOf(ctx); ps != nil {
				return ps.SessionID
			}
			return 0
		},
		Field: fields.PsParentSessionID,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.IsWOW64
			}
			return false
		},
		Field: fields.PsIsWOW64Field,
	})
	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if ps := parentOf(ctx); ps != nil {
				return ps.IsWOW64
			}
			return false
		},
		Field: fields.PsParentIsWOW64Field,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.IsPackaged
			}
			return false
		},
		Field: fields.PsIsPackagedField,
	})
	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if ps := parentOf(ctx); ps != nil {
				return ps.IsPackaged
			}
			return false
		},
		Field: fields.PsParentIsPackagedField,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.IsProtected
			}
			return false
		},
		Field: fields.PsIsProtectedField,
	})
	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if ps := parentOf(ctx); ps != nil {
				return ps.IsProtected
			}
			return false
		},
		Field: fields.PsParentIsProtectedField,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.TokenIntegrityLevel
			}
			return ""
		},
		Field: fields.PsTokenIntegrityLevel,
	})
	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := parentOf(ctx); ps != nil {
				return ps.TokenIntegrityLevel
			}
			return ""
		},
		Field: fields.PsParentTokenIntegrityLevel,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.TokenElevationType
			}
			return ""
		},
		Field: fields.PsTokenElevationType,
	})
	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := parentOf(ctx); ps != nil {
				return ps.TokenElevationType
			}
			return ""
		},
		Field: fields.PsParentTokenElevationType,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.IsTokenElevated
			}
			return false
		},
		Field: fields.PsTokenIsElevated,
	})
	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if ps := parentOf(ctx); ps != nil {
				return ps.IsTokenElevated
			}
			return false
		},
		Field: fields.PsParentTokenIsElevated,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			if !hasTargetProc(ctx.Evt) {
				return 0
			}
			return ctx.Evt.Params.GetPid()
		},
		Field: fields.PsTargetPID,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := targetProcOf(ctx); ps != nil {
				return ps.Name
			}
			return ""
		},
		Field: fields.PsTargetName,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			if ps := targetProcOf(ctx); ps != nil {
				return ps.UUID()
			}
			return 0
		},
		Field: fields.PsTargetUUID,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := targetProcOf(ctx); ps != nil {
				return ps.Exe
			}
			return ""
		},
		Field: fields.PsTargetExe,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := targetProcOf(ctx); ps != nil {
				return ps.Cmdline
			}
			return ""
		},
		Field: fields.PsTargetCmdline,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			if ps := targetProcOf(ctx); ps != nil {
				return ps.Args
			}
			return nil
		},
		Field: fields.PsTargetArgs,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := targetProcOf(ctx); ps != nil {
				return ps.Username
			}
			return ""
		},
		Field: fields.PsTargetUsername,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := targetProcOf(ctx); ps != nil {
				return ps.Domain
			}
			return ""
		},
		Field: fields.PsTargetDomain,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := targetProcOf(ctx); ps != nil {
				return ps.SID
			}
			return ""
		},
		Field: fields.PsTargetSID,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			if ps := targetProcOf(ctx); ps != nil {
				return ps.SessionID
			}
			return 0
		},
		Field: fields.PsTargetSessionID,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if ps := targetProcOf(ctx); ps != nil {
				return ps.IsProtected
			}
			return false
		},
		Field: fields.PsTargetIsProtected,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ps := targetProcOf(ctx); ps != nil {
				return ps.TokenIntegrityLevel
			}
			return ""
		},
		Field: fields.PsTargetTokenIntegrityLevel,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if ps := targetProcOf(ctx); ps != nil {
				return ps.IsTokenElevated
			}
			return false
		},
		Field: fields.PsTargetTokenIsElevated,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			ps := ctx.Evt.PS
			if ps == nil {
				return nil
			}
			names := make([]string, len(ps.Handles))
			for i, handle := range ps.Handles {
				names[i] = handle.Name
			}
			return names
		},
		Field: fields.PsHandleNames,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			ps := parentOf(ctx)
			if ps == nil {
				return nil
			}
			names := make([]string, len(ps.Handles))
			for i, handle := range ps.Handles {
				names[i] = handle.Name
			}
			return names
		},
		Field: fields.PsParentHandles,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			ps := ctx.Evt.PS
			if ps == nil {
				return nil
			}
			types := make([]string, len(ps.Handles))
			for i, handle := range ps.Handles {
				types[i] = handle.Type
			}
			return types
		},
		Field: fields.PsHandleTypes,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			ps := parentOf(ctx)
			if ps == nil {
				return nil
			}
			types := make([]string, len(ps.Handles))
			for i, handle := range ps.Handles {
				types[i] = handle.Type
			}
			return types
		},
		Field: fields.PsParentHandleTypes,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return moduleNamesResolver.Of(ctx, ctx.Evt)
		},
		Field: fields.PsModuleNames,
	})

	RegisterArgEvaluator(fields.PsAncestor, func(arg string) (eval.Evaluator, error) {
		// an absent argument is the negative index
		n := -1
		if arg != "" {
			var err error
			n, err = strconv.Atoi(arg)
			if err != nil {
				return nil, fmt.Errorf("the argument must be a number: %w", err)
			}
		}
		if n < 0 {
			return &eval.StringSliceEvaluator{
				Get: func(ctx *eval.Context) []string {
					return ancestorsResolver.Of(ctx, ctx.Evt)
				},
				Field: fields.PsAncestor,
			}, nil
		}
		// the ancestor of the event without the process has no value, unlike
		// the ancestor beyond the root, which is empty
		return &eval.AnyEvaluator{
			Get: func(ctx *eval.Context) any {
				if ctx.Evt.PS == nil {
					return nil
				}
				if names := ancestorsResolver.Of(ctx, ctx.Evt); n < len(names) {
					return names[n]
				}
				return ""
			},
			Field: fields.PsAncestor,
		}, nil
	})

	Register(&eval.IteratorEvaluator[*pstypes.PS]{Iter: ancestorIterator, Attrs: newProcessAttrs()}, fields.PsAncestors)
	Register(&eval.IteratorEvaluator[pstypes.Module]{Iter: moduleIterator, Attrs: newModuleAttrs()}, fields.PsModules)
	Register(&eval.IteratorEvaluator[pstypes.Thread]{Iter: threadIterator, Attrs: newThreadAttrs()}, fields.PsThreads)
	Register(&eval.IteratorEvaluator[pstypes.Mmap]{Iter: mmapIterator, Attrs: newMmapAttrs()}, fields.PsMmaps)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.Type != event.OpenProcess {
				return ""
			}
			return accessMask(ctx.Evt)
		},
		Field: fields.PsAccessMask,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.Type != event.OpenProcess {
				return ""
			}
			return ctx.Evt.GetParamAsString(params.NTStatus)
		},
		Field: fields.PsAccessStatus,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			if ctx.Evt.Type != event.OpenProcess {
				return nil
			}
			return ctx.Evt.GetFlagsAsSlice(params.DesiredAccess)
		},
		Field: fields.PsAccessMaskNames,
	})

	RegisterEvaluator(&eval.Uint8Evaluator{
		Get: func(ctx *eval.Context) uint8 {
			return ctx.Evt.Params.GetUint8ByName(params.BasePrio)
		},
		Field: fields.ThreadBasePrio,
	})

	RegisterEvaluator(&eval.Uint8Evaluator{
		Get: func(ctx *eval.Context) uint8 {
			return ctx.Evt.Params.GetUint8ByName(params.IOPrio)
		},
		Field: fields.ThreadIOPrio,
	})

	RegisterEvaluator(&eval.Uint8Evaluator{
		Get: func(ctx *eval.Context) uint8 {
			return ctx.Evt.Params.GetUint8ByName(params.PagePrio)
		},
		Field: fields.ThreadPagePrio,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.KstackBase)
		},
		Field: fields.ThreadKstackBase,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.KstackLimit)
		},
		Field: fields.ThreadKstackLimit,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.UstackBase)
		},
		Field: fields.ThreadUstackBase,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.UstackLimit)
		},
		Field: fields.ThreadUstackLimit,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.StartAddress)
		},
		Field: fields.ThreadEntrypoint,
	}, fields.ThreadStartAddress)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.TEB)
		},
		Field: fields.ThreadTEB,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.Params.GetUint32ByName(params.ProcessID)
		},
		Field: fields.ThreadPID,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.Type != event.OpenThread {
				return ""
			}
			return accessMask(ctx.Evt)
		},
		Field: fields.ThreadAccessMask,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.Type != event.OpenThread {
				return ""
			}
			return ctx.Evt.GetParamAsString(params.NTStatus)
		},
		Field: fields.ThreadAccessStatus,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.Type != event.CreateThread {
				return ""
			}
			return ctx.Evt.GetParamAsString(params.StartAddressSymbol)
		},
		Field: fields.ThreadStartAddressSymbol,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.Type != event.CreateThread {
				return ""
			}
			return ctx.Evt.GetParamAsString(params.StartAddressModule)
		},
		Field: fields.ThreadStartAddressModule,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			if ctx.Evt.Type != event.OpenThread {
				return nil
			}
			return ctx.Evt.GetFlagsAsSlice(params.DesiredAccess)
		},
		Field: fields.ThreadAccessMaskNames,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.CachedString(fields.ThreadCallstackSummary, func(c *eval.Context) string {
				return c.Evt.Callstack.Summary(callstack.UserSummary)
			})
		},
		Field: fields.ThreadCallstackSummary,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.CachedString(fields.ThreadCallstackKernelSummary, func(c *eval.Context) string {
				return c.Evt.Callstack.Summary(callstack.KernelSummary)
			})
		},
		Field: fields.ThreadCallstackKernelSummary,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.CachedString(fields.ThreadCallstackDetail, func(c *eval.Context) string {
				return c.Evt.Callstack.String()
			})
		},
		Field: fields.ThreadCallstackDetail,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.Callstack.Addresses()
		},
		Field: fields.ThreadCallstackAddresses,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			return ctx.Evt.Callstack.ContainsUnbacked()
		},
		Field: fields.ThreadCallstackIsUnbacked,
	})

	RegisterEvaluator(&eval.FieldEvaluator[[]uint64]{
		Get: func(ctx *eval.Context) []uint64 {
			return ctx.Evt.Callstack.AllocationSizes(framePID(ctx.Evt))
		},
		Field: fields.ThreadCallstackAllocationSizes,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.Callstack.Protections(framePID(ctx.Evt))
		},
		Field: fields.ThreadCallstackProtections,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.Callstack.CallsiteInsns(framePID(ctx.Evt), true)
		},
		Field: fields.ThreadCallstackCallsiteLeadingAssembly,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.Callstack.CallsiteInsns(framePID(ctx.Evt), false)
		},
		Field: fields.ThreadCallstackCallsiteTrailingAssembly,
	})

	Register(&eval.IteratorEvaluator[callstack.Frame]{Iter: frameIterator, Attrs: newFrameAttrs(), Begin: beginFrames}, fields.ThreadCallstack)

	RegisterArgEvaluator(fields.ThreadCallstackModules, func(arg string) (eval.Evaluator, error) {
		// an absent argument is the negative index
		n := -1
		if arg != "" {
			var err error
			n, err = strconv.Atoi(arg)
			if err != nil {
				return nil, fmt.Errorf("the argument must be a number: %w", err)
			}
		}
		if n < 0 {
			return &eval.StringSliceEvaluator{
				Get: func(ctx *eval.Context) []string {
					return callstackModulesResolver.Of(ctx, ctx.Evt)
				},
				Field: fields.ThreadCallstackModules,
			}, nil
		}
		return &eval.StringEvaluator{
			Get: func(ctx *eval.Context) string {
				return ctx.Evt.Callstack.FrameAt(n).Module
			},
			Field: fields.ThreadCallstackModules,
		}, nil
	})

	RegisterArgEvaluator(fields.ThreadCallstackSymbols, func(arg string) (eval.Evaluator, error) {
		// an absent argument is the negative index
		n := -1
		if arg != "" {
			var err error
			n, err = strconv.Atoi(arg)
			if err != nil {
				return nil, fmt.Errorf("the argument must be a number: %w", err)
			}
		}
		if n < 0 {
			return &eval.StringSliceEvaluator{
				Get: func(ctx *eval.Context) []string {
					return callstackSymbolsResolver.Of(ctx, ctx.Evt)
				},
				Field: fields.ThreadCallstackSymbols,
			}, nil
		}
		return &eval.StringEvaluator{
			Get: func(ctx *eval.Context) string {
				return ctx.Evt.Callstack.FrameAt(n).Symbol
			},
			Field: fields.ThreadCallstackSymbols,
		}, nil
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if frame := callstackOf(ctx).user; frame != nil {
				return filepath.Base(frame.Module)
			}
			return ""
		},
		Field: fields.ThreadCallstackFinalUserModuleName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if frame := callstackOf(ctx).user; frame != nil {
				return frame.Module
			}
			return ""
		},
		Field: fields.ThreadCallstackFinalUserModulePath,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if frame := callstackOf(ctx).user; frame != nil {
				return frame.Symbol
			}
			return ""
		},
		Field: fields.ThreadCallstackFinalUserSymbolName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if frame := callstackOf(ctx).kernel; frame != nil {
				return filepath.Base(frame.Module)
			}
			return ""
		},
		Field: fields.ThreadCallstackFinalKernelModuleName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if frame := callstackOf(ctx).kernel; frame != nil {
				return frame.Module
			}
			return ""
		},
		Field: fields.ThreadCallstackFinalKernelModulePath,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if frame := callstackOf(ctx).kernel; frame != nil {
				return frame.Symbol
			}
			return ""
		},
		Field: fields.ThreadCallstackFinalKernelSymbolName,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			sign := finalUserSignature(ctx)
			return sign != nil && sign.Exists()
		},
		Field: fields.ThreadCallstackFinalUserModuleSignatureExists,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			sign := finalUserSignature(ctx)
			return sign != nil && sign.IsTrusted()
		},
		Field: fields.ThreadCallstackFinalUserModuleSignatureTrusted,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if sign := finalUserSignature(ctx); sign != nil {
				if cert := sign.LoadCert(); cert != nil {
					return cert.Issuer
				}
			}
			return ""
		},
		Field: fields.ThreadCallstackFinalUserModuleSignatureIssuer,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if sign := finalUserSignature(ctx); sign != nil {
				if cert := sign.LoadCert(); cert != nil {
					return cert.Subject
				}
			}
			return ""
		},
		Field: fields.ThreadCallstackFinalUserModuleSignatureSubject,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			var p string
			if ctx.Evt.IsCreateFile() {
				p = ctx.Evt.Params.Format(createFilePathIdx)
			} else {
				p = ctx.Evt.GetParamAsString(params.FilePath)
			}
			return p
		},
		Field: fields.FilePath,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.IsCreateFile() {
				return ctx.Evt.Params.Format(createFileShareIdx)
			}
			return ctx.Evt.GetParamAsString(params.FileShareMask)
		},
		Field: fields.FileShareMask,
	}, fields.FileShareMode)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.IsCreateFile() {
				return ctx.Evt.Params.Format(createFileOperationIdx)
			}
			return ctx.Evt.GetParamAsString(params.FileOperation)
		},
		Field: fields.FileOperation,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.FileType)
		},
		Field: fields.FileType,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.FileViewBase)
		},
		Field: fields.FileViewBase,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.FileViewSectionType)
		},
		Field: fields.FileViewType,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.MemProtect)
		},
		Field: fields.FileViewProtection,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.FileInfoClass)
		},
		Field: fields.FileInfoClass,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.Params.GetUint32ByName(params.FileIoSize)
		},
		Field: fields.FileIOSize,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.Params.GetUint32ByName(params.ProcessID)
		},
		Field: fields.FilePID,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			return ctx.Evt.Params.GetUint64ByName(params.FileOffset)
		},
		Field: fields.FileOffset,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			return ctx.Evt.Params.GetUint64ByName(params.FileObject)
		},
		Field: fields.FileObject,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			return ctx.Evt.Params.GetUint64ByName(params.FileViewSize)
		},
		Field: fields.FileViewSize,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			return ctx.Evt.Params.GetUint64ByName(params.FileKey)
		},
		Field: fields.FileKey,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			var p string
			if ctx.Evt.IsCreateFile() {
				p = ctx.Evt.Params.Format(createFilePathIdx)
			} else {
				p = ctx.Evt.GetParamAsString(params.FilePath)
			}
			if n := strings.LastIndexByte(p, '.'); n != -1 {
				return p[:n]
			}
			return p
		},
		Field: fields.FilePathStem,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			var path string
			if ctx.Evt.IsCreateFile() {
				path = ctx.Evt.Params.Format(createFilePathIdx)
			} else {
				path = ctx.Evt.GetParamAsString(params.FilePath)
			}
			return filepath.Base(path)
		},
		Field: fields.FileName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			var path string
			if ctx.Evt.IsCreateFile() {
				path = ctx.Evt.Params.Format(createFilePathIdx)
			} else {
				path = ctx.Evt.GetParamAsString(params.FilePath)
			}
			return filepath.Ext(path)
		},
		Field: fields.FileExtension,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			if ctx.Evt.IsCreateFile() {
				return strings.Split(ctx.Evt.Params.Format(createFileAttrsIdx), "|")
			}
			return ctx.Evt.GetFlagsAsSlice(params.FileAttributes)
		},
		Field: fields.FileAttributes,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.Type != event.CreateFile {
				return ""
			}
			if ctx.Evt.IsCreateFile() {
				return ctx.Evt.Params.Format(createFileStatusIdx)
			}
			return ctx.Evt.GetParamAsString(params.NTStatus)
		},
		Field: fields.FileStatus,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			e := ctx.Evt
			if e.Params.GetUint32ByName(params.FileInfoClass) != fs.AllocationClass {
				return 0
			}
			return e.Params.GetUint64ByName(params.FileExtraInfo)
		},
		Field: fields.FileInfoAllocationSize,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			e := ctx.Evt
			if e.Params.GetUint32ByName(params.FileInfoClass) != fs.EOFClass {
				return 0
			}
			return e.Params.GetUint64ByName(params.FileExtraInfo)
		},
		Field: fields.FileInfoEOFSize,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			e := ctx.Evt
			return e.Params.GetUint32ByName(params.FileInfoClass) == fs.DispositionClass &&
				e.Params.GetUint64ByName(params.FileExtraInfo) > 0
		},
		Field: fields.FileInfoIsDispositionDeleteFile,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.Params.GetUint32ByName(params.IoControlCode)
		},
		Field: fields.FileFsctlCode,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.IoControlName)
		},
		Field: fields.FileFsctlName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.DeviceType)
		},
		Field: fields.FileFsctlDeviceType,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.IoControlAccess)
		},
		Field: fields.FileFsctlAccess,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.Params.GetUint32ByName(params.IoControlFunction)
		},
		Field: fields.FileFsctlFunction,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.IoControlMethod)
		},
		Field: fields.FileFsctlMethod,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.DeviceObject)
		},
		Field: fields.DeviceObject,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.DeviceName)
		},
		Field: fields.DeviceName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.DeviceType)
		},
		Field: fields.DeviceType,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.GetFlagsAsSlice(params.DeviceCharacteristics)
		},
		Field: fields.DeviceCharacteristics,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.Params.GetUint32ByName(params.IoControlCode)
		},
		Field: fields.DeviceIoctlCode,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.IoControlName)
		},
		Field: fields.DeviceIoctlName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.IoControlAccess)
		},
		Field: fields.DeviceIoctlAccess,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.Params.GetUint32ByName(params.IoControlFunction)
		},
		Field: fields.DeviceIoctlFunction,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.IoControlMethod)
		},
		Field: fields.DeviceIoctlMethod,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			e := ctx.Evt
			if ctx.Resolvers == nil || !e.IsCreateDisposition() || !e.IsSuccess() {
				return false
			}
			var path string
			if e.IsCreateFile() {
				path = e.Params.Format(createFilePathIdx)
			} else {
				path = e.GetParamAsString(params.FilePath)
			}
			file := ctx.Resolvers.FileMeta.Of(ctx, path)
			return file != nil && file.IsDLL
		},
		Field: fields.FileIsDLL,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			e := ctx.Evt
			if ctx.Resolvers == nil || !e.IsCreateDisposition() || !e.IsSuccess() {
				return false
			}
			var path string
			if e.IsCreateFile() {
				path = e.Params.Format(createFilePathIdx)
			} else {
				path = e.GetParamAsString(params.FilePath)
			}
			file := ctx.Resolvers.FileMeta.Of(ctx, path)
			return file != nil && file.IsDriver
		},
		Field: fields.FileIsDriver,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			e := ctx.Evt
			if ctx.Resolvers == nil || !e.IsCreateDisposition() || !e.IsSuccess() {
				return false
			}
			var path string
			if e.IsCreateFile() {
				path = e.Params.Format(createFilePathIdx)
			} else {
				path = e.GetParamAsString(params.FilePath)
			}
			file := ctx.Resolvers.FileMeta.Of(ctx, path)
			return file != nil && file.IsExecutable
		},
		Field: fields.FileIsExecutable,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			var path string
			switch ctx.Evt.Type {
			case event.RegCreateKey, event.RegOpenKey, event.RegDeleteKey, event.RegQueryKey,
				event.RegDeleteValue, event.RegQueryValue, event.RegCloseKey:
				path = ctx.Evt.Params.Format(regPathIdx)
			case event.RegSetValue:
				path = ctx.Evt.Params.Format(regSetValuePathIdx)
			default:
				path = ctx.Evt.GetParamAsString(params.RegPath)
			}
			return path
		},
		Field: fields.RegistryPath,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			switch ctx.Evt.Type {
			case event.RegCreateKey, event.RegOpenKey, event.RegDeleteKey, event.RegQueryKey,
				event.RegDeleteValue, event.RegQueryValue, event.RegCloseKey, event.RegSetValue:
				return ctx.Evt.Params.Format(regKCBIdx)
			}
			return ctx.Evt.GetParamAsString(params.RegKCB)
		},
		Field: fields.RegistryKCB,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.IsRegSetValue() {
				return ctx.Evt.Params.Format(regSetValueDataIdx)
			}
			return ctx.Evt.GetParamAsString(params.RegData)
		},
		Field: fields.RegistryData,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			switch ctx.Evt.Type {
			case event.RegCreateKey, event.RegOpenKey, event.RegDeleteKey, event.RegQueryKey,
				event.RegDeleteValue, event.RegQueryValue, event.RegCloseKey, event.RegSetValue, event.RegSetValueInternal:
				return ctx.Evt.Params.Format(regStatusIdx)
			}
			return ctx.Evt.GetParamAsString(params.NTStatus)
		},
		Field: fields.RegistryStatus,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			e := ctx.Evt
			var path string
			switch e.Type {
			case event.RegCreateKey, event.RegOpenKey, event.RegDeleteKey, event.RegQueryKey,
				event.RegDeleteValue, event.RegQueryValue, event.RegCloseKey:
				path = e.Params.Format(regPathIdx)
			case event.RegSetValue:
				path = e.Params.Format(regSetValuePathIdx)
			default:
				path = e.GetParamAsString(params.RegPath)
			}
			if e.IsRegSetValue() {
				path = strings.TrimSuffix(path, e.GetParamAsString(params.RegValue))
			}
			return filepath.Base(path)
		},
		Field: fields.RegistryKeyName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if !ctx.Evt.IsRegSetValue() {
				return ""
			}
			return ctx.Evt.Params.Format(regSetValueValueIdx)
		},
		Field: fields.RegistryValue,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.RegValueType)
		},
		Field: fields.RegistryValueType,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			var path string
			if ctx.Evt.IsLoadModule() || ctx.Evt.IsUnloadModule() || ctx.Evt.Type == event.ModuleRundown {
				path = ctx.Evt.Params.Format(modulePathIdx)
			} else {
				path = ctx.Evt.GetParamAsString(params.ModulePath)
			}
			return path
		},
		Field: fields.ImagePath,
	}, fields.ModulePath, fields.DllPath)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.IsLoadModule() || ctx.Evt.IsUnloadModule() || ctx.Evt.Type == event.ModuleRundown {
				return ctx.Evt.Params.Format(moduleDefBaseIdx)
			}
			return ctx.Evt.GetParamAsString(params.ModuleDefaultBase)
		},
		Field: fields.ImageDefaultAddress,
	}, fields.ModuleDefaultAddress)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.IsLoadModule() || ctx.Evt.IsUnloadModule() || ctx.Evt.Type == event.ModuleRundown {
				return ctx.Evt.Params.Format(moduleBaseIdx)
			}
			return ctx.Evt.GetParamAsString(params.ModuleBase)
		},
		Field: fields.ImageBase,
	}, fields.ModuleBase, fields.DllBase)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.IsLoadModule() {
				moduleSignature(ctx)
			}
			if ctx.Evt.IsLoadModule() || ctx.Evt.IsUnloadModule() || ctx.Evt.Type == event.ModuleRundown {
				return ctx.Evt.Params.Format(moduleSigTypeIdx)
			}
			return ctx.Evt.GetParamAsString(params.ModuleSignatureType)
		},
		Field: fields.ImageSignatureType,
	}, fields.ModuleSignatureType, fields.DllSignatureType)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.IsLoadModule() {
				moduleSignature(ctx)
			}
			if ctx.Evt.IsLoadModule() || ctx.Evt.IsUnloadModule() || ctx.Evt.Type == event.ModuleRundown {
				return ctx.Evt.Params.Format(moduleSigLevelIdx)
			}
			return ctx.Evt.GetParamAsString(params.ModuleSignatureLevel)
		},
		Field: fields.ImageSignatureLevel,
	}, fields.ModuleSignatureLevel, fields.DllSignatureLevel)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.IsLoadModule() {
				loadModuleCert(ctx)
				return ctx.Evt.Params.Format(moduleCertSubjectIdx)
			}
			return ctx.Evt.GetParamAsString(params.ModuleCertSubject)
		},
		Field: fields.ImageCertSubject,
	}, fields.ModuleSignatureSubject, fields.DllSignatureSubject)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.IsLoadModule() {
				loadModuleCert(ctx)
				return ctx.Evt.Params.Format(moduleCertIssuerIdx)
			}
			return ctx.Evt.GetParamAsString(params.ModuleCertIssuer)
		},
		Field: fields.ImageCertIssuer,
	}, fields.ModuleSignatureIssuer, fields.DllSignatureIssuer)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if ctx.Evt.IsLoadModule() {
				loadModuleCert(ctx)
				return ctx.Evt.Params.Format(moduleCertSerialIdx)
			}
			return ctx.Evt.GetParamAsString(params.ModuleCertSerial)
		},
		Field: fields.ImageCertSerial,
	}, fields.ModuleSignatureSerial, fields.DllSignatureSerial)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			var p string
			if ctx.Evt.IsLoadModule() || ctx.Evt.IsUnloadModule() || ctx.Evt.Type == event.ModuleRundown {
				p = ctx.Evt.Params.Format(modulePathIdx)
			} else {
				p = ctx.Evt.GetParamAsString(params.ModulePath)
			}
			if n := strings.LastIndexByte(p, '.'); n != -1 {
				return p[:n]
			}
			return p
		},
		Field: fields.ModulePathStem,
	}, fields.DllPathStem)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			var p string
			if ctx.Evt.IsLoadModule() || ctx.Evt.IsUnloadModule() || ctx.Evt.Type == event.ModuleRundown {
				p = ctx.Evt.Params.Format(modulePathIdx)
			} else {
				p = ctx.Evt.GetParamAsString(params.ModulePath)
			}
			return filepath.Base(p)
		},
		Field: fields.ImageName,
	}, fields.ModuleName, fields.DllName)

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			return ctx.Evt.Params.GetUint64ByName(params.ModuleSize)
		},
		Field: fields.ImageSize,
	}, fields.ModuleSize, fields.DllSize)

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.Params.GetUint32ByName(params.ModuleCheckSum)
		},
		Field: fields.ImageChecksum,
	}, fields.ModuleChecksum)

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.Params.GetUint32ByName(params.ProcessID)
		},
		Field: fields.ImagePID,
	}, fields.ModulePID, fields.DllPID)

	RegisterEvaluator(&eval.TimeEvaluator{
		Get: func(ctx *eval.Context) time.Time {
			if ctx.Evt.IsLoadModule() {
				loadModuleCert(ctx)
			}
			return ctx.Evt.Params.GetTimeByName(params.ModuleCertNotBefore)
		},
		Field: fields.ImageCertBefore,
	}, fields.ModuleSignatureBefore, fields.DllSignatureBefore)

	RegisterEvaluator(&eval.TimeEvaluator{
		Get: func(ctx *eval.Context) time.Time {
			if ctx.Evt.IsLoadModule() {
				loadModuleCert(ctx)
			}
			return ctx.Evt.Params.GetTimeByName(params.ModuleCertNotAfter)
		},
		Field: fields.ImageCertAfter,
	}, fields.ModuleSignatureAfter, fields.DllSignatureAfter)

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if !ctx.Evt.IsLoadModule() {
				return false
			}
			sign := moduleSignature(ctx)
			return sign != nil && sign.Exists()
		},
		Field: fields.ModuleSignatureExists,
	}, fields.DllSignatureExists)

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if !ctx.Evt.IsLoadModule() {
				return false
			}
			sign := moduleSignature(ctx)
			return sign != nil && sign.IsTrusted()
		},
		Field: fields.ModuleSignatureTrusted,
	}, fields.DllSignatureTrusted)

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			e := ctx.Evt
			if ctx.Resolvers == nil || !e.IsLoadModule() {
				return false
			}
			var path string
			if e.IsLoadModule() || e.IsUnloadModule() || e.Type == event.ModuleRundown {
				path = e.Params.Format(modulePathIdx)
			} else {
				path = e.GetParamAsString(params.ModulePath)
			}
			file := ctx.Resolvers.FileMeta.Of(ctx, path)
			return file != nil && file.IsDLL
		},
		Field: fields.ImageIsDLL,
	}, fields.ModuleIsDLL)

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			e := ctx.Evt
			if ctx.Resolvers == nil || !e.IsLoadModule() {
				return false
			}
			var path string
			if e.IsLoadModule() || e.IsUnloadModule() || e.Type == event.ModuleRundown {
				path = e.Params.Format(modulePathIdx)
			} else {
				path = e.GetParamAsString(params.ModulePath)
			}
			file := ctx.Resolvers.FileMeta.Of(ctx, path)
			return file != nil && file.IsDriver
		},
		Field: fields.ImageIsDriver,
	}, fields.ModuleIsDriver)

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			e := ctx.Evt
			if ctx.Resolvers == nil || !e.IsLoadModule() {
				return false
			}
			var path string
			if e.IsLoadModule() || e.IsUnloadModule() || e.Type == event.ModuleRundown {
				path = e.Params.Format(modulePathIdx)
			} else {
				path = e.GetParamAsString(params.ModulePath)
			}
			file := ctx.Resolvers.FileMeta.Of(ctx, path)
			return file != nil && file.IsExecutable
		},
		Field: fields.ImageIsExecutable,
	}, fields.ModuleIsExecutable)

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			e := ctx.Evt
			if ctx.Resolvers == nil || !e.IsLoadModule() {
				return false
			}
			var path string
			if e.IsLoadModule() || e.IsUnloadModule() || e.Type == event.ModuleRundown {
				path = e.Params.Format(modulePathIdx)
			} else {
				path = e.GetParamAsString(params.ModulePath)
			}
			file := ctx.Resolvers.FileMeta.Of(ctx, path)
			return file != nil && file.IsDotnet
		},
		Field: fields.ImageIsDotnet,
	}, fields.ModuleIsDotnet, fields.DllIsDotnet)

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			if ctx.Resolvers == nil {
				return nil
			}
			ip := ctx.Evt.Params.GetIPByName(params.NetSIP)
			res := ctx.Resolvers.ReverseDNS.Of(ctx, network.AddressFromIP(ip))
			if res.Err != nil {
				return nil
			}
			return res.Names
		},
		Field: fields.NetSIPNames,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			if ctx.Resolvers == nil {
				return nil
			}
			ip := ctx.Evt.Params.GetIPByName(params.NetDIP)
			res := ctx.Resolvers.ReverseDNS.Of(ctx, network.AddressFromIP(ip))
			if res.Err != nil {
				return nil
			}
			return res.Names
		},
		Field: fields.NetDIPNames,
	})

	RegisterEvaluator(&eval.IPEvaluator{
		Get: func(ctx *eval.Context) net.IP {
			return ctx.Evt.Params.GetIPByName(params.NetDIP)
		},
		Field: fields.NetDIP,
	})

	RegisterEvaluator(&eval.IPEvaluator{
		Get: func(ctx *eval.Context) net.IP {
			return ctx.Evt.Params.GetIPByName(params.NetSIP)
		},
		Field: fields.NetSIP,
	})

	RegisterEvaluator(&eval.Uint16Evaluator{
		Get: func(ctx *eval.Context) uint16 {
			return ctx.Evt.Params.GetUint16ByName(params.NetDport)
		},
		Field: fields.NetDport,
	})

	RegisterEvaluator(&eval.Uint16Evaluator{
		Get: func(ctx *eval.Context) uint16 {
			return ctx.Evt.Params.GetUint16ByName(params.NetSport)
		},
		Field: fields.NetSport,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.Params.GetStringByName(params.NetDportName)
		},
		Field: fields.NetDportName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.Params.GetStringByName(params.NetSportName)
		},
		Field: fields.NetSportName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.NetL4Proto)
		},
		Field: fields.NetL4Proto,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.Params.GetUint32ByName(params.NetSize)
		},
		Field: fields.NetPacketSize,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.MemPageType)
		},
		Field: fields.MemPageType,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.MemAllocType)
		},
		Field: fields.MemAllocType,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.MemProtect)
		},
		Field: fields.MemProtection,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			return ctx.Evt.Params.GetUint64ByName(params.MemBaseAddress)
		},
		Field: fields.MemBaseAddress,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			return ctx.Evt.Params.GetUint64ByName(params.MemRegionSize)
		},
		Field: fields.MemRegionSize,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.Params.GetStringByName(params.MemProtectMask)
		},
		Field: fields.MemProtectionMask,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.DNSName)
		},
		Field: fields.DNSName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.DNSRR)
		},
		Field: fields.DNSRR,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.DNSRcode)
		},
		Field: fields.DNSRcode,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.GetFlagsAsSlice(params.DNSOpts)
		},
		Field: fields.DNSOptions,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.Params.GetStringSliceByName(params.DNSAnswers)
		},
		Field: fields.DNSAnswers,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if p := peOf(ctx, fields.PeEntrypoint); p != nil {
				return p.EntryPoint
			}
			return ""
		},
		Field: fields.PeEntrypoint,
	}, fields.PsPeEntrypoint)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if p := peOf(ctx, fields.PeBaseAddress); p != nil {
				return p.ImageBase
			}
			return ""
		},
		Field: fields.PeBaseAddress,
	}, fields.PsPeBaseAddress)

	RegisterEvaluator(&eval.Uint16Evaluator{
		Get: func(ctx *eval.Context) uint16 {
			if p := peOf(ctx, fields.PeNumSections); p != nil {
				return p.NumberOfSections
			}
			return 0
		},
		Field: fields.PeNumSections,
	}, fields.PsPeNumSections)

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			if p := peOf(ctx, fields.PeNumSymbols); p != nil {
				return p.NumberOfSymbols
			}
			return 0
		},
		Field: fields.PeNumSymbols,
	}, fields.PsPeNumSymbols)

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			if p := peOf(ctx, fields.PeSymbols); p != nil {
				return p.Symbols
			}
			return nil
		},
		Field: fields.PeSymbols,
	}, fields.PsPeSymbols)

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			if p := peOf(ctx, fields.PeImports); p != nil {
				return p.Imports
			}
			return nil
		},
		Field: fields.PeImports,
	}, fields.PsPeImports)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if p := peOf(ctx, fields.PeImphash); p != nil {
				return p.Imphash
			}
			return ""
		},
		Field: fields.PeImphash,
	}, fields.PsPeImphash)

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if p := peOf(ctx, fields.PeIsDotnet); p != nil {
				return p.IsDotnet
			}
			return false
		},
		Field: fields.PeIsDotnet,
	}, fields.PsPeIsDotnet)

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			if p := peOf(ctx, fields.PeAnomalies); p != nil {
				return p.Anomalies
			}
			return nil
		},
		Field: fields.PeAnomalies,
	}, fields.PsPeAnomalies)

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if p := peOf(ctx, fields.PeIsSigned); p != nil {
				return p.IsSigned()
			}
			return false
		},
		Field: fields.PeIsSigned,
	}, fields.PsSignatureExists)

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if p := peOf(ctx, fields.PeIsTrusted); p != nil {
				return p.IsTrusted()
			}
			return false
		},
		Field: fields.PeIsTrusted,
	}, fields.PsSignatureTrusted)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if p := peOf(ctx, fields.PeCertIssuer); p != nil && p.Cert != nil {
				return p.Cert.Issuer
			}
			return ""
		},
		Field: fields.PeCertIssuer,
	}, fields.PsSignatureIssuer)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if p := peOf(ctx, fields.PeCertSubject); p != nil && p.Cert != nil {
				return p.Cert.Subject
			}
			return ""
		},
		Field: fields.PeCertSubject,
	}, fields.PsSignatureSubject)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if p := peOf(ctx, fields.PeCertSerial); p != nil && p.Cert != nil {
				return p.Cert.SerialNumber
			}
			return ""
		},
		Field: fields.PeCertSerial,
	}, fields.PsSignatureSerial)

	RegisterEvaluator(&eval.TimeEvaluator{
		Get: func(ctx *eval.Context) time.Time {
			if p := peOf(ctx, fields.PeCertAfter); p != nil && p.Cert != nil {
				return p.Cert.NotAfter
			}
			return time.Time{}
		},
		Field: fields.PeCertAfter,
	}, fields.PsSignatureAfter)

	RegisterEvaluator(&eval.TimeEvaluator{
		Get: func(ctx *eval.Context) time.Time {
			if p := peOf(ctx, fields.PeCertBefore); p != nil && p.Cert != nil {
				return p.Cert.NotBefore
			}
			return time.Time{}
		},
		Field: fields.PeCertBefore,
	}, fields.PsSignatureBefore)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if p := peOf(ctx, fields.PeCompany); p != nil {
				return p.VersionResources[pe.Company]
			}
			return ""
		},
		Field: fields.PeCompany,
	}, fields.PsPeCompany)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if p := peOf(ctx, fields.PeCopyright); p != nil {
				return p.VersionResources[pe.LegalCopyright]
			}
			return ""
		},
		Field: fields.PeCopyright,
	}, fields.PsPeCopyright)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if p := peOf(ctx, fields.PeDescription); p != nil {
				return p.VersionResources[pe.FileDescription]
			}
			return ""
		},
		Field: fields.PeDescription,
	}, fields.PsPeDescription)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if p := peOf(ctx, fields.PeFileName); p != nil {
				return p.VersionResources[pe.OriginalFilename]
			}
			return ""
		},
		Field: fields.PeFileName,
	}, fields.PsPeFileName)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if p := peOf(ctx, fields.PeFileVersion); p != nil {
				return p.VersionResources[pe.FileVersion]
			}
			return ""
		},
		Field: fields.PeFileVersion,
	}, fields.PsPeFileVersion)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if p := peOf(ctx, fields.PeProduct); p != nil {
				return p.VersionResources[pe.ProductName]
			}
			return ""
		},
		Field: fields.PeProduct,
	}, fields.PsPeProduct)

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			if p := peOf(ctx, fields.PeProductVersion); p != nil {
				return p.VersionResources[pe.ProductVersion]
			}
			return ""
		},
		Field: fields.PeProductVersion,
	}, fields.PsPeProductVersion)

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if peOf(ctx, fields.PeIsDLL) == nil {
				return false
			}
			return ctx.Evt.Params.GetBoolByName(params.FileIsDLL)
		},
		Field: fields.PeIsDLL,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if peOf(ctx, fields.PeIsDriver) == nil {
				return false
			}
			return ctx.Evt.Params.GetBoolByName(params.FileIsDriver)
		},
		Field: fields.PeIsDriver,
	})

	RegisterEvaluator(&eval.BoolEvaluator{
		Get: func(ctx *eval.Context) bool {
			if peOf(ctx, fields.PeIsExecutable) == nil {
				return false
			}
			return ctx.Evt.Params.GetBoolByName(params.FileIsExecutable)
		},
		Field: fields.PeIsExecutable,
	})

	RegisterArgEvaluator(fields.PeResources, func(name string) (eval.Evaluator, error) {
		return &eval.AnyEvaluator{
			Get: func(ctx *eval.Context) any {
				p := peOf(ctx, fields.PeResources)
				if p == nil {
					return nil
				}
				if name == "" {
					resources := make([]string, 0, len(p.VersionResources))
					for k, v := range p.VersionResources {
						resources = append(resources, k+":"+v)
					}
					return resources
				}
				if v, ok := p.VersionResources[name]; ok {
					return v
				}
				// match on the version name prefix
				for k, v := range p.VersionResources {
					if strings.HasPrefix(k, name) {
						return v
					}
				}
				return nil
			},
			Field: fields.PeResources,
		}, nil
	}, fields.PsPeResources)

	Register(&eval.IteratorEvaluator[pe.Sec]{
		Iter: eval.Iterated(func(ctx *eval.Context) []pe.Sec {
			if p := peOf(ctx, fields.PeSections); p != nil {
				return p.Sections
			}
			return nil
		}),
		Attrs: newSectionAttrs(),
	}, fields.PeSections, fields.PsPeSections)
}
