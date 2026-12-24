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
	"net"
	"path/filepath"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
)

// hasTargetProc tells if the event acts on the process identified by the target
// process id parameter.
func hasTargetProc(e *event.Event) bool {
	switch e.Type {
	case event.Kill, event.Ptrace, event.ProcessVMRead, event.ProcessVMWrite:
		return true
	}
	return false
}

func init() {
	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return ctx.Evt.Params.GetInt64ByName(params.Retval)
		},
		Field: fields.EvtRetval,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.Params.GetUint32ByName(params.SyscallID)
		},
		Field: fields.EvtSyscallID,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.UID
			}
			return ctx.Evt.Params.GetUint32ByName(params.UID)
		},
		Field: fields.PsUID,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.GID
			}
			return ctx.Evt.Params.GetUint32ByName(params.GID)
		},
		Field: fields.PsGID,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return int64(ctx.Evt.Params.GetInt32ByName(params.Signal))
		},
		Field: fields.PsSignal,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return ctx.Evt.Params.GetInt64ByName(params.TargetProcessID)
		},
		Field: fields.PsTargetPID,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return ctx.Evt.Params.GetInt64ByName(params.PtraceRequest)
		},
		Field: fields.PsPtraceRequest,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return ctx.Evt.Params.GetInt64ByName(params.PrctlOption)
		},
		Field: fields.PsPrctlOption,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			return ctx.Evt.Params.GetUint64ByName(params.CloneFlags)
		},
		Field: fields.PsCloneFlags,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.FilePath)
		},
		Field: fields.FilePath,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			p := ctx.Evt.GetParamAsString(params.FilePath)
			if n := strings.LastIndexByte(p, '.'); n != -1 {
				return p[:n]
			}
			return p
		},
		Field: fields.FilePathStem,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return filepath.Base(ctx.Evt.GetParamAsString(params.FilePath))
		},
		Field: fields.FileName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return filepath.Ext(ctx.Evt.GetParamAsString(params.FilePath))
		},
		Field: fields.FileExtension,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.FileNewPath)
		},
		Field: fields.FilePathTarget,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return ctx.Evt.Params.GetInt64ByName(params.DirFD)
		},
		Field: fields.FileDirFD,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return ctx.Evt.Params.GetInt64ByName(params.FD)
		},
		Field: fields.FileFD,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			return ctx.Evt.Params.GetUint64ByName(params.FileFlags)
		},
		Field: fields.FileFlags,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			return ctx.Evt.Params.GetUint64ByName(params.FileMode)
		},
		Field: fields.FileMode,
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

	RegisterEvaluator(&eval.Uint16Evaluator{
		Get: func(ctx *eval.Context) uint16 {
			return ctx.Evt.Params.GetUint16ByName(params.SockFamily)
		},
		Field: fields.NetFamily,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.SockPath)
		},
		Field: fields.NetUnixPath,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return ctx.Evt.Params.GetInt64ByName(params.FD)
		},
		Field: fields.NetFD,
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

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.Params.GetUint32ByName(params.MemProtect)
		},
		Field: fields.MemProtection,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			return ctx.Evt.Params.GetUint64ByName(params.MmapFlags)
		},
		Field: fields.MemMmapFlags,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return ctx.Evt.Params.GetInt64ByName(params.FD)
		},
		Field: fields.MemMmapFD,
	})

	RegisterEvaluator(&eval.Uint64Evaluator{
		Get: func(ctx *eval.Context) uint64 {
			return ctx.Evt.Params.GetUint64ByName(params.MmapOffset)
		},
		Field: fields.MemMmapOffset,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return ctx.Evt.Params.GetInt64ByName(params.TargetProcessID)
		},
		Field: fields.MemTargetPID,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.Tid
		},
		Field: fields.ThreadTID,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			return ctx.Evt.PID
		},
		Field: fields.ThreadPID,
	})
}
