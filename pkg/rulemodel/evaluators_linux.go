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
				return ps.Credentials.RealUID
			}
			return ctx.Evt.Params.GetUint32ByName(params.UID)
		},
		Field: fields.PsUID,
	})

	RegisterEvaluator(&eval.Uint32Evaluator{
		Get: func(ctx *eval.Context) uint32 {
			if ps := ctx.Evt.PS; ps != nil {
				return ps.Credentials.RealGID
			}
			return ctx.Evt.Params.GetUint32ByName(params.GID)
		},
		Field: fields.PsGID,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.Signal)
		},
		Field: fields.PsSignal,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return ctx.Evt.Params.GetInt64ByName(params.TargetProcessID)
		},
		Field: fields.PsTargetPID,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.PtraceRequest)
		},
		Field: fields.PsPtraceRequest,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.PrctlOption)
		},
		Field: fields.PsPrctlOption,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return identifier(ctx.Evt, params.NewUID)
		},
		Field: fields.PsSetuidUID,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return identifier(ctx.Evt, params.NewEUID)
		},
		Field: fields.PsSetuidEUID,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return identifier(ctx.Evt, params.NewSUID)
		},
		Field: fields.PsSetuidSUID,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return identifier(ctx.Evt, params.NewGID)
		},
		Field: fields.PsSetgidGID,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return identifier(ctx.Evt, params.NewEGID)
		},
		Field: fields.PsSetgidEGID,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return identifier(ctx.Evt, params.NewSGID)
		},
		Field: fields.PsSetgidSGID,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.GetFlagsAsSlice(params.CapEffective)
		},
		Field: fields.PsCapsetEffective,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.GetFlagsAsSlice(params.CapPermitted)
		},
		Field: fields.PsCapsetPermitted,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.GetFlagsAsSlice(params.CapInheritable)
		},
		Field: fields.PsCapsetInheritable,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.SeccompOperation)
		},
		Field: fields.PsSeccompOperation,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.GetFlagsAsSlice(params.SeccompFlags)
		},
		Field: fields.PsSeccompFlags,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.KeyctlOperation)
		},
		Field: fields.PsKeyctlOperation,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.GetFlagsAsSlice(params.CloneFlags)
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
			if ctx.Evt.Type == event.Symlink {
				return ctx.Evt.GetParamAsString(params.LinkTarget)
			}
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

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return ctx.Evt.Params.GetInt64ByName(params.NewFD)
		},
		Field: fields.FileFDTarget,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.GetFlagsAsSlice(params.FileFlags)
		},
		Field: fields.FileFlags,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.FileMode)
		},
		Field: fields.FileMode,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return identifier(ctx.Evt, params.FileUID)
		},
		Field: fields.FileUID,
	})

	RegisterEvaluator(&eval.Int64Evaluator{
		Get: func(ctx *eval.Context) int64 {
			return identifier(ctx.Evt, params.FileGID)
		},
		Field: fields.FileGID,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.MountSource)
		},
		Field: fields.MountSource,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.MountTarget)
		},
		Field: fields.MountTarget,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.MountType)
		},
		Field: fields.MountType,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.GetFlagsAsSlice(params.MountFlags)
		},
		Field: fields.MountFlags,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.ModuleName)
		},
		Field: fields.ModuleName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.ModuleParams)
		},
		Field: fields.ModuleParams,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.BPFCmd)
		},
		Field: fields.BPFCmd,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.BPFProgType)
		},
		Field: fields.BPFProgType,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.BPFProgName)
		},
		Field: fields.BPFProgName,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.BPFMapType)
		},
		Field: fields.BPFMapType,
	})

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.BPFMapName)
		},
		Field: fields.BPFMapName,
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
			return ctx.Evt.GetParamAsString(params.SockFamily)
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

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.GetFlagsAsSlice(params.MemProtect)
		},
		Field: fields.MemProtection,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.GetFlagsAsSlice(params.OldProtect)
		},
		Field: fields.MemProtectionOld,
	})

	RegisterEvaluator(&eval.StringSliceEvaluator{
		Get: func(ctx *eval.Context) []string {
			return ctx.Evt.GetFlagsAsSlice(params.MmapFlags)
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

	RegisterEvaluator(&eval.StringEvaluator{
		Get: func(ctx *eval.Context) string {
			return ctx.Evt.GetParamAsString(params.MemfdName)
		},
		Field: fields.MemfdName,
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

// identifier returns the user or group identifier from the parameter, or -1 if the event
// has no such parameter. Zero would be taken for root.
func identifier(evt *event.Event, name string) int64 {
	i := evt.Params.Index(name)
	if !evt.Params.Has(i) {
		return -1
	}
	return evt.Params.GetInt64(i)
}
