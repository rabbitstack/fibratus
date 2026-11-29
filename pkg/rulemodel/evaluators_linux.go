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
	"github.com/rabbitstack/fibratus/pkg/eval"
	"net"
	"path/filepath"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
)

// missingEnv is what an environment variable that doesn't exist reads as:
// the empty string.
func missingEnv() (any, bool) { return "", true }

// platformEvaluator returns the evaluator of the fields that are read on Linux
// and aren't shared with the other platforms, or nil if the field isn't one of
// them.
func platformEvaluator(f eval.Field) eval.Evaluator {
	name := f.Name
	switch f.Name {
	case fields.EvtRetval:
		return &eval.Int64Evaluator{Field: name, Get: fromParam(params.Retval, event.Params.GetInt64ByName)}
	case fields.EvtSyscallID:
		return &eval.Uint32Evaluator{Field: name, Get: fromParam(params.SyscallID, event.Params.GetUint32ByName)}

	// the identity is the one of the process state, or the one of
	// the event parameter if the state isn't available
	case fields.PsUID:
		return &eval.Uint32Evaluator{Field: name, Get: always(func(e *event.Event) uint32 {
			if e.PS != nil {
				return e.PS.UID
			}
			return param(e, params.UID, event.Params.GetUint32ByName)
		})}
	case fields.PsGID:
		return &eval.Uint32Evaluator{Field: name, Get: always(func(e *event.Event) uint32 {
			if e.PS != nil {
				return e.PS.GID
			}
			return param(e, params.GID, event.Params.GetUint32ByName)
		})}
	case fields.PsSignal:
		return &eval.Int64Evaluator{Field: name, Get: always(func(e *event.Event) int64 {
			return int64(param(e, params.Signal, event.Params.GetInt32ByName))
		})}
	case fields.PsTargetPID:
		return &eval.Int64Evaluator{Field: name, Get: fromParam(params.TargetProcessID, event.Params.GetInt64ByName)}
	case fields.PsPtraceRequest:
		return &eval.Int64Evaluator{Field: name, Get: fromParam(params.PtraceRequest, event.Params.GetInt64ByName)}
	case fields.PsPrctlOption:
		return &eval.Int64Evaluator{Field: name, Get: fromParam(params.PrctlOption, event.Params.GetInt64ByName)}
	case fields.PsCloneFlags:
		return &eval.Uint64Evaluator{Field: name, Get: fromParam(params.CloneFlags, event.Params.GetUint64ByName)}

	case fields.FilePath:
		return &eval.StringEvaluator{Field: name, Get: always(filePath)}
	case fields.FilePathStem:
		return &eval.StringEvaluator{Field: name, Get: always(func(e *event.Event) string { return pathStem(filePath(e)) })}
	case fields.FileName:
		return &eval.StringEvaluator{Field: name, Get: always(func(e *event.Event) string { return filepath.Base(filePath(e)) })}
	case fields.FileExtension:
		return &eval.StringEvaluator{Field: name, Get: always(func(e *event.Event) string { return filepath.Ext(filePath(e)) })}
	case fields.FilePathTarget:
		return &eval.StringEvaluator{Field: name, Get: always(func(e *event.Event) string { return e.GetParamAsString(params.FileNewPath) })}
	case fields.FileDirFD:
		return &eval.Int64Evaluator{Field: name, Get: fromParam(params.DirFD, event.Params.GetInt64ByName)}
	case fields.FileFD:
		return &eval.Int64Evaluator{Field: name, Get: fromParam(params.FD, event.Params.GetInt64ByName)}
	case fields.FileFlags:
		return &eval.Uint64Evaluator{Field: name, Get: fromParam(params.FileFlags, event.Params.GetUint64ByName)}
	case fields.FileMode:
		return &eval.Uint64Evaluator{Field: name, Get: fromParam(params.FileMode, event.Params.GetUint64ByName)}

	case fields.NetDIP:
		return &eval.IPEvaluator{Field: name, Get: fromParam[net.IP](params.NetDIP, event.Params.GetIPByName)}
	case fields.NetSIP:
		return &eval.IPEvaluator{Field: name, Get: fromParam[net.IP](params.NetSIP, event.Params.GetIPByName)}
	case fields.NetDport:
		return &eval.Uint16Evaluator{Field: name, Get: fromParam(params.NetDport, event.Params.GetUint16ByName)}
	case fields.NetSport:
		return &eval.Uint16Evaluator{Field: name, Get: fromParam(params.NetSport, event.Params.GetUint16ByName)}
	case fields.NetFamily:
		return &eval.Uint16Evaluator{Field: name, Get: fromParam(params.SockFamily, event.Params.GetUint16ByName)}
	case fields.NetUnixPath:
		return &eval.StringEvaluator{Field: name, Get: always(func(e *event.Event) string { return e.GetParamAsString(params.SockPath) })}
	case fields.NetFD:
		return &eval.Int64Evaluator{Field: name, Get: fromParam(params.FD, event.Params.GetInt64ByName)}

	case fields.MemBaseAddress:
		return &eval.Uint64Evaluator{Field: name, Get: fromParam(params.MemBaseAddress, event.Params.GetUint64ByName)}
	case fields.MemRegionSize:
		return &eval.Uint64Evaluator{Field: name, Get: fromParam(params.MemRegionSize, event.Params.GetUint64ByName)}
	case fields.MemProtection:
		return &eval.Uint32Evaluator{Field: name, Get: fromParam(params.MemProtect, event.Params.GetUint32ByName)}
	case fields.MemMmapFlags:
		return &eval.Uint64Evaluator{Field: name, Get: fromParam(params.MmapFlags, event.Params.GetUint64ByName)}
	case fields.MemMmapFD:
		return &eval.Int64Evaluator{Field: name, Get: fromParam(params.FD, event.Params.GetInt64ByName)}
	case fields.MemMmapOffset:
		return &eval.Uint64Evaluator{Field: name, Get: fromParam(params.MmapOffset, event.Params.GetUint64ByName)}
	case fields.MemTargetPID:
		return &eval.Int64Evaluator{Field: name, Get: fromParam(params.TargetProcessID, event.Params.GetInt64ByName)}

	case fields.ThreadTID:
		return &eval.Uint32Evaluator{Field: name, Get: always(func(e *event.Event) uint32 { return e.Tid })}
	case fields.ThreadPID:
		return &eval.Uint32Evaluator{Field: name, Get: always(func(e *event.Event) uint32 { return e.PID })}
	}
	return nil
}

func filePath(e *event.Event) string { return e.GetParamAsString(params.FilePath) }

// pathStem returns the path without the extension.
func pathStem(p string) string {
	n := strings.LastIndexByte(p, '.')
	if n == -1 {
		return p
	}
	return p[:n]
}
