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

package yara

import (
	"path/filepath"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/ntstatus"
	"github.com/rabbitstack/fibratus/pkg/util/signature"
	"github.com/rabbitstack/fibratus/pkg/yara/client"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const programName = "fibratus-scanner.exe"

// systemPID is the process identifier of the kernel.
const systemPID = 4

// minViewSize is the size of the smallest section view that gets scanned.
const minViewSize = 4096

// EventTypes returns the events that can call for a scan. The end of a process
// is needed to forget about it.
func (*Scanner) EventTypes() []event.Type {
	return []event.Type{
		event.CreateProcess,
		event.TerminateProcess,
		event.LoadModule,
		event.CreateFile,
		event.MapViewOfSection,
		event.VirtualAlloc,
		event.RegSetValue,
	}
}

// signal decides whether the event calls for a scan, and of what.
func (s *Scanner) signal(e *event.Event) (signal, bool) {
	switch e.Type {
	case event.CreateProcess:
		return signal{target: client.Target{PID: e.Params.GetPid()}, scans: procScans}, true
	case event.LoadModule:
		return s.moduleSignal(e)
	case event.CreateFile:
		return s.fileSignal(e)
	case event.VirtualAlloc:
		return s.allocSignal(e)
	case event.MapViewOfSection:
		return s.mapSignal(e)
	case event.RegSetValue:
		return s.registrySignal(e)
	}
	return signal{}, false
}

// moduleSignal selects the process that loads an unsigned or untrusted module,
// or that loads a module from unbacked memory.
func (s *Scanner) moduleSignal(e *event.Event) (signal, bool) {
	if s.config.ShouldSkipFile(e.GetParamAsString(params.ModulePath)) {
		return signal{}, false
	}
	sign := signature.GetSignatures().GetSignature(e.SignatureKey())
	untrusted := sign != nil && (!sign.Exists() || !sign.IsTrusted())
	if !untrusted && (e.Callstack.IsEmpty() || !e.Callstack.ContainsUnbacked()) {
		return signal{}, false
	}
	return signal{target: client.Target{PID: e.PID}, scans: moduleScans}, true
}

// fileSignal selects dropped programs, libraries, drivers and alternate data streams.
func (s *Scanner) fileSignal(e *event.Event) (signal, bool) {
	if s.config.SkipFiles || e.IsOpenDisposition() {
		return signal{}, false
	}
	// Failed opens have no disposition, and programs that search for a library
	// cause many of them. They would take the place of other signals.
	if !ntstatus.IsSuccess(e.Params.GetUint32ByName(params.NTStatus)) {
		return signal{}, false
	}
	path := e.GetParamAsString(params.FilePath)
	if s.config.ShouldSkipFile(path) || (e.PS != nil && s.config.ShouldSkipProcess(e.PS.ExePath())) {
		return signal{}, false
	}
	target := client.Target{Path: path}
	switch {
	case isPE(e, path):
		return signal{target: target, scans: fileScans}, true
	case strings.LastIndexByte(path, ':') > 2: // the first one follows the drive letter
		return signal{target: target, scans: streamScans}, true
	}
	return signal{}, false
}

func isPE(e *event.Event, path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".exe", ".dll", ".sys":
		return true
	}
	return e.Params.GetBoolByName(params.FileIsExecutable) ||
		e.Params.GetBoolByName(params.FileIsDLL) ||
		e.Params.GetBoolByName(params.FileIsDriver)
}

// allocSignal selects the process that got memory that is writable and executable.
func (s *Scanner) allocSignal(e *event.Event) (signal, bool) {
	if s.config.SkipAllocs || e.PID == systemPID ||
		e.Params.GetUint32ByName(params.MemProtect) != windows.PAGE_EXECUTE_READWRITE {
		return signal{}, false
	}
	pid := e.Params.GetPid()
	return signal{target: client.Target{PID: pid}, pid: pid, scans: allocScans, once: s.rwxs}, !s.isMatched(s.rwxs, pid)
}

// mapSignal selects the file or the process with a suspicious section view.
func (s *Scanner) mapSignal(e *event.Event) (signal, bool) {
	pid := e.Params.GetPid()
	prot := e.Params.GetUint32ByName(params.MemProtect)
	if s.config.SkipMmaps || pid == systemPID ||
		e.Params.GetUint64ByName(params.FileViewSize) < minViewSize ||
		prot&sys.SectionRX == 0 || prot&sys.SectionRWX == 0 ||
		s.isMatched(s.mmaps, pid) {
		return signal{}, false
	}
	sig := signal{pid: pid, scans: mmapScans, once: s.mmaps}
	path := e.GetParamAsString(params.FilePath)
	if path == "" {
		sig.target.PID = pid
		return sig, pid != 0
	}
	sig.target.Path = path
	return sig, !s.config.ShouldSkipFile(path)
}

// registrySignal selects binary registry values.
func (s *Scanner) registrySignal(e *event.Event) (signal, bool) {
	if s.config.SkipRegistry || e.Params.GetUint32ByName(params.RegValueType) != registry.BINARY ||
		(e.PS != nil && s.config.ShouldSkipProcess(e.PS.ExePath())) {
		return signal{}, false
	}
	p := e.Params.GetByName(params.RegData)
	if p.IsNull() || p.Value.Kind() != params.KindBytes || len(p.Value.Bytes()) == 0 {
		return signal{}, false
	}
	return signal{target: client.Target{Data: p.Value.Bytes()}, scans: registryScans}, true
}

// resolveProcess adds the start time to the target. It returns false if the
// process shouldn't be scanned.
func (s *Scanner) resolveProcess(sig *signal) bool {
	pid := sig.target.PID
	// the rules are in the memory of the sensor and would match there
	if pid == s.self {
		return false
	}
	proc, ok := s.psnap.Find(pid)
	if !ok {
		return true
	}
	sig.target.StartTime = proc.StartTime
	return !s.config.ShouldSkipProcess(proc.ExePath())
}

func (s *Scanner) isAlive(pid uint32) bool {
	_, ok := s.psnap.Contains(pid)
	return ok
}
