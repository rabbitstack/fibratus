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

package probe

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/ps"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
)

// startTimeTolerance is the tolerance when comparing the process start time
// from the event with the creation time of the live process.
const startTimeTolerance = 2 * time.Second

// errPIDReused indicates the pid now belongs to a different process.
var errPIDReused = errors.New("pid was reused by another process")

// protectedProcesses are the critical system processes that are never
// terminated, since killing them takes down the whole machine. They are
// matched by the full image path, because the name is attacker controlled.
var protectedProcesses = func() map[string]struct{} {
	dir, err := windows.GetSystemDirectory()
	if err != nil || dir == "" {
		dir = `C:\Windows\System32`
	}
	m := make(map[string]struct{}, 6)
	for _, n := range []string{"smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe"} {
		m[strings.ToLower(dir+`\`+n)] = struct{}{}
	}
	return m
}()

// protectedNames are the base names of the protected processes. They are only
// consulted when the image path is unknown, so the killer errs on the safe side.
var protectedNames = map[string]struct{}{
	"smss.exe":     {},
	"csrss.exe":    {},
	"wininit.exe":  {},
	"winlogon.exe": {},
	"services.exe": {},
	"lsass.exe":    {},
}

// isProtected determines if the process is critical for the system.
func (kc killContext) isProtected() bool {
	if kc.pid == 4 {
		return true
	}
	if kc.exe == "" {
		_, ok := protectedNames[strings.ToLower(kc.name)]
		return ok
	}
	_, ok := protectedProcesses[strings.ToLower(kc.exe)]
	return ok
}

// processKiller terminates the processes from userspace.
type processKiller struct {
	// psnap provides the state of the processes the events refer to
	psnap ps.Snapshotter
	// terminate terminates the process. It returns errPIDReused if the
	// start time doesn't match, and nil if the process doesn't exist anymore
	terminate func(pid uint32, createdAt uint64) error
}

// NewProcessKillerOS returns the Windows process killer.
func NewProcessKillerOS(psnap ps.Snapshotter) ProcessKillerOS {
	return &processKiller{psnap: psnap, terminate: terminateProcess}
}

// Kill terminates the processes one by one.
func (p *processKiller) Kill(kcs []killContext) ([]uint32, []uint32) {
	var failedPids, killedPids []uint32
	for _, kc := range kcs {
		if err := p.terminate(kc.pid, kc.createdAt); err != nil {
			log.Warnf("unable to kill process %s (pid %d): %v", kc.name, kc.pid, err)
			failedPids = append(failedPids, kc.pid)
			continue
		}
		killedPids = append(killedPids, kc.pid)
	}
	return failedPids, killedPids
}

// getProcesses selects the unique processes from the matched events. For the
// process creation, the target is the created process rather than the parent. The
// process hollowed by the remote unmap is selected along with its injector.
func (p *processKiller) getProcesses(events []*event.Event) []killContext {
	kcs := make([]killContext, 0, len(events))
	for _, e := range events {
		var kc killContext
		if e.IsCreateProcess() {
			pid := e.Params.GetPid()
			if pid == 0 {
				continue
			}
			kc = killContext{
				pid:       pid,
				name:      e.Params.GetStringByName(params.ProcessName),
				exe:       e.Params.GetStringByName(params.Exe),
				createdAt: uint64(e.Timestamp),
			}
		} else {
			kc = killContext{pid: e.PID}
			if e.PS != nil && !e.PS.StartTime.IsZero() {
				kc.name, kc.exe, kc.createdAt = e.PS.Name, e.PS.Exe, uint64(e.PS.StartTime.UnixNano())
			}
		}
		if !containsPid(kcs, kc.pid) {
			kcs = append(kcs, kc)
		}
		if kc, ok := p.unmappedProcess(e); ok && !containsPid(kcs, kc.pid) {
			kcs = append(kcs, kc)
		}
	}
	return kcs
}

// unmappedProcess returns the process whose view was unmapped by another process.
// Unlike the event originators, the process that can't be identified is spared.
func (p *processKiller) unmappedProcess(e *event.Event) (killContext, bool) {
	if !e.IsUnmapViewOfSection() {
		return killContext{}, false
	}
	pid := e.Params.GetPid()
	if pid == 0 || pid == e.PID {
		return killContext{}, false
	}
	proc, ok := p.psnap.Contains(pid)
	// the process that started after the unmap reused the pid
	if !ok || proc.StartTime.IsZero() || proc.StartTime.After(e.Time()) {
		return killContext{}, false
	}
	return killContext{pid: pid, name: proc.Name, exe: proc.Exe, createdAt: uint64(proc.StartTime.UnixNano())}, true
}

// terminateProcess terminates the process, provided that the creation time of the
// live process matches the expected start time. The unknown start time is not verified.
// Terminating the process that doesn't exist is not considered an error.
func terminateProcess(pid uint32, createdAt uint64) error {
	proc, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			return nil
		}
		return fmt.Errorf("couldn't open pid %d for termination: %w", pid, err)
	}
	defer func() { _ = windows.CloseHandle(proc) }()

	if createdAt != 0 {
		var creation, exit, kernel, user windows.Filetime
		if err := windows.GetProcessTimes(proc, &creation, &exit, &kernel, &user); err == nil {
			diff := creation.Nanoseconds() - int64(createdAt)
			if diff < 0 {
				diff = -diff
			}
			if time.Duration(diff) > startTimeTolerance {
				return errPIDReused
			}
		}
	}

	if err := windows.TerminateProcess(proc, 1); err != nil {
		return fmt.Errorf("failed to kill pid %d: %w", pid, err)
	}
	return nil
}
