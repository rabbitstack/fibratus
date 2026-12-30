/*
 * Copyright 2026 by Mostafa Moradian
 * https://www.fibratus.io
 * All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 *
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
	"bytes"
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// userHZ is the tick rate in which /proc/<pid>/stat expresses the process start
// time. The kernel derives that field from task->start_boottime through
// nsec_to_clock_t, so dividing the captured nanoseconds by the same tick length
// reproduces it exactly.
const userHZ = uint64(100)

const nsecPerTick = uint64(1_000_000_000) / userHZ

// isProtected determines if the process is critical for the system.
// The kthreadd is the parent of all kernel threads.
func (kc killContext) isProtected() bool {
	return kc.pid == 2
}

// processKiller signals the processes through the pidfd.
type processKiller struct {
	open           func(pid uint32) (int, error)
	readStartTicks func(pid uint32) (uint64, error)
	signal         func(fd int, sig unix.Signal) error
	closeFD        func(fd int) error
}

// NewProcessKillerOS returns the Linux process killer.
func NewProcessKillerOS() ProcessKillerOS {
	return &processKiller{
		open:           openPidfd,
		readStartTicks: readProcStartTicks,
		signal:         sendSignal,
		closeFD:        unix.Close,
	}
}

// Kill sends SIGKILL to the processes one by one.
func (k *processKiller) Kill(kcs []killContext) ([]uint32, []uint32) {
	var failedPids, killedPids []uint32
	for _, kc := range kcs {
		if err := k.kill(kc); err != nil {
			log.Warnf("unable to kill process %s (pid %d): %v", kc.name, kc.pid, err)
			failedPids = append(failedPids, kc.pid)
			continue
		}
		killedPids = append(killedPids, kc.pid)
	}
	return failedPids, killedPids
}

// kill signals the process only if it is still the instance the rule matched
// on. The pidfd pins the process identifier for as long as it is open, so the
// identifier cannot be recycled between the start time comparison and the
// delivery of the signal.
func (k *processKiller) kill(kc killContext) error {
	if kc.createdAt == 0 {
		return errors.New("missing process start time")
	}

	fd, err := k.open(kc.pid)
	if err != nil {
		if isGone(err) {
			return nil
		}
		return fmt.Errorf("couldn't pin pid %d for termination: %w", kc.pid, err)
	}
	defer func() {
		_ = k.closeFD(fd)
	}()

	ticks, err := k.readStartTicks(kc.pid)
	if err != nil {
		if isGone(err) {
			return nil
		}
		return fmt.Errorf("couldn't revalidate pid %d: %w", kc.pid, err)
	}
	if ticks != kc.createdAt/nsecPerTick {
		return fmt.Errorf("pid %d identity does not match the captured start time", kc.pid)
	}

	if err := k.signal(fd, unix.SIGKILL); err != nil {
		if isGone(err) {
			return nil
		}
		return fmt.Errorf("failed to kill pid %d: %w", kc.pid, err)
	}
	return nil
}

// getProcesses resolves the distinct process instances the rule matched on.
// Clone events already carry the child identity, so the event process
// identifier always designates the process the rule fired for.
func (k *processKiller) getProcesses(events []*event.Event) []killContext {
	kcs := make([]killContext, 0, len(events))
	for _, e := range events {
		if e == nil || containsPid(kcs, e.PID) {
			continue
		}
		kc := killContext{pid: e.PID, createdAt: e.GetParamAsUint64(params.StartBootTime)}
		if e.PS != nil {
			kc.name = e.PS.Name
			if kc.createdAt == 0 {
				kc.createdAt = e.PS.StartBootTime
			}
		}
		kcs = append(kcs, kc)
	}
	return kcs
}

// newKillContext identifies the process by its state.
func newKillContext(proc *pstypes.PS) killContext {
	return killContext{pid: proc.PID, name: proc.Name, createdAt: proc.StartBootTime}
}

func openPidfd(pid uint32) (int, error) {
	if pid > (^uint32(0) >> 1) {
		return 0, fmt.Errorf("pid %d is out of range", pid)
	}
	return unix.PidfdOpen(int(pid), 0)
}

func sendSignal(fd int, sig unix.Signal) error {
	return unix.PidfdSendSignal(fd, sig, nil, 0)
}

func readProcStartTicks(pid uint32) (uint64, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	return parseProcStatStartTicks(data)
}

// parseProcStatStartTicks extracts the starttime field from a /proc/<pid>/stat
// record. The comm field is parenthesized and may itself contain spaces and
// parentheses, so the field split starts after its final delimiter.
func parseProcStatStartTicks(stat []byte) (uint64, error) {
	i := bytes.LastIndexByte(stat, ')')
	if i < 0 {
		return 0, errors.New("malformed /proc stat: missing comm")
	}
	fields := bytes.Fields(stat[i+1:])
	// starttime is the 22nd field, which is index 19 once pid and comm are cut
	if len(fields) < 20 {
		return 0, errors.New("malformed /proc stat: too few fields")
	}
	ticks, err := strconv.ParseUint(string(fields[19]), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("malformed /proc stat starttime: %w", err)
	}
	return ticks, nil
}

func isGone(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ESRCH)
}
