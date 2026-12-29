/*
 * Copyright 2026 by Mostafa Moradian
 * Copyright 2026 by Nedim Sabic Sabic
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
	"math"
	"os"
	"strconv"
	"strings"

	"github.com/rabbitstack/fibratus/internal/ebpf/kernel"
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

// pfKthread is the flag of the kernel threads. The kernel calls it PF_KTHREAD.
const pfKthread = 0x00200000

// sensorPID returns the PID by which the events refer to the sensor.
func sensorPID() uint32 { return kernel.SensorPID() }

// processKiller signals the processes through the pidfd.
type processKiller struct {
	// localPID returns the PID to use in syscalls. It differs from the one in the
	// events if the sensor runs in a PID namespace of its own.
	localPID       func(pid uint32, startBootTime uint64) (uint32, error)
	open           func(pid uint32) (int, error)
	stat           func(pid uint32) (procStat, error)
	inPIDNamespace func(pid uint32) (bool, error)
	signal         func(fd int, sig unix.Signal) error
	closeFD        func(fd int) error
}

// NewProcessKillerOS returns the Linux process killer. The function translates the
// PID of a process to the one by which the sensor knows it.
func NewProcessKillerOS(localPID func(pid uint32, startBootTime uint64) (uint32, error)) ProcessKillerOS {
	return &processKiller{
		localPID:       localPID,
		open:           openPidfd,
		stat:           readProcStat,
		inPIDNamespace: inPIDNamespace,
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

// kill signals the process only if it is still the instance the rule matched on. The
// pidfd is opened before the start time is compared. If the PID belongs to the right
// process by then, so does the pidfd, no matter what happens to the PID afterwards.
func (k *processKiller) kill(kc killContext) error {
	if kc.createdAt == 0 {
		return errors.New("missing process start time")
	}
	pid, err := k.localPID(kc.pid, kc.createdAt)
	if err != nil {
		return err
	}
	if pid <= 1 {
		return errors.New("it is the init process of the PID namespace")
	}

	fd, err := k.open(pid)
	if err != nil {
		if errors.Is(err, unix.ESRCH) {
			return nil
		}
		return fmt.Errorf("opening pidfd: %w", err)
	}
	defer func() {
		_ = k.closeFD(fd)
	}()

	stat, err := k.stat(pid)
	if err != nil {
		// it may still be there, since procfs can hide the processes of other users
		if errors.Is(k.signal(fd, 0), unix.ESRCH) {
			return nil
		}
		return fmt.Errorf("verifying start time: %w", err)
	}
	if stat.startTicks != kc.createdAt/nsecPerTick {
		return errors.New("pid was reused by another process")
	}
	if stat.flags&pfKthread != 0 {
		return errors.New("it is a kernel thread")
	}

	if err := k.signal(fd, unix.SIGKILL); err != nil && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("sending signal: %w", err)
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
			kc.protected = k.isProtected(e.PS)
		}
		kcs = append(kcs, kc)
	}
	return kcs
}

// isProtected determines if the process is critical for the system. The path of the
// executable doesn't tell whether it is the one of the host. That is why the process
// must not run in a container, where everybody can have a program of that path.
func (k *processKiller) isProtected(proc *pstypes.PS) bool {
	if !isCoreDaemon(proc) {
		return false
	}
	pid, err := k.localPID(proc.PID, proc.StartBootTime)
	if err != nil {
		return false
	}
	contained, err := k.inPIDNamespace(pid)
	return err != nil || !contained
}

// isCoreDaemon determines if the process looks like one of the daemons of systemd and
// D-Bus that the system depends on. Without the account, a user could pass for one of
// them by means of a mount namespace.
func isCoreDaemon(proc *pstypes.PS) bool {
	isRoot := proc.Credentials.RealUID == 0
	switch trimInstallPrefix(proc.Exe) {
	case "/lib/systemd/systemd-journald", "/lib/systemd/systemd-logind", "/lib/systemd/systemd-udevd":
		return isRoot
	case "/bin/udevadm":
		// systemd-udevd is a link to it on most distributions
		return isRoot && proc.Name == "systemd-udevd"
	case "/bin/dbus-daemon", "/bin/dbus-broker", "/bin/dbus-broker-launch":
		return isRoot || proc.Username == "messagebus" || proc.Username == "dbus"
	}
	return false
}

// trimInstallPrefix removes /usr or the package directory of the Nix store, which only
// root and the Nix daemon can write to.
func trimInstallPrefix(exe string) string {
	if pkg, ok := strings.CutPrefix(exe, "/nix/store/"); ok {
		if i := strings.IndexByte(pkg, '/'); i > 0 {
			return pkg[i:]
		}
		return exe
	}
	return strings.TrimPrefix(exe, "/usr")
}

func openPidfd(pid uint32) (int, error) {
	if pid > math.MaxInt32 {
		return 0, fmt.Errorf("pid %d is out of range", pid)
	}
	return unix.PidfdOpen(int(pid), 0)
}

func sendSignal(fd int, sig unix.Signal) error {
	return unix.PidfdSendSignal(fd, sig, nil, 0)
}

// procStat holds the fields of /proc/<pid>/stat the killer is interested in.
type procStat struct {
	flags      uint64
	startTicks uint64
}

func readProcStat(pid uint32) (procStat, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return procStat{}, err
	}
	return parseProcStat(data)
}

// parseProcStat parses the /proc/<pid>/stat record. The comm field is parenthesized
// and may itself contain spaces and parentheses, so the field split starts after its
// final delimiter.
func parseProcStat(data []byte) (stat procStat, err error) {
	i := bytes.LastIndexByte(data, ')')
	if i < 0 {
		return stat, errors.New("malformed /proc stat: missing comm")
	}
	fields := bytes.Fields(data[i+1:])
	// flags and starttime are the 9th and the 22nd field, and pid and comm are cut
	if len(fields) < 20 {
		return stat, errors.New("malformed /proc stat: too few fields")
	}
	if stat.flags, err = strconv.ParseUint(string(fields[6]), 10, 64); err != nil {
		return stat, fmt.Errorf("malformed /proc stat flags: %w", err)
	}
	if stat.startTicks, err = strconv.ParseUint(string(fields[19]), 10, 64); err != nil {
		return stat, fmt.Errorf("malformed /proc stat starttime: %w", err)
	}
	return stat, nil
}

// inPIDNamespace reports whether the process runs in a PID namespace below the one of
// the sensor, as it does in a container.
func inPIDNamespace(pid uint32) (bool, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return false, err
	}
	// there is one identifier for every namespace the process is visible in
	_, ids, ok := bytes.Cut(data, []byte("\nNSpid:"))
	if !ok {
		return false, errors.New("malformed /proc status: missing NSpid")
	}
	ids, _, _ = bytes.Cut(ids, []byte("\n"))
	return len(bytes.Fields(ids)) > 1, nil
}
