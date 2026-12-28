//go:build linux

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

package kernel

import (
	"fmt"
	"os"
	"sync/atomic"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"golang.org/x/sys/unix"
)

// The inode numbers the kernel reserves for the namespaces it boots with.
const (
	initialPIDNamespace  = 0xeffffffc
	initialUserNamespace = 0xeffffffd
)

// sensorPID is the identifier of the sensor in the initial PID namespace. It is zero
// until the sensor was identified.
var sensorPID atomic.Uint32

// PIDNamespace returns the inode number of the PID namespace the sensor runs in, or zero
// if it can't be told.
func PIDNamespace() uint32 {
	var ns unix.Stat_t
	if err := unix.Stat("/proc/self/ns/pid", &ns); err != nil {
		return 0
	}
	return uint32(ns.Ino)
}

// InInitialPIDNamespace reports whether the sensor runs in the initial PID namespace.
// In there, it knows the processes by the identifiers that the kernel reports.
func InInitialPIDNamespace() bool { return PIDNamespace() == initialPIDNamespace }

// InUserNamespace reports whether the sensor runs in another user namespace than the
// initial one. In there, its capabilities don't count for the kernel as a whole.
func InUserNamespace() bool {
	var ns unix.Stat_t
	return unix.Stat("/proc/self/ns/user", &ns) == nil && ns.Ino != initialUserNamespace
}

// SensorPID returns the PID of the sensor in the initial PID namespace, which is the
// one that the kernel reports. If the sensor runs in a container, it differs from the
// result of os.Getpid, and IdentifySensor has to find it out first.
func SensorPID() uint32 {
	if pid := sensorPID.Load(); pid != 0 {
		return pid
	}
	return uint32(os.Getpid())
}

// IdentifySensor makes SensorPID return the correct identifier in containers too. There,
// a process can't learn from the file system what it is called on the outside, but the
// programs that it runs in the kernel can tell.
func IdentifySensor() error {
	if InInitialPIDNamespace() {
		return nil
	}
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:  ebpf.Syscall,
		Flags: unix.BPF_F_SLEEPABLE, // the kernel insists on it
		Instructions: asm.Instructions{
			asm.FnGetCurrentPidTgid.Call(),
			asm.RSh.Imm(asm.R0, 32),
			asm.Return(),
		},
	})
	if err != nil {
		return fmt.Errorf("identifying the sensor: %w", err)
	}
	defer prog.Close()
	pid, err := prog.Run(nil)
	if err != nil {
		return fmt.Errorf("identifying the sensor: %w", err)
	}
	sensorPID.Store(pid)
	return nil
}
