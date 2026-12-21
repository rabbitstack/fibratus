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

package ebpf

import (
	"errors"
	"fmt"
	"os"
	"runtime"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
	"golang.org/x/sys/unix"
)

// minKernelVersion is the oldest mainline kernel offering all the features the
// programs need. It is only used in error messages, because distributions
// backport features without changing the version.
const minKernelVersion = "5.18"

const kernelBTFPath = "/sys/kernel/btf/vmlinux"

// checkFeatures verifies the kernel offers everything the programs depend on.
// Without it, the verifier would reject the programs with a much less helpful
// error.
func checkFeatures() error {
	if runtime.GOARCH != "amd64" {
		return fmt.Errorf("eBPF instrumentation requires amd64, got %s", runtime.GOARCH)
	}

	var errs []error
	require := func(what string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", what, err))
		}
	}

	_, err := os.Stat(kernelBTFPath)
	require("kernel BTF", err)
	require("ring buffer", features.HaveMapType(ebpf.RingBuf))
	require("tracing programs", features.HaveProgramType(ebpf.Tracing))
	// The helpers can't be probed for tracing programs. They share the helpers
	// with tracepoints, except for the sleepable ones.
	require("bpf_loop helper", features.HaveProgramHelper(ebpf.TracePoint, asm.FnLoop))
	require("bpf_task_pt_regs helper", features.HaveProgramHelper(ebpf.TracePoint, asm.FnTaskPtRegs))
	require("bpf_copy_from_user_task helper", haveCopyFromUserTask())

	if len(errs) > 0 {
		return fmt.Errorf("kernel %s lacks features available since Linux %s: %w",
			kernelRelease(), minKernelVersion, errors.Join(errs...))
	}
	return nil
}

// haveCopyFromUserTask probes the helper by loading an iterator, the only kind
// of program we call it from.
func haveCopyFromUserTask() error {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:       ebpf.Tracing,
		AttachType: ebpf.AttachTraceIter,
		AttachTo:   "task",
		Flags:      unix.BPF_F_SLEEPABLE,
		License:    "GPL",
		Instructions: asm.Instructions{
			// the task is the second field of the iterator context
			asm.LoadMem(asm.R4, asm.R1, 8, asm.DWord),
			asm.JNE.Imm(asm.R4, 0, "copy"),
			asm.Ja.Label("exit"),
			asm.Mov.Reg(asm.R1, asm.R10).WithSymbol("copy"),
			asm.Add.Imm(asm.R1, -8),
			asm.Mov.Imm(asm.R2, 8),
			asm.Mov.Imm(asm.R3, 0),
			asm.Mov.Imm(asm.R5, 0),
			asm.FnCopyFromUserTask.Call(),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
			asm.Return(),
		},
	})
	if err != nil {
		return err
	}
	return prog.Close()
}

func kernelRelease() string {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return "unknown"
	}
	return unix.ByteSliceToString(uts.Release[:])
}
