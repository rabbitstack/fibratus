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
	"errors"
	"fmt"
	"runtime"
	"slices"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/features"
	"golang.org/x/sys/unix"
)

// minVersion is the first upstream version with all required features. It only
// serves the error message.
var minVersion = Version{Major: 5, Minor: 18}

// CheckRequirements verifies that the kernel has the features the programs can't
// do without. Otherwise, the verifier would reject the programs with an error
// that is much harder to understand.
func CheckRequirements() error {
	if runtime.GOARCH != "amd64" {
		return fmt.Errorf("eBPF instrumentation requires amd64, got %s", runtime.GOARCH)
	}

	var errs []error
	require := func(what string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", what, err))
		}
	}

	_, err := btf.LoadKernelSpec()
	require("type information", err)
	require("ring buffer", features.HaveMapType(ebpf.RingBuf))
	require("tracing programs", features.HaveProgramType(ebpf.Tracing))
	// The helpers can't be probed for tracing programs. They share the helpers
	// with tracepoints, except for the sleepable ones.
	require("bpf_loop helper", features.HaveProgramHelper(ebpf.TracePoint, asm.FnLoop))
	require("bpf_task_pt_regs helper", features.HaveProgramHelper(ebpf.TracePoint, asm.FnTaskPtRegs))
	require("bpf_copy_from_user_task helper", haveCopyFromUserTask())

	if len(errs) > 0 {
		return fmt.Errorf("kernel %s lacks features available since Linux %d.%d: %w",
			Host(), minVersion.Major, minVersion.Minor, errors.Join(errs...))
	}
	return nil
}

// haveCopyFromUserTask probes the helper by loading a sleepable iterator, the
// only kind of program that calls it.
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

// HasStructMember reports whether a structure of the kernel has the given member. It
// serves the changes in behaviour that no function or tracepoint gives away.
func HasStructMember(name, member string) (bool, error) {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return false, fmt.Errorf("loading kernel type information: %w", err)
	}
	var s *btf.Struct
	if err := spec.TypeByName(name, &s); err != nil {
		if errors.Is(err, btf.ErrNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("looking up struct %s: %w", name, err)
	}
	return slices.ContainsFunc(s.Members, func(m btf.Member) bool { return m.Name == member }), nil
}

// MissingSymbols returns the kernel functions and tracepoints that programs can
// neither attach to nor call, because the type information of the kernel doesn't
// describe them. That is the case if they were renamed, inlined or left out of the
// configuration.
func MissingSymbols(names ...string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return nil, fmt.Errorf("loading kernel type information: %w", err)
	}
	var missing []string
	for _, name := range names {
		var (
			fn         *btf.Func
			tracepoint *btf.Typedef
		)
		if spec.TypeByName(name, &fn) != nil && spec.TypeByName("btf_trace_"+name, &tracepoint) != nil {
			missing = append(missing, name)
		}
	}
	return missing, nil
}
