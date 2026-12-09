//go:build linux

/*
 * Copyright 2026 by Mostafa Moradian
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
	"io"
	"os"
	"slices"
	"strings"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
	"github.com/rabbitstack/fibratus/internal/ebpf/bpf"
	"github.com/rabbitstack/fibratus/pkg/event"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// loader owns the kernel objects: collections, maps and links. It is not safe
// for concurrent use.
type loader struct {
	exec  bpf.ExecveObjects
	exit  bpf.ExitObjects
	clone bpf.CloneObjects
	iter  bpf.ProciterObjects
	file  bpf.FileObjects
	net   bpf.NetObjects
	mem   bpf.MemObjects
	ctl   bpf.CtlObjects

	links   []link.Link
	objects []io.Closer
}

// loadCollections loads every program into the kernel. The execve collection
// owns the maps, which the remaining collections share.
func loadCollections() (*loader, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("removing memlock: %w", err)
	}

	l := &loader{}
	var opts ebpf.CollectionOptions

	collections := []struct {
		name string
		spec func() (*ebpf.CollectionSpec, error)
		objs io.Closer
	}{
		{"execve", bpf.LoadExecve, &l.exec},
		{"exit", bpf.LoadExit, &l.exit},
		{"clone", bpf.LoadClone, &l.clone},
		{"prociter", bpf.LoadProciter, &l.iter},
		{"file", bpf.LoadFile, &l.file},
		{"net", bpf.LoadNet, &l.net},
		{"mem", bpf.LoadMem, &l.mem},
		{"ctl", bpf.LoadCtl, &l.ctl},
	}
	for i, c := range collections {
		spec, err := c.spec()
		if err != nil {
			return nil, errors.Join(fmt.Errorf("loading %s collection spec: %w", c.name, err), l.Close())
		}
		if err := spec.LoadAndAssign(c.objs, &opts); err != nil {
			return nil, errors.Join(fmt.Errorf("loading %s objects: %w", c.name, err), l.Close())
		}
		// replaced maps are duplicated per collection, so every collection
		// is closed in full
		l.objects = append(l.objects, c.objs)
		if i == 0 {
			opts.MapReplacements = sharedMaps(&l.exec)
		}
	}

	return l, nil
}

func (l *loader) eventsMap() *ebpf.Map { return l.exec.Events }

func (l *loader) dropCount() (uint64, error) {
	var key uint32
	var drops uint64
	if l.exec.DropCount == nil {
		return 0, errors.New("missing drop counter map")
	}
	err := l.exec.DropCount.Lookup(&key, &drops)
	return drops, err
}

// setEnabledTypes tells the programs which event types to emit.
func (l *loader) setEnabledTypes(types map[event.Type]bool) error {
	if l.exec.Enabled == nil {
		return errors.New("missing enabled map")
	}
	for typ := event.Unknown + 1; typ < event.MaxEvent; typ++ {
		key := uint32(typ)
		var val uint8
		if types[typ] {
			val = 1
		}
		if err := l.exec.Enabled.Put(&key, &val); err != nil {
			return fmt.Errorf("enabling %s: %w", typ, err)
		}
	}
	return nil
}

// syscallsGroup is the tracefs group hosting raw syscall tracepoints.
const syscallsGroup = "syscalls"

// tracepoint describes a syscall tracepoint attachment.
type tracepoint struct {
	name     string
	prog     *ebpf.Program
	optional bool
}

// syscallTracepoints returns the syscall tracepoints required by the enabled
// event types. Process lifecycle tracepoints are always required, as the
// process state depends on them.
func (l *loader) syscallTracepoints(types map[event.Type]bool) []tracepoint {
	type tp = tracepoint
	tracepoints := []tp{
		{"sys_enter_execve", l.exec.HandleSysEnterExecve, false},
		{"sys_exit_execve", l.exec.HandleSysExitExecve, false},
		{"sys_enter_execveat", l.exec.HandleSysEnterExecveat, false},
		{"sys_exit_execveat", l.exec.HandleSysExitExecveat, false},
		{"sys_enter_clone", l.clone.HandleSysEnterClone, false},
		{"sys_exit_clone", l.clone.HandleSysExitClone, false},
		{"sys_enter_clone3", l.clone.HandleSysEnterClone3, false},
		{"sys_exit_clone3", l.clone.HandleSysExitClone3, false},
		// fork/vfork are legacy wrappers. libc uses clone/clone3, and some
		// kernels refuse a perf link on these syscall tracepoints.
		{"sys_enter_fork", l.clone.HandleSysEnterFork, true},
		{"sys_exit_fork", l.clone.HandleSysExitFork, true},
		{"sys_enter_vfork", l.clone.HandleSysEnterVfork, true},
		{"sys_exit_vfork", l.clone.HandleSysExitVfork, true},
	}
	if types[event.Openat] || types[event.Unlink] || types[event.Rename] {
		// Legacy variants (open, unlink, rename) follow the fork/vfork
		// precedent: some kernels refuse perf links on them.
		tracepoints = append(tracepoints,
			tp{"sys_enter_open", l.file.HandleSysEnterOpen, true},
			tp{"sys_exit_open", l.file.HandleSysExitOpen, true},
			tp{"sys_enter_openat", l.file.HandleSysEnterOpenat, false},
			tp{"sys_exit_openat", l.file.HandleSysExitOpenat, false},
			tp{"sys_enter_openat2", l.file.HandleSysEnterOpenat2, false},
			tp{"sys_exit_openat2", l.file.HandleSysExitOpenat2, false},
			tp{"sys_enter_unlink", l.file.HandleSysEnterUnlink, true},
			tp{"sys_exit_unlink", l.file.HandleSysExitUnlink, true},
			tp{"sys_enter_unlinkat", l.file.HandleSysEnterUnlinkat, false},
			tp{"sys_exit_unlinkat", l.file.HandleSysExitUnlinkat, false},
			tp{"sys_enter_rename", l.file.HandleSysEnterRename, true},
			tp{"sys_exit_rename", l.file.HandleSysExitRename, true},
			tp{"sys_enter_renameat", l.file.HandleSysEnterRenameat, false},
			tp{"sys_exit_renameat", l.file.HandleSysExitRenameat, false},
			tp{"sys_enter_renameat2", l.file.HandleSysEnterRenameat2, false},
			tp{"sys_exit_renameat2", l.file.HandleSysExitRenameat2, false},
		)
	}
	if types[event.Connect] || types[event.Accept] {
		tracepoints = append(tracepoints,
			tp{"sys_enter_connect", l.net.HandleSysEnterConnect, false},
			tp{"sys_exit_connect", l.net.HandleSysExitConnect, false},
			tp{"sys_enter_accept", l.net.HandleSysEnterAccept, false},
			tp{"sys_exit_accept", l.net.HandleSysExitAccept, false},
			tp{"sys_enter_accept4", l.net.HandleSysEnterAccept4, false},
			tp{"sys_exit_accept4", l.net.HandleSysExitAccept4, false},
		)
	}
	if types[event.Mmap] || types[event.ProcessVMRead] || types[event.ProcessVMWrite] {
		tracepoints = append(tracepoints,
			tp{"sys_enter_mmap", l.mem.HandleSysEnterMmap, false},
			tp{"sys_exit_mmap", l.mem.HandleSysExitMmap, false},
			tp{"sys_enter_process_vm_readv", l.mem.HandleSysEnterProcessVmReadv, false},
			tp{"sys_exit_process_vm_readv", l.mem.HandleSysExitProcessVmReadv, false},
			tp{"sys_enter_process_vm_writev", l.mem.HandleSysEnterProcessVmWritev, false},
			tp{"sys_exit_process_vm_writev", l.mem.HandleSysExitProcessVmWritev, false},
		)
	}
	return tracepoints
}

// tracingPrograms returns the BTF tracing programs required by the enabled
// event types.
func (l *loader) tracingPrograms(types map[event.Type]bool) []tracepoint {
	// Successful clones and exits are captured from scheduler tracepoints.
	// Clone syscall exit tracepoints fire in the parent, and exit/exit_group
	// never return, so their exit tracepoints never fire.
	programs := []tracepoint{
		{name: "sched_process_fork", prog: l.clone.HandleSchedProcessFork},
		{name: "sched_process_exit", prog: l.exit.HandleSchedProcessExit},
	}
	// kill/ptrace/prctl read arguments from pt_regs at tp_btf/sys_exit, which
	// fires on every system call, so it is only attached on demand
	if types[event.Kill] || types[event.Ptrace] || types[event.Prctl] {
		programs = append(programs, tracepoint{name: "sys_exit", prog: l.ctl.HandleSysExit})
	}
	return programs
}

// attachPrograms attaches the live-capture programs. They feed the ring buffer
// continuously, in contrast to the one-shot iter/task program run by
// runTaskIterator.
func (l *loader) attachPrograms(types map[event.Type]bool) error {
	for _, t := range l.syscallTracepoints(types) {
		if t.prog == nil {
			return fmt.Errorf("missing program for %s/%s", syscallsGroup, t.name)
		}
		lnk, err := link.Tracepoint(syscallsGroup, t.name, t.prog, nil)
		if err != nil {
			if t.optional && isAttachUnavailable(err) {
				log.Warnf("skipping optional %s/%s: %v", syscallsGroup, t.name, err)
				continue
			}
			return fmt.Errorf("attaching %s/%s: %w", syscallsGroup, t.name, err)
		}
		l.links = append(l.links, lnk)
	}

	for _, t := range l.tracingPrograms(types) {
		if t.prog == nil {
			return fmt.Errorf("missing %s program", t.name)
		}
		lnk, err := link.AttachTracing(link.TracingOptions{Program: t.prog})
		if err != nil {
			return fmt.Errorf("attaching %s: %w", t.name, err)
		}
		l.links = append(l.links, lnk)
	}
	return nil
}

// isAttachUnavailable reports whether the error means the kernel doesn't offer
// the tracepoint, as opposed to rejecting the program.
func isAttachUnavailable(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOENT) || errors.Is(err, os.ErrPermission) || errors.Is(err, os.ErrNotExist) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "permission denied") || strings.Contains(msg, "no such file")
}

// runTaskIterator runs the iter/task program to completion.
func (l *loader) runTaskIterator() error {
	if l.iter.DumpTask == nil {
		return errors.New("missing iter/task program")
	}
	lnk, err := link.AttachIter(link.IterOptions{Program: l.iter.DumpTask})
	if err != nil {
		return fmt.Errorf("attaching iter/task: %w", err)
	}
	defer lnk.Close()
	r, err := lnk.Open()
	if err != nil {
		return fmt.Errorf("opening task iterator: %w", err)
	}
	// the program runs as the iterator is read
	_, err = io.Copy(io.Discard, r)
	if err != nil {
		err = fmt.Errorf("running task iterator: %w", err)
	}
	return errors.Join(err, r.Close())
}

// detach detaches the programs so no more records are produced.
func (l *loader) detach() error {
	var errs []error
	for _, lnk := range l.links {
		errs = append(errs, lnk.Close())
	}
	l.links = nil
	return errors.Join(errs...)
}

// Close detaches the programs and releases the collections. It is safe to call
// more than once.
func (l *loader) Close() error {
	errs := []error{l.detach()}
	// the owner of the shared maps goes last
	for _, objs := range slices.Backward(l.objects) {
		errs = append(errs, objs.Close())
	}
	l.objects = nil
	log.Debug("eBPF loader closed")
	return errors.Join(errs...)
}
