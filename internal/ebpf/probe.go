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
	"cmp"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

// ProbeIdentificationPair identifies a probe within the manager.
type ProbeIdentificationPair struct {
	// UID tells apart the probes that run the same eBPF function. It may be
	// empty if there is only one.
	UID string
	// EBPFFuncName is the name of the eBPF function in the C source.
	EBPFFuncName string
}

// String returns the function name, followed by the UID if there is one.
func (id ProbeIdentificationPair) String() string {
	if id.UID == "" {
		return id.EBPFFuncName
	}
	return id.EBPFFuncName + "[" + id.UID + "]"
}

// TailCallRoute is a slot in a program array. The programs that make a tail
// call with the key of the route jump to the probe that owns the route.
type TailCallRoute struct {
	// ProgArrayName is the name of the BPF_MAP_TYPE_PROG_ARRAY map.
	ProgArrayName string
	// Key is the index of the slot.
	Key uint32
}

// Probe ties an eBPF function to the event that triggers it. The section of the
// function in the C source tells which kind of hook it attaches to, so a probe
// only declares what the section can't express.
type Probe struct {
	ProbeIdentificationPair

	// HookFuncName is the kernel function a kprobe or kretprobe attaches to. It
	// defaults to the function named by the section.
	HookFuncName string

	// CGroupPath is the cgroup v2 directory that cgroup programs attach to.
	// They see the traffic of all its descendants. It defaults to the one in the
	// options of the manager.
	CGroupPath string

	// TailCalls lists the routes that lead to the function. Such a probe has no
	// hook of its own. It is active while its routes are installed.
	TailCalls []TailCallRoute

	hook    hook
	program *ebpf.Program
	maps    map[string]*ebpf.Map
	link    link.Link
	running bool
	// lastErr tells why the probe is not running
	lastErr error

	// iterMu serializes the runs of an iterator
	iterMu sync.Mutex
}

// hook is the place the program attaches to. Apart from the control group, it is given
// by the section.
type hook struct {
	typ        ebpf.ProgramType
	attachType ebpf.AttachType
	attachTo   string
	section    string
	cgroup     string
}

// init binds the probe to the loaded programs and maps.
func (p *Probe) init(coll *ebpf.Collection) {
	p.program, p.maps = coll.Programs[p.EBPFFuncName], coll.Maps
	p.lastErr = nil
}

// close detaches the probe and forgets the programs and maps.
func (p *Probe) close() error {
	err := p.detach()
	p.program, p.maps = nil, nil
	return err
}

// attach puts the program to work. It does nothing if the probe is running.
func (p *Probe) attach() error {
	if p.running {
		return nil
	}
	switch {
	case p.program == nil:
		p.lastErr = ErrExcluded
	case len(p.TailCalls) > 0:
		p.lastErr = p.installRoutes()
	default:
		p.link, p.lastErr = p.newLink()
	}
	p.running = p.lastErr == nil
	return p.lastErr
}

// detach is the inverse of attach.
func (p *Probe) detach() error {
	if !p.running {
		return nil
	}
	p.running = false
	if len(p.TailCalls) > 0 {
		return p.removeRoutes()
	}
	err := p.link.Close()
	p.link = nil
	if err != nil {
		return fmt.Errorf("detaching probe %s: %w", p.ProbeIdentificationPair, err)
	}
	return nil
}

// newLink attaches the program to the hook given by its section.
func (p *Probe) newLink() (link.Link, error) {
	switch p.hook.typ {
	case ebpf.Tracing:
		// covers tp_btf, fentry, fexit, fmod_ret and iter
		if p.hook.attachType == ebpf.AttachTraceIter {
			return link.AttachIter(link.IterOptions{Program: p.program})
		}
		return link.AttachTracing(link.TracingOptions{Program: p.program, AttachType: p.hook.attachType})
	case ebpf.LSM:
		return link.AttachLSM(link.LSMOptions{Program: p.program})
	case ebpf.RawTracepoint:
		return link.AttachRawTracepoint(link.RawTracepointOptions{Program: p.program, Name: p.hook.attachTo})
	case ebpf.TracePoint:
		group, name, _ := strings.Cut(p.hook.attachTo, "/")
		return link.Tracepoint(group, name, p.program, nil)
	case ebpf.Kprobe:
		symbol := cmp.Or(p.HookFuncName, p.hook.attachTo)
		switch kind, _, _ := strings.Cut(p.hook.section, "/"); kind {
		case "kprobe":
			return link.Kprobe(symbol, p.program, nil)
		case "kretprobe":
			return link.Kretprobe(symbol, p.program, nil)
		}
	case ebpf.CGroupSKB, ebpf.CGroupSock, ebpf.CGroupSockAddr:
		return link.AttachCgroup(link.CgroupOptions{Path: p.hook.cgroup, Attach: p.hook.attachType, Program: p.program})
	}
	return nil, fmt.Errorf("unsupported section %s", p.hook.section)
}

// installRoutes makes the program reachable through its tail calls. Either all
// routes are installed or none.
func (p *Probe) installRoutes() error {
	for _, r := range p.TailCalls {
		table := p.maps[r.ProgArrayName]
		if table == nil {
			return errors.Join(fmt.Errorf("unknown program array %s", r.ProgArrayName), p.removeRoutes())
		}
		if err := table.Put(r.Key, p.program); err != nil {
			err = fmt.Errorf("installing route %d of %s: %w", r.Key, r.ProgArrayName, err)
			return errors.Join(err, p.removeRoutes())
		}
	}
	return nil
}

func (p *Probe) removeRoutes() error {
	var errs []error
	for _, r := range p.TailCalls {
		table := p.maps[r.ProgArrayName]
		if table == nil {
			continue
		}
		if err := table.Delete(r.Key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, fmt.Errorf("removing route %d of %s: %w", r.Key, r.ProgArrayName, err))
		}
	}
	return errors.Join(errs...)
}

// openIterator starts a run of the iterator. The program runs as the output is
// read.
func (p *Probe) openIterator() (io.ReadCloser, error) {
	it, ok := p.link.(*link.Iter)
	if !ok {
		return nil, fmt.Errorf("probe %s is not an attached iterator", p.ProbeIdentificationPair)
	}
	r, err := it.Open()
	if err != nil {
		return nil, fmt.Errorf("running %s: %w", p.ProbeIdentificationPair, err)
	}
	return r, nil
}
