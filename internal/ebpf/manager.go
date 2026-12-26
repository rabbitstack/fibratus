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
	"slices"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/rlimit"
	log "github.com/sirupsen/logrus"
)

var (
	// ErrNotInitialized is returned by operations that need the programs and
	// maps to be loaded.
	ErrNotInitialized = errors.New("eBPF manager is not initialized")
	// ErrAlreadyInitialized is returned by Init if the programs and maps are
	// already loaded.
	ErrAlreadyInitialized = errors.New("eBPF manager is already initialized")
	// ErrExcluded explains why a probe can't be activated when its program is
	// listed in Options.ExcludedFunctions.
	ErrExcluded = errors.New("eBPF function is excluded")
)

// state is the position of the manager in its life cycle.
type state uint8

const (
	// reset means that nothing is loaded into the kernel.
	reset state = iota
	// initialized means that the programs and maps are loaded, but no program
	// is attached.
	initialized
	// running means that the activated probes are attached.
	running
)

// MapSpecEditor alters the definition of a map before it is created. It serves
// the attributes that depend on the host, such as the number of entries.
type MapSpecEditor func(spec *ebpf.MapSpec)

// Options determines what the manager loads and activates.
type Options struct {
	// ActivatedProbes selects the probes that Start attaches. The other ones
	// are loaded too, so UpdateActivatedProbes can attach them later on.
	ActivatedProbes []ProbesSelector

	// ExcludedFunctions lists the eBPF functions that are never loaded, for
	// example because the kernel lacks the hook they attach to.
	ExcludedFunctions []string

	// ExcludedKfuncs lists the kernel functions that the programs can do without,
	// and that the kernel lacks. The calls are replaced with no-ops. Otherwise, the
	// functions would be searched for in all modules, which takes long and fails if
	// one of them is unloaded at the same time.
	ExcludedKfuncs []string

	// Constants holds the values of the constants the programs declare with
	// const volatile. The verifier knows them, so it eliminates the branches
	// they disable.
	Constants map[string]any

	// MapSpecEditors holds the editors of the map definitions by map name.
	MapSpecEditors map[string]MapSpecEditor

	// CGroupPath is the cgroup v2 directory that cgroup programs attach to, unless
	// their probe names another one.
	CGroupPath string
}

// Manager loads the programs and maps of an eBPF object, attaches the programs
// to the kernel and streams the records they produce. Its life cycle is:
//
//	Init   verifies the programs and loads them together with the maps
//	Start  attaches the activated probes and starts reading the ring buffers
//	Close  detaches the probes, drains the ring buffers and releases everything
//
// RunProgram can prepare the maps between Init and Start.
//
// The exported fields must be set before Init and left alone afterwards. The
// methods are safe for concurrent use, but record handlers must not call them,
// as Close waits for the handlers to finish.
type Manager struct {
	// Probes lists the probes known to the manager in the order in which they are
	// attached. The programs of the object that no probe refers to are not loaded.
	Probes []*Probe

	// RingBuffers lists the ring buffers to read.
	RingBuffers []*RingBuffer

	mu    sync.RWMutex
	state state
	opts  Options
	coll  *ebpf.Collection
	// specs holds the definitions of the maps in coll.
	specs map[string]*ebpf.MapSpec
	// inner holds the maps ReplaceInnerMap has put into the maps in coll.
	inner map[innerSlot]*ebpf.Map
}

// innerSlot is the place of a map within a map of maps.
type innerSlot struct {
	outer string
	key   uint32
}

// Init parses the object file, verifies the programs and loads them into the
// kernel together with the maps. No program runs until Start.
func (m *Manager) Init(elf io.ReaderAt, opts Options) error {
	spec, err := ebpf.LoadCollectionSpecFromReader(elf)
	if err != nil {
		return fmt.Errorf("parsing eBPF object: %w", err)
	}
	return m.init(spec, opts)
}

func (m *Manager) init(spec *ebpf.CollectionSpec, opts Options) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state != reset {
		return ErrAlreadyInitialized
	}
	if err := m.edit(spec, opts); err != nil {
		return err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("removing memlock limit: %w", err)
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var verr *ebpf.VerifierError
		if errors.As(err, &verr) {
			// the message only contains the last lines of the log
			log.Debugf("verifier log: %+v", verr)
		}
		return fmt.Errorf("loading eBPF programs: %w", err)
	}

	for _, rb := range m.RingBuffers {
		if err := rb.init(coll.Maps[rb.Name]); err != nil {
			coll.Close()
			return err
		}
	}
	for _, p := range m.Probes {
		p.init(coll)
	}
	m.opts = opts
	m.coll = coll
	m.specs = spec.Maps
	m.inner = make(map[innerSlot]*ebpf.Map)
	m.state = initialized

	return nil
}

// edit applies the options to the parsed object and matches its programs with
// the probes.
func (m *Manager) edit(spec *ebpf.CollectionSpec, opts Options) error {
	for name, value := range opts.Constants {
		v := spec.Variables[name]
		if v == nil {
			return fmt.Errorf("unknown eBPF constant %s", name)
		}
		if err := v.Set(value); err != nil {
			return fmt.Errorf("setting eBPF constant %s: %w", name, err)
		}
	}
	for name, edit := range opts.MapSpecEditors {
		ms := spec.Maps[name]
		if ms == nil {
			return fmt.Errorf("unknown eBPF map %s", name)
		}
		edit(ms)
	}

	ids := make(map[ProbeIdentificationPair]struct{}, len(m.Probes))
	used := make(map[string]struct{}, len(spec.Programs))
	for _, p := range m.Probes {
		if _, ok := ids[p.ProbeIdentificationPair]; ok {
			return fmt.Errorf("probe %s is declared twice", p.ProbeIdentificationPair)
		}
		ids[p.ProbeIdentificationPair] = struct{}{}

		ps := spec.Programs[p.EBPFFuncName]
		if ps == nil {
			return fmt.Errorf("probe %s refers to an unknown eBPF function", p.ProbeIdentificationPair)
		}
		p.hook = hook{
			typ:        ps.Type,
			attachType: ps.AttachType,
			attachTo:   ps.AttachTo,
			section:    ps.SectionName,
			cgroup:     cmp.Or(p.CGroupPath, opts.CGroupPath),
		}
		if !slices.Contains(opts.ExcludedFunctions, p.EBPFFuncName) {
			used[p.EBPFFuncName] = struct{}{}
		}
	}
	for name, ps := range spec.Programs {
		if _, ok := used[name]; !ok {
			delete(spec.Programs, name)
			continue
		}
		removeCalls(ps.Instructions, opts.ExcludedKfuncs)
	}

	return nil
}

// removeCalls replaces the calls of the kernel functions with instructions that set
// their return value to zero.
func removeCalls(instructions asm.Instructions, kfuncs []string) {
	for i := range instructions {
		ins := &instructions[i]
		if !ins.IsKfuncCall() || !slices.Contains(kfuncs, ins.Reference()) {
			continue
		}
		noop := asm.Mov.Imm(asm.R0, 0).WithSymbol(ins.Symbol()).WithSource(ins.Source())
		if fn := btf.FuncMetadata(ins); fn != nil {
			// it is the first instruction of a function
			noop = btf.WithFuncMetadata(noop, fn)
		}
		*ins = noop
	}
}

// Start starts reading the ring buffers and attaches the activated probes. If
// they don't satisfy the selectors, everything is released.
func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.state {
	case reset:
		return ErrNotInitialized
	case running:
		return nil
	}

	for _, rb := range m.RingBuffers {
		if rb.SkipReaderStartup {
			continue
		}
		if err := rb.Start(); err != nil {
			return errors.Join(err, m.close())
		}
	}
	if err := m.activate(m.opts.ActivatedProbes); err != nil {
		return errors.Join(err, m.close())
	}
	m.state = running

	return nil
}

// UpdateActivatedProbes attaches the probes the selectors ask for and detaches
// the remaining ones. The probes that are part of both the old and the new
// selection stay attached all the time. An error means that a selector is not
// satisfied, but the manager keeps running with the probes it could attach.
func (m *Manager) UpdateActivatedProbes(selectors []ProbesSelector) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.state {
	case reset:
		return ErrNotInitialized
	case initialized:
		m.opts.ActivatedProbes = selectors
		return nil
	}
	m.opts.ActivatedProbes = selectors
	return m.activate(selectors)
}

// activate brings the probes in line with the selectors. The probes are attached
// in the order of their declaration and detached in the reverse order. A probe
// that leaves something behind for another one is thus never on its own.
func (m *Manager) activate(selectors []ProbesSelector) error {
	selected := make(map[ProbeIdentificationPair]struct{})
	for _, s := range selectors {
		for _, id := range s.Pairs() {
			selected[id] = struct{}{}
		}
	}

	var errs []error
	for _, p := range slices.Backward(m.Probes) {
		if _, ok := selected[p.ProbeIdentificationPair]; !ok {
			errs = append(errs, p.detach())
		}
	}
	for _, p := range m.Probes {
		if _, ok := selected[p.ProbeIdentificationPair]; !ok {
			continue
		}
		// it is up to the selectors to decide whether a failure matters
		if err := p.attach(); err != nil {
			log.Debugf("probe %s can't be attached: %v", p.ProbeIdentificationPair, err)
		}
	}
	for _, s := range selectors {
		if err := s.validate(m); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// Close detaches the probes, waits for the handlers to consume the records left
// in the ring buffers and releases the programs and maps. The manager can be
// initialized again. It is safe to call Close more than once.
func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.close()
}

func (m *Manager) close() error {
	if m.state == reset {
		return nil
	}
	var errs []error
	for _, p := range slices.Backward(m.Probes) {
		errs = append(errs, p.close())
	}
	for _, rb := range m.RingBuffers {
		errs = append(errs, rb.close())
	}
	m.coll.Close()
	for _, inner := range m.inner {
		errs = append(errs, inner.Close())
	}
	m.coll = nil
	m.specs = nil
	m.inner = nil
	m.state = reset

	return errors.Join(errs...)
}

// RunProgram runs the function of a probe once and waits for its return. The
// function sees the calling process as the current task. It must be in the
// syscall section, as all others only run when their hook is hit.
func (m *Manager) RunProgram(id ProbeIdentificationPair) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.state == reset {
		return ErrNotInitialized
	}
	p, err := m.GetProbe(id)
	if err != nil {
		return err
	}
	if p.program == nil {
		return fmt.Errorf("running %s: %w", id, ErrExcluded)
	}
	ret, err := p.program.Run(nil)
	if err != nil {
		return fmt.Errorf("running %s: %w", id, err)
	}
	if ret != 0 {
		return fmt.Errorf("running %s: exit code %d", id, int32(ret))
	}
	return nil
}

// RunIterator runs an iterator probe on the calling goroutine and hands the
// records it writes to the handler. They don't pass through the ring buffers.
// An error returned by the handler ends the run. The iterator must be attached
// and its runs are serialized.
func (m *Manager) RunIterator(id ProbeIdentificationPair, handler EventRecordHandler) error {
	p, err := m.GetProbe(id)
	if err != nil {
		return err
	}
	p.iterMu.Lock()
	defer p.iterMu.Unlock()

	// the open file keeps the program and its maps alive, so the lock is not
	// needed while the records are read
	m.mu.RLock()
	r, err := p.openIterator()
	m.mu.RUnlock()
	if err != nil {
		return err
	}

	return errors.Join(readRecords(r, handler), r.Close())
}

// GetProbe returns the probe with the given identification pair.
func (m *Manager) GetProbe(id ProbeIdentificationPair) (*Probe, error) {
	for _, p := range m.Probes {
		if p.ProbeIdentificationPair == id {
			return p, nil
		}
	}
	return nil, fmt.Errorf("unknown probe %s", id)
}

// IsRunning reports whether the probe is attached.
func (m *Manager) IsRunning(id ProbeIdentificationPair) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, err := m.GetProbe(id)
	return err == nil && p.running
}

// GetMap returns the map with the given name.
func (m *Manager) GetMap(name string) (*ebpf.Map, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.getMap(name)
}

func (m *Manager) getMap(name string) (*ebpf.Map, error) {
	if m.state == reset {
		return nil, ErrNotInitialized
	}
	if mp := m.coll.Maps[name]; mp != nil {
		return mp, nil
	}
	return nil, fmt.Errorf("unknown eBPF map %s", name)
}

// ReplaceInnerMap puts a new map into the slot of a map of maps after the function has
// filled it. The programs see either the old or the new content, never a mix of both.
// When it returns, they are done with the old map, unless they can sleep.
func (m *Manager) ReplaceInnerMap(name string, key uint32, fill func(inner *ebpf.Map) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	outer, err := m.getMap(name)
	if err != nil {
		return err
	}
	// The kernel only accepts a map that is defined like the one in the object. Before
	// 6.2, this includes the presence of type information.
	spec := m.specs[name].InnerMap
	if spec == nil {
		return fmt.Errorf("eBPF map %s doesn't hold other maps", name)
	}
	inner, err := ebpf.NewMap(spec)
	if err != nil {
		return err
	}
	if err := fill(inner); err != nil {
		return errors.Join(err, inner.Close())
	}
	if err := outer.Put(key, inner); err != nil {
		return errors.Join(err, inner.Close())
	}

	// Kernels before 6.8 free a map as soon as nothing refers to it anymore, even if
	// programs still read it. They are only done once the update has returned, so the
	// map in the slot has to be kept open until then.
	slot := innerSlot{outer: name, key: key}
	old := m.inner[slot]
	m.inner[slot] = inner

	return old.Close()
}
