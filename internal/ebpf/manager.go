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
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/rabbitstack/fibratus/internal/ebpf/bytecode"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const (
	// drainTimeout bounds how long Close waits for Process to consume the records
	// left in the ring buffer.
	drainTimeout = 5 * time.Second
	// maxReadBackoff caps the pause between reads of a failing ring buffer.
	maxReadBackoff = time.Second
)

// Names of the maps defined in c/maps/maps.h.
const (
	ringbufMap      = "ringbuf"
	arenasMap       = "arenas"
	statsMap        = "stats_map"
	syscallTableMap = "syscall_exit_tail_table"
)

// arenasPerCPU mirrors ARENAS_PER_CPU. One more arena belongs to the iterator.
const arenasPerCPU = 2

// ErrNotStarted is returned by operations that need the programs to be loaded.
var ErrNotStarted = errors.New("eBPF manager is not started")

// EventRecordHandler consumes a raw record. The record is reused as soon as the
// handler returns, so it must not be retained.
type EventRecordHandler func(*EventRecord) error

// ManagerOptions configures how the manager delivers the records read from the
// ring buffer.
type ManagerOptions struct {
	// ErrChan receives the read and handler errors. Errors are published
	// without blocking, so they are dropped if the channel is full or nil.
	ErrChan chan error

	// RecordHandler is called for every record, in kernel reservation order.
	// It is required, and in the probe it is set to Probe.ProcessEvent.
	RecordHandler EventRecordHandler
}

// Stats holds the cumulative kernel-side counters.
type Stats struct {
	// Events counts the records the programs attempted to deliver.
	Events uint64
	// RingbufDrops counts the records lost because the ring buffer was full.
	RingbufDrops uint64
	// ArenaBusy counts the records lost because there was no memory left to
	// assemble them.
	ArenaBusy uint64
	// CompatSyscalls counts the 32-bit and x32 syscalls, which are not decoded.
	CompatSyscalls uint64
}

// Drops returns the number of lost records.
func (s Stats) Drops() uint64 { return s.RingbufDrops + s.ArenaBusy }

// kernelStats mirrors struct stats in c/maps/maps.h.
type kernelStats struct {
	Events    [maxRecord]uint64
	Drops     [maxRecord]uint64
	ArenaBusy uint64
	Compat    uint64
}

// Manager drives the eBPF instrumentation. Its life cycle is as follows:
//
//	Start     loads the programs and maps into the kernel
//	Open      attaches the programs, records start accumulating
//	Snapshot  describes the running processes, at any time after Start
//	Process   consumes records, blocking until Close
//	Close     detaches the programs and drains the ring buffer
//	Stop      releases the kernel objects
type Manager struct {
	opts   ManagerOptions
	mu     sync.Mutex
	probes []probe
	coll   *ebpf.Collection
	links  []link.Link
	reader *ringbuf.Reader

	// snapshotMu serializes the runs of the iterator, which owns a single arena
	snapshotMu sync.Mutex

	// done is closed when Process returns
	done       chan struct{}
	processing atomic.Bool
	closing    atomic.Bool
}

// NewManager creates an eBPF manager that delivers the ring buffer records
// according to the given options. Nothing touches the kernel until Start.
func NewManager(opts ManagerOptions) *Manager {
	return &Manager{opts: opts, done: make(chan struct{})}
}

// Start verifies the kernel features and loads the programs. Besides the
// lifecycle of processes, only the given syscalls are instrumented.
func (m *Manager) Start(syscalls []uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.coll != nil {
		return errors.New("eBPF manager is already started")
	}
	if m.opts.RecordHandler == nil {
		return errors.New("eBPF manager: no RecordHandler set")
	}
	if err := checkFeatures(); err != nil {
		return err
	}
	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("removing memlock: %w", err)
	}

	m.probes = selectProbes(syscalls)
	spec, err := loadSpec(m.probes)
	if err != nil {
		return err
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return fmt.Errorf("loading eBPF programs: %w", err)
	}
	rd, err := ringbuf.NewReader(coll.Maps[ringbufMap])
	if err != nil {
		coll.Close()
		return fmt.Errorf("opening ring buffer: %w", err)
	}
	m.coll, m.reader = coll, rd

	log.Infof("loaded %d eBPF programs on kernel %s", len(coll.Programs), kernelRelease())

	return nil
}

// loadSpec parses the embedded object, keeping only the programs of the given
// probes. The verifier never gets to see the rest.
func loadSpec(probes []probe) (*ebpf.CollectionSpec, error) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bytecode.Probe))
	if err != nil {
		return nil, fmt.Errorf("parsing eBPF object: %w", err)
	}
	for _, name := range []string{ringbufMap, arenasMap, statsMap, syscallTableMap} {
		if spec.Maps[name] == nil {
			return nil, fmt.Errorf("missing eBPF map %s", name)
		}
	}
	for name := range spec.Programs {
		if !slices.ContainsFunc(probes, func(p probe) bool { return p.program == name }) {
			delete(spec.Programs, name)
		}
	}
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("counting processors: %w", err)
	}
	spec.Maps[arenasMap].MaxEntries = uint32(1 + cpus*arenasPerCPU)
	return spec, nil
}

// Open attaches the programs.
func (m *Manager) Open() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.coll == nil {
		return ErrNotStarted
	}
	for i := range m.probes {
		lnk, err := m.probes[i].attach(m.coll)
		if err != nil {
			return err
		}
		if lnk != nil {
			m.links = append(m.links, lnk)
		}
	}
	return nil
}

// Snapshot describes all running processes and their threads by means of
// RecordProcess and RecordThread records. They bypass the ring buffer and are
// handed to the callback directly. A process whose main thread is gone is
// described by every remaining thread. An error returned by the callback ends
// the snapshot.
func (m *Manager) Snapshot(fn EventRecordHandler) error {
	m.snapshotMu.Lock()
	defer m.snapshotMu.Unlock()

	r, err := m.openIterator()
	if err != nil {
		return err
	}
	return errors.Join(readRecords(r, fn), r.Close())
}

func (m *Manager) openIterator() (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.coll == nil {
		return nil, ErrNotStarted
	}
	lnk, err := link.AttachIter(link.IterOptions{Program: m.coll.Programs[iteratorProgram]})
	if err != nil {
		return nil, fmt.Errorf("attaching %s: %w", iteratorProgram, err)
	}
	// the open file keeps the program alive
	defer lnk.Close()
	r, err := lnk.Open()
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", iteratorProgram, err)
	}
	return r, nil
}

// readRecords decodes the stream of records produced by an iterator. The reads
// don't necessarily end at a record boundary.
func readRecords(r io.Reader, fn EventRecordHandler) error {
	var (
		buf = make([]byte, 2*maxRecordSize)
		rec EventRecord
		n   int
	)
	for {
		c, err := r.Read(buf[n:])
		n += c

		off := 0
		for n-off >= headerSize {
			size := recordLen(buf[off:])
			if size < headerSize+taskSize || size > maxRecordSize {
				return fmt.Errorf("malformed eBPF iterator record of %d bytes", size)
			}
			if n-off < size {
				break
			}
			if err := rec.Decode(buf[off : off+size]); err != nil {
				return err
			}
			if err := fn(&rec); err != nil {
				return err
			}
			off += size
		}
		n = copy(buf, buf[off:n])

		switch {
		case errors.Is(err, io.EOF):
			if n > 0 {
				return fmt.Errorf("%w: %d trailing bytes", ErrShortRecord, n)
			}
			return nil
		case errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR):
			// the kernel yields after visiting many tasks without any output
		case err != nil:
			return fmt.Errorf("reading task iterator: %w", err)
		}
	}
}

// Process reads records from the ring buffer and hands them to the callback in
// kernel reservation order. It blocks until Close drains the ring buffer.
// Handler and read errors are published on ManagerOptions.ErrChan without
// blocking. Only one goroutine may call Process, and only once.
func (m *Manager) Process() {
	m.mu.Lock()
	rd := m.reader
	if rd == nil || !m.processing.CompareAndSwap(false, true) {
		m.mu.Unlock()
		return
	}
	m.mu.Unlock()
	defer close(m.done)

	report := func(err error) {
		if err == nil {
			return
		}
		select {
		case m.opts.ErrChan <- err:
		default:
		}
	}

	var (
		sample  ringbuf.Record
		rec     EventRecord
		backoff time.Duration
	)

	for {
		err := rd.ReadInto(&sample)
		switch {
		case errors.Is(err, ringbuf.ErrFlushed):
			// the ring buffer has been emptied
			if m.closing.Load() {
				return
			}
			continue
		case errors.Is(err, os.ErrClosed):
			return
		case err != nil:
			report(fmt.Errorf("reading ring buffer: %w", err))
			backoff = min(max(2*backoff, time.Millisecond), maxReadBackoff)
			time.Sleep(backoff)
			continue
		}
		backoff = 0

		if err := rec.Decode(sample.RawSample); err != nil {
			report(err)
			continue
		}
		report(m.opts.RecordHandler(&rec))
	}
}

// detach detaches the programs so no more records are produced.
func (m *Manager) detach() error {
	var errs []error
	for _, lnk := range m.links {
		errs = append(errs, lnk.Close())
	}
	m.links = nil
	return errors.Join(errs...)
}

// Close detaches the programs, waits for Process to consume what is left in the
// ring buffer and closes the reader. It is safe to call more than once.
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.reader == nil || !m.closing.CompareAndSwap(false, true) {
		m.mu.Unlock()
		return nil
	}
	rd := m.reader
	err := m.detach()
	processing := m.processing.Load()
	m.mu.Unlock()

	if processing {
		if ferr := rd.Flush(); ferr != nil {
			err = errors.Join(err, ferr)
		} else {
			select {
			case <-m.done:
			case <-time.After(drainTimeout):
				log.Warn("timed out draining the eBPF ring buffer")
			}
		}
	}

	err = errors.Join(err, rd.Close())
	if processing {
		<-m.done
	}

	return err
}

// Stop closes the manager if needed and releases all kernel objects.
func (m *Manager) Stop() error {
	err := m.Close()

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.coll != nil {
		m.coll.Close()
		m.coll = nil
		m.reader = nil
	}

	return err
}

// Stats reads the kernel-side counters.
func (m *Manager) Stats() (Stats, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.coll == nil {
		return Stats{}, ErrNotStarted
	}
	var perCPU []kernelStats
	if err := m.coll.Maps[statsMap].Lookup(uint32(0), &perCPU); err != nil {
		return Stats{}, fmt.Errorf("reading eBPF counters: %w", err)
	}
	var s Stats
	for i := range perCPU {
		cpu := &perCPU[i]
		for typ := range cpu.Events {
			s.Events += cpu.Events[typ]
			s.RingbufDrops += cpu.Drops[typ]
		}
		s.ArenaBusy += cpu.ArenaBusy
		s.CompatSyscalls += cpu.Compat
	}
	return s, nil
}
