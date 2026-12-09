//go:build linux

/*
 * Copyright 2026 by Mostafa Moradian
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
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/filter"
	sysebpf "github.com/rabbitstack/fibratus/pkg/sys/ebpf"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

// drainTimeout bounds how long Close waits for Process to consume the records
// left in the ring buffer.
const drainTimeout = 5 * time.Second

// maxReadBackoff caps the pause between reads of a failing ring buffer.
const maxReadBackoff = time.Second

// ErrNotStarted is returned by operations that need the programs to be loaded.
var ErrNotStarted = errors.New("eBPF manager is not started")

// EventRecordHandler consumes a raw record read from the ring buffer. The
// record is reused as soon as the handler returns, so it must not be retained.
type EventRecordHandler func(*sysebpf.EventRecord) error

// RingBufferOptions configures how the manager delivers the records read from
// the ring buffer.
type RingBufferOptions struct {
	// ErrChan receives the read and handler errors. Errors are published
	// without blocking, so they are dropped if the channel is full or nil.
	ErrChan chan error

	// RecordHandler is called for every record, in kernel reservation order.
	// It is required, and in the probe it is set to Probe.ProcessEvent.
	RecordHandler EventRecordHandler
}

// Stats holds the cumulative kernel-side counters.
type Stats struct {
	// RingbufDrops counts records lost because the ring buffer was full.
	RingbufDrops uint64
	// ApproverRejects counts records discarded by the in-kernel approvers.
	ApproverRejects uint64
}

// Manager drives the eBPF instrumentation. Its life cycle is as follows:
//
//	Start        loads the programs and maps into the kernel
//	Open         attaches the programs, records start accumulating
//	Process      consumes records, blocking until Close
//	CaptureState dumps the running processes into the same record stream
//	Close        detaches the programs and drains the ring buffer
//	Stop         releases the kernel objects
type Manager struct {
	opts   RingBufferOptions
	mu     sync.Mutex
	loader *loader
	reader *ringbuf.Reader
	types  map[event.Type]bool

	// done is closed when Process returns
	done       chan struct{}
	processing atomic.Bool
	closing    atomic.Bool

	// capturing is set while a state capture waits to be reported complete
	capturing atomic.Bool
	// capturedAt is the monotonic time at which the task iterator finished,
	// or zero while it is still running
	capturedAt atomic.Uint64
}

// NewManager creates an eBPF manager that delivers the ring buffer records
// according to the given options. Nothing touches the kernel until Start.
func NewManager(opts RingBufferOptions) *Manager {
	return &Manager{opts: opts, done: make(chan struct{})}
}

// Start verifies the runtime prerequisites, loads the programs and enables the
// given event types. Approvers are initially permissive.
func (m *Manager) Start(types []event.Type) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loader != nil {
		return errors.New("eBPF manager is already started")
	}
	if m.opts.RecordHandler == nil {
		return errors.New("eBPF manager: no RecordHandler set")
	}

	report, err := checkRuntimeSupport()
	if err != nil {
		return fmt.Errorf("eBPF prerequisites: %w", err)
	}
	log.Infof("eBPF prerequisites ok: kernel=%s btf=%s ringbuf=%v iter=%v",
		report.KernelRelease, report.BTFPath, report.RingbufOK, report.IterOK)

	ldr, err := loadCollections()
	if err != nil {
		return err
	}
	m.types = make(map[event.Type]bool, len(types))
	for _, typ := range types {
		m.types[typ] = true
	}
	if err := ldr.setEnabledTypes(m.types); err != nil {
		return errors.Join(err, ldr.Close())
	}
	rd, err := ringbuf.NewReader(ldr.eventsMap())
	if err != nil {
		return errors.Join(fmt.Errorf("opening ring buffer: %w", err), ldr.Close())
	}
	m.loader, m.reader = ldr, rd

	return nil
}

// SetApprovers replaces the in-kernel prefilter. A nil plan allows everything.
// On failure the previous plan stays in effect.
func (m *Manager) SetApprovers(plan *filter.ApproverPlan) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loader == nil {
		return ErrNotStarted
	}
	return m.loader.populateApprovers(plan)
}

// Open attaches the programs needed by the enabled event types.
func (m *Manager) Open() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loader == nil {
		return ErrNotStarted
	}
	return m.loader.attachPrograms(m.types)
}

// CaptureState writes one snapshot record for every running process into the
// ring buffer. Once Process has consumed all of them, it reports completion
// with a RecordStateCaptured record. Process should already be running,
// otherwise a large process list can overflow the ring buffer.
func (m *Manager) CaptureState() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loader == nil {
		return ErrNotStarted
	}
	m.capturedAt.Store(0)
	m.capturing.Store(true)

	// completion is reported even on failure, so consumers don't wait forever
	// on a capture that will never finish
	err := m.loader.runTaskIterator()

	m.capturedAt.Store(monotonicNow())
	return errors.Join(err, m.reader.Flush())
}

// Process reads records from the ring buffer and hands them to the callback in
// kernel reservation order. It blocks until Close drains the ring buffer.
// Handler and read errors are published on RingBufferOptions.ErrChan without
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
	fn, errs := m.opts.RecordHandler, m.opts.ErrChan

	report := func(err error) {
		if err == nil {
			return
		}
		select {
		case errs <- err:
		default:
		}
	}

	var (
		sample  ringbuf.Record
		rec     sysebpf.EventRecord
		backoff time.Duration
	)

	captured := func() {
		if m.capturedAt.Load() != 0 && m.capturing.CompareAndSwap(true, false) {
			report(fn(&sysebpf.EventRecord{Type: sysebpf.RecordStateCaptured}))
		}
	}

	for {
		err := rd.ReadInto(&sample)
		switch {
		case errors.Is(err, ringbuf.ErrFlushed):
			// the ring buffer has been emptied
			captured()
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
		// On a busy host the ring buffer may not run empty for a while. A record
		// reserved after the iterator finished proves all snapshots are behind.
		if m.capturing.Load() {
			if at := m.capturedAt.Load(); at != 0 && rec.TimestampNs > at {
				captured()
			}
		}
		report(fn(&rec))
	}
}

// Flush makes Process consume the records pending in the ring buffer without
// waiting for the kernel to wake it up.
func (m *Manager) Flush() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.reader == nil || m.closing.Load() {
		return nil
	}
	return m.reader.Flush()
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
	err := m.loader.detach()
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
	if m.loader != nil {
		err = errors.Join(err, m.loader.Close())
		m.loader = nil
		m.reader = nil
	}

	return err
}

// Stats reads the kernel-side counters.
func (m *Manager) Stats() (Stats, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.loader == nil {
		return Stats{}, ErrNotStarted
	}
	drops, derr := m.loader.dropCount()
	rejects, rerr := m.loader.approverRejects()
	return Stats{RingbufDrops: drops, ApproverRejects: rejects}, errors.Join(derr, rerr)
}

func monotonicNow() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return uint64(ts.Nano())
}
