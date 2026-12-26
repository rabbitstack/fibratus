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
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
)

const (
	// pollTimeout is how long the reader looks for further records after it has
	// found some. The programs don't wake the reader more often than once per
	// RINGBUF_WAKEUP_INTERVAL, so it must exceed that interval.
	pollTimeout = 10 * time.Millisecond
	// idleTimeout is how long the reader of a quiet ring buffer sleeps. The next
	// record wakes it at once. The timeout only matters for a record that was
	// committed without a wake-up right after the reader went to sleep.
	idleTimeout = 100 * time.Millisecond
	// drainTimeout bounds the wait for the handler to consume the records left
	// in the ring buffer when the reader is stopped.
	drainTimeout = 5 * time.Second
	// maxReadBackoff caps the pause between the reads of a failing ring buffer.
	maxReadBackoff = time.Second
)

// EventRecordHandler consumes a raw record. The record is reused as soon as the
// handler returns, so it must not be retained.
type EventRecordHandler func(*EventRecord) error

// RingBufferOptions determines who receives the records of a ring buffer.
type RingBufferOptions struct {
	// RecordHandler is called for every record, in the order the programs
	// reserved them. The calls are never concurrent. It is required.
	RecordHandler EventRecordHandler

	// IdleHandler is called by the reader when it runs out of records, and then
	// periodically until there are new ones. It tells a quiet ring buffer from
	// a stuck reader. It is optional.
	IdleHandler func()

	// ErrChan receives the read and handler errors. They are dropped if the
	// channel is full or nil.
	ErrChan chan<- error

	// SkipReaderStartup keeps Manager.Start from starting the reader. Records
	// gather in the ring buffer until RingBuffer.Start is called.
	SkipReaderStartup bool
}

// RingBuffer streams the records of a BPF_MAP_TYPE_RINGBUF map to userspace.
type RingBuffer struct {
	// Name is the name of the map.
	Name string

	RingBufferOptions

	mu       sync.Mutex // guards the fields below
	array    *ebpf.Map
	reader   *ringbuf.Reader
	done     chan struct{} // closed when the reader goroutine exits
	stopping atomic.Bool
}

// init binds the ring buffer to the loaded map.
func (rb *RingBuffer) init(array *ebpf.Map) error {
	if array == nil {
		return fmt.Errorf("unknown ring buffer %s", rb.Name)
	}
	if rb.RecordHandler == nil {
		return fmt.Errorf("ring buffer %s has no record handler", rb.Name)
	}
	rb.mu.Lock()
	defer rb.mu.Unlock()
	rb.array = array
	return nil
}

// close stops the reader and forgets the map.
func (rb *RingBuffer) close() error {
	err := rb.Stop()
	rb.mu.Lock()
	defer rb.mu.Unlock()
	rb.array = nil
	return err
}

// Start launches the goroutine that reads the ring buffer. It resumes at the
// oldest record that has not been read yet. Starting a running reader has no
// effect.
func (rb *RingBuffer) Start() error {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.array == nil {
		return ErrNotInitialized
	}
	if rb.reader != nil {
		return nil
	}
	if rb.done != nil {
		select {
		case <-rb.done:
		default:
			// two readers would break the ordering guarantee
			return fmt.Errorf("the previous reader of ring buffer %s is still busy", rb.Name)
		}
	}

	rd, err := ringbuf.NewReader(rb.array)
	if err != nil {
		return fmt.Errorf("opening ring buffer %s: %w", rb.Name, err)
	}
	done := make(chan struct{})
	rb.reader, rb.done = rd, done
	rb.stopping.Store(false)

	go func() {
		defer close(done)
		for !rb.read(rd) {
		}
	}()

	return nil
}

// Stop hands over the records present in the ring buffer and ends the reader
// goroutine. A handler that doesn't return in time is left behind and reported
// as an error. The reader can be started again.
func (rb *RingBuffer) Stop() error {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if rb.reader == nil {
		return nil
	}
	rd := rb.reader
	rb.reader = nil

	rb.stopping.Store(true)
	err := rd.Flush()
	select {
	case <-rb.done:
	case <-time.After(drainTimeout):
		err = errors.Join(err, fmt.Errorf("ring buffer %s was not drained within %s", rb.Name, drainTimeout))
	}

	return errors.Join(err, rd.Close())
}

// read delivers records until the reader is stopped. It returns false if the
// handler panicked, which costs the offending record but not the ones after it.
func (rb *RingBuffer) read(rd *ringbuf.Reader) (stopped bool) {
	defer func() {
		if r := recover(); r != nil {
			rb.report(fmt.Errorf("panic while handling a record of ring buffer %s: %v\n%s", rb.Name, r, debug.Stack()))
		}
	}()

	var (
		sample  ringbuf.Record
		rec     EventRecord
		backoff time.Duration
		// active is set when a record was read since the last deadline
		active bool
	)

	rd.SetDeadline(time.Now().Add(idleTimeout))
	for {
		err := rd.ReadInto(&sample)
		switch {
		case err == nil:
		case errors.Is(err, os.ErrDeadlineExceeded):
			// the ring buffer is empty
			timeout := idleTimeout
			if active {
				timeout = pollTimeout
			}
			active = false
			rd.SetDeadline(time.Now().Add(timeout))
			if rb.IdleHandler != nil {
				rb.IdleHandler()
			}
			continue
		case errors.Is(err, ringbuf.ErrFlushed):
			if rb.stopping.Load() {
				return true
			}
			continue
		case errors.Is(err, os.ErrClosed):
			return true
		default:
			rb.report(fmt.Errorf("reading ring buffer %s: %w", rb.Name, err))
			backoff = min(max(2*backoff, time.Millisecond), maxReadBackoff)
			time.Sleep(backoff)
			continue
		}

		backoff = 0
		if !active {
			active = true
			rd.SetDeadline(time.Now().Add(pollTimeout))
		}
		if err := rec.Decode(sample.RawSample); err != nil {
			rb.report(err)
			continue
		}
		if err := rb.RecordHandler(&rec); err != nil {
			rb.report(err)
		}
	}
}

func (rb *RingBuffer) report(err error) {
	select {
	case rb.ErrChan <- err:
	default:
	}
}
