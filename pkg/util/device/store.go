//go:build windows

/*
 * Copyright 2021-2022 by Nedim Sabic Sabic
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

// Package device resolves the names of the device objects.
package device

import (
	"context"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/cenkalti/backoff/v4"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/pair"
	"github.com/rabbitstack/fibratus/pkg/util/utf16"
	log "github.com/sirupsen/logrus"
)

// maxStoreSize bounds the device store. Nothing reports the deletion of
// device objects, so stale names are only evicted when the store is full.
const maxStoreSize = 16384

const (
	// loadMaxRetries bounds the load attempts after the first one.
	loadMaxRetries = 5
	// loadInitialInterval is the base delay between load attempts.
	loadInitialInterval = 500 * time.Millisecond
	// loadMaxInterval caps the delay between load attempts.
	loadMaxInterval = 10 * time.Second
	// refreshInterval is the average delay between store refreshes.
	refreshInterval = 5 * time.Minute
)

const (
	// nameHashSeed is the initial value of the device name tail hash.
	// The kernel folds it into a constant added after the polynomial.
	nameHashSeed = 3445030283
	// nameHashMul is the polynomial hash multiplier.
	nameHashMul = 37
	// nameHashBufSize is the size of the zero-padded name buffer.
	nameHashBufSize = 64
)

// Store resolves device object names from the tail name hash reported by the
// AttackSurfaceMonitor provider. Devices are keyed by the tail hash and the byte length
// of the tail. The hash only covers the first 32 characters of the tail, so the length
// tells apart long names that share the prefix. Devices that share the tail name in
// distinct object directories collide, and the last one added wins. Store is safe
// for concurrent use, since the store is loaded while device events are processed.
type Store struct {
	mu      sync.RWMutex
	devices map[pair.Pair[uint64, uint32]]string
	refresh time.Duration
}

// NewStore creates an empty device store.
func NewStore() *Store {
	return &Store{
		devices: make(map[pair.Pair[uint64, uint32]]string, 1024),
		refresh: refreshInterval,
	}
}

// Run loads the store and then refreshes it periodically to pick up the devices
// whose creation events were lost. It blocks until the context is canceled. The
// onLoad function is called after every load attempt with its outcome.
func (s *Store) Run(ctx context.Context, onLoad func(err error)) {
	for ctx.Err() == nil {
		s.loadWithRetry(ctx, onLoad)

		// spread the refreshes by 10% in both directions, so they don't
		// line up with other periodic work or across the fleet
		delay := s.refresh - s.refresh/10 + rand.N(s.refresh/5+1)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

// loadWithRetry loads the store, retrying with jittered exponential backoff.
func (s *Store) loadWithRetry(ctx context.Context, onLoad func(err error)) {
	b := backoff.NewExponentialBackOff()
	b.InitialInterval = loadInitialInterval
	b.MaxInterval = loadMaxInterval
	b.MaxElapsedTime = 0

	op := func() error {
		err := s.Load()
		onLoad(err)
		return err
	}
	err := backoff.Retry(op, backoff.WithContext(backoff.WithMaxRetries(b, loadMaxRetries), ctx))
	if err != nil && ctx.Err() == nil {
		log.Warnf("unable to load device objects: %v", err)
	}
}

// Load enumerates the device objects in the object manager namespace and adds them
// to the store. The devices enumerated before the error are still added. Loaded
// devices never replace the existing ones, since the enumeration snapshot can be
// older than the device names added by the events in the meantime.
func (s *Store) Load() error {
	devs, err := sys.EnumDeviceObjects()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, dev := range devs {
		if len(dev.Tail) == 0 {
			continue
		}
		k := deviceKey(dev.Tail)
		if _, ok := s.devices[k]; !ok {
			s.put(k, dev.Path)
		}
	}
	return err
}

// Add registers the device object path under the hash of its UTF-16 tail name.
func (s *Store) Add(path []uint16) {
	tail := nameTail(path)
	if len(tail) == 0 {
		return
	}
	k := deviceKey(tail)
	dev := utf16.Decode(path)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.put(k, dev)
}

// put stores the device path. If the store is full, an arbitrary device is
// evicted to make room. The caller must hold the write lock.
func (s *Store) put(k pair.Pair[uint64, uint32], path string) {
	if _, ok := s.devices[k]; !ok && len(s.devices) >= maxStoreSize {
		for d := range s.devices {
			delete(s.devices, d)
			break
		}
	}
	s.devices[k] = path
}

// Lookup returns the device path for the tail hash and the tail byte length.
func (s *Store) Lookup(hash uint64, size uint32) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	path, ok := s.devices[pair.New(hash, size)]
	return path, ok
}

// Len returns the number of devices in the store.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.devices)
}

// deviceKey builds the store key from the UTF-16 tail name.
func deviceKey(tail []uint16) pair.Pair[uint64, uint32] {
	return pair.New(nameTailHash(tail), uint32(len(tail)*2))
}

// nameTail returns the last component of the UTF-16 device object name.
func nameTail(name []uint16) []uint16 {
	for i, n := range slices.Backward(name) {
		if n == '\\' {
			return name[i+1:]
		}
	}
	return name
}

// nameTailHash computes the hash that the AttackSurfaceMonitor kernel provider
// reports as DeviceNameTailHash in Ast.IoctlCalled events. It was recovered from the
// event emitter in ntoskrnl.exe. The kernel copies up to 64 bytes of the UTF-16 tail
// into a zeroed buffer, folds the upper half into the lower one as q[i] ^= q[i+4] << 8
// and runs a base-37 polynomial hash over the resulting 32 bytes.
func nameTailHash(tail []uint16) uint64 {
	var b [nameHashBufSize]byte
	for i, c := range tail {
		if 2*i >= len(b) {
			break
		}
		b[2*i] = byte(c)
		b[2*i+1] = byte(c >> 8)
	}
	h := uint64(nameHashSeed)
	half := len(b) / 2
	for i := range half {
		c := b[i]
		// the left shift by 8 moves each byte of the upper
		// qword one position up and drops its last byte
		if i&7 != 0 {
			c ^= b[half+i-1]
		}
		h = h*nameHashMul + uint64(c)
	}
	return h
}
