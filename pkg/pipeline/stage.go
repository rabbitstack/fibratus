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

package pipeline

import (
	"sync"
	"sync/atomic"

	"github.com/rabbitstack/fibratus/pkg/event"
)

// maxSpare is the most staged events whose slice the drainer keeps for reuse.
const maxSpare = 1 << 13

// staged is a published event with its timestamp and the time it arrived.
type staged struct {
	ev      *event.Event
	ts, now int64
}

// stage holds the events a source published since the drainer last collected
// them. Its lock is only held to append or to swap the slice, so a source
// never waits for the drainer's heap work. Waiting is costly: the ETW
// callbacks run locked to their thread, and waking a thread that slept on a
// lock takes hundreds of microseconds on a busy host.
type stage struct {
	mu     sync.Mutex
	events []staged
	_      [32]byte // keeps the stages of different sources off one cache line
}

// add appends a published event. It reports false, and keeps nothing, once
// the pipeline is closed. The check runs under the lock, so an event either
// lands before the final flush or is turned away.
func (s *stage) add(ev *event.Event, ts, now int64, closed *atomic.Bool) bool {
	s.mu.Lock()
	if closed.Load() {
		s.mu.Unlock()
		return false
	}
	s.events = append(s.events, staged{ev: ev, ts: ts, now: now})
	s.mu.Unlock()
	return true
}

// swap hands the staged events to the caller and stages into spare from
// then on.
func (s *stage) swap(spare []staged) []staged {
	s.mu.Lock()
	events := s.events
	s.events = spare
	s.mu.Unlock()
	return events
}

// barrier waits for an add that is under way to finish.
func (s *stage) barrier() {
	s.mu.Lock()
	//nolint:staticcheck // an empty critical section is the point
	s.mu.Unlock()
}
