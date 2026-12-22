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
	"fmt"
	"math"

	"github.com/rabbitstack/fibratus/pkg/event"
)

// node is one pending event in the reorder heap. n is the arrival counter,
// which keeps the order stable for equal timestamps.
type node struct {
	key int64
	n   uint64
	ev  *event.Event
}

// eventHeap is a hand-rolled min-heap: container/heap would box every entry
// into an interface value.
type eventHeap []node

func (h eventHeap) less(i, j int) bool {
	if h[i].key != h[j].key {
		return h[i].key < h[j].key
	}
	return h[i].n < h[j].n
}

func (h *eventHeap) push(e node) {
	*h = append(*h, e)
	s := *h
	i := len(s) - 1
	for i > 0 {
		p := (i - 1) / 2
		if !s.less(i, p) {
			break
		}
		s[i], s[p] = s[p], s[i]
		i = p
	}
}

func (h *eventHeap) pop() node {
	s := *h
	top := s[0]
	last := len(s) - 1
	s[0] = s[last]
	s[last] = node{} // don't pin the event
	s = s[:last]
	*h = s
	i := 0
	for {
		l := 2*i + 1
		if l >= len(s) {
			break
		}
		m := l
		if r := l + 1; r < len(s) && s.less(r, l) {
			m = r
		}
		if !s.less(m, i) {
			break
		}
		s[i], s[m] = s[m], s[i]
		i = m
	}
	return top
}

// ReorderStats are the reorderer's counters.
type ReorderStats struct {
	Emitted uint64 `json:"emitted"` // events released downstream
	Late    uint64 `json:"late"`    // events that arrived after a later one was already released
	Forced  uint64 `json:"forced"`  // events released early because the heap hit MaxPending
	Pending int    `json:"pending"` // events currently held back
}

// LateHook is invoked from Add when an event arrives behind the released
// stream. behind is how far (ns) its timestamp is below the last emitted
// timestamp, and delay is the delivery delay (ns), i.e. now - event timestamp.
// The p99.9 of delay per source is the value to use for lag.
type LateHook func(id SourceID, behind, delay int64)

// Reorderer restores a total timestamp order across sources.
//
// Every source delivers its own events in (roughly) increasing time, so the
// smallest pending timestamp is safe to release once every source has shown
// that it has moved past it. For each source the reorderer tracks the highest
// timestamp seen (its frontier). The watermark is the minimum frontier minus
// Slack, and everything at or below it is released in order.
//
// Worst-case emission latency is about lag + slack.
//
// maxPending must be at least the peak event rate multiplied by (lag + slack),
// otherwise the forced path pops events before the watermark and causes the
// same inversions.
//
// Timestamps and the clock must be in the same domain (system time derived
// from QPC, for example). The reorderer is not safe for concurrent use.
type Reorderer struct {
	h          eventHeap
	slack      int64
	lag        int64
	maxPending int
	// lowWater is where a forced release stops. Once full, the reorderer
	// forces out events down to it.
	lowWater int
	forcing  bool

	// maxTS is the maximum timestamp observed for each source.
	maxTS []int64
	// initialized distinguishes an unseen source from a timestamp of zero.
	initialized []bool

	n           uint64
	lastEmitted int64

	onLate LateHook

	emitted uint64
	late    uint64
	forced  uint64
}

// ReorderConfig configures a Reorderer. Slack and Lag are in nanoseconds.
type ReorderConfig struct {
	Sources    int
	Slack      int64
	Lag        int64
	MaxPending int
	// ForceBatch is how many events a full reorderer forces out at once. A
	// batch, not one event at a time, spares the sources that wait for room
	// a wake-up per event. Zero means one.
	ForceBatch int
}

// NewReorderer creates a best-effort timestamp reorderer.
func NewReorderer(c ReorderConfig) *Reorderer {
	switch {
	case c.Sources <= 0:
		panic("pipeline: sources must be positive")
	case c.Slack < 0:
		panic("pipeline: slack must be non-negative")
	case c.Lag <= 0:
		panic("pipeline: lag must be greater than zero")
	case c.MaxPending <= 0:
		panic("pipeline: maxPending must be positive")
	}

	r := &Reorderer{
		slack:       c.Slack,
		lag:         c.Lag,
		maxPending:  c.MaxPending,
		lowWater:    c.MaxPending - min(max(c.ForceBatch, 1), c.MaxPending),
		maxTS:       make([]int64, c.Sources),
		initialized: make([]bool, c.Sources),
		lastEmitted: math.MinInt64,
	}
	r.h = make(eventHeap, 0, min(c.MaxPending, 1<<12))
	return r
}

// saturatingSub returns a-b, saturating at the int64 limits on overflow.
func saturatingSub(a, b int64) int64 {
	if b > 0 && a < math.MinInt64+b {
		return math.MinInt64
	}
	if b < 0 && a > math.MaxInt64+b {
		return math.MaxInt64
	}
	return a - b
}

// SetLateHook registers a callback for events that arrive behind the released
// stream. It is meant for tuning lag and slack. Pass nil to remove it.
func (r *Reorderer) SetLateHook(h LateHook) { r.onLate = h }

// Len returns the number of pending events.
func (r *Reorderer) Len() int { return len(r.h) }

// Add inserts an event that arrived from the given event source at time now.
func (r *Reorderer) Add(sourceID SourceID, ev *event.Event, now int64) {
	if sourceID < 0 || int(sourceID) >= len(r.maxTS) {
		panic(fmt.Sprintf("pipeline: invalid source index %d", sourceID))
	}
	if ev == nil {
		return
	}

	key := ev.Timestamp.UnixNano()

	r.n++
	r.h.push(node{key: key, n: r.n, ev: ev})

	if !r.initialized[sourceID] || key > r.maxTS[sourceID] {
		r.maxTS[sourceID] = key
	}
	r.initialized[sourceID] = true

	if key < r.lastEmitted && r.onLate != nil {
		r.onLate(
			sourceID,
			saturatingSub(r.lastEmitted, key),
			saturatingSub(now, key),
		)
	}
}

// Watermark returns the timestamp up to which events can be released. Every
// source frontier is clamped to at least now-lag, because anything not yet
// delivered by a source is newer than that. A quiet source therefore cannot
// hold the watermark back past now-lag, and it cannot be declared complete
// beyond it either.
func (r *Reorderer) Watermark(now int64) (wm int64) {
	floor := saturatingSub(now, r.lag)
	wm = math.MaxInt64

	for i, ts := range r.maxTS {
		frontier := floor
		if r.initialized[i] && ts > frontier {
			frontier = ts
		}
		if frontier < wm {
			wm = frontier
		}
	}

	return saturatingSub(wm, r.slack)
}

// Next releases the oldest pending event if it is at or below the watermark.
// Once the heap is full it releases the oldest events regardless, down to the
// low-water mark (bounded memory beats strict order), and counts them as
// forced.
func (r *Reorderer) Next(wm int64) (*event.Event, bool) {
	if len(r.h) == 0 {
		return nil, false
	}

	forced := r.h[0].key > wm
	if forced {
		if len(r.h) >= r.maxPending {
			r.forcing = true
		}
		if !r.forcing || len(r.h) <= r.lowWater {
			r.forcing = false
			return nil, false
		}
	}

	e := r.h.pop()

	if forced {
		r.forced++
	}

	if e.key < r.lastEmitted {
		r.late++
	} else {
		r.lastEmitted = e.key
	}

	r.emitted++
	return e.ev, true
}

// Stats returns a snapshot of the counters. Like every other method, it must
// not run concurrently with the owner. The pipeline reads it under its lock.
func (r *Reorderer) Stats() ReorderStats {
	return ReorderStats{
		Emitted: r.emitted,
		Late:    r.late,
		Forced:  r.forced,
		Pending: len(r.h),
	}
}
