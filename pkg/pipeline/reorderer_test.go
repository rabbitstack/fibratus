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
	"slices"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/stretchr/testify/assert"
)

func evAt(ts int64) *event.Event { return &event.Event{Timestamp: time.Unix(0, ts)} }

func release(r *Reorderer, now int64) []int64 {
	var out []int64
	wm := r.Watermark(now)
	for {
		ev, more := r.Next(wm)
		if !more {
			return out
		}
		out = append(out, ev.Timestamp.UnixNano())
	}
}

func TestReorderMergesTwoSources(t *testing.T) {
	r := NewReorderer(ReorderConfig{Sources: 2, Slack: 0, Lag: 1 << 60, MaxPending: 1 << 10})

	// Source 0 runs ahead. source 1 hasn't spoken yet, so nothing may leave.
	for _, ts := range []int64{1, 3, 5} {
		r.Add(0, evAt(ts), ts)
	}
	if got := release(r, 0); len(got) != 0 {
		t.Fatalf("released %v before source 1 reported", got)
	}

	// Source 1 reports ts=2: The watermark becomes min(5,2)=2.
	r.Add(1, evAt(2), 2)
	if got := release(r, 0); !slices.Equal(got, []int64{1, 2}) {
		t.Fatalf("released %v, want [1 2]", got)
	}

	r.Add(1, evAt(4), 4)
	r.Add(1, evAt(6), 6)
	if got := release(r, 0); !slices.Equal(got, []int64{3, 4, 5}) {
		t.Fatalf("released %v, want [3 4 5]", got)
	}

	// 6 stays until source 0 moves past it; the final flush releases it.
	ev, ok := r.Next(1 << 62)
	if !ok || ev.Timestamp.UnixNano() != 6 {
		t.Fatalf("flush = %v %v", ev, ok)
	}
	if s := r.Stats(); s.Late != 0 || s.Forced != 0 || s.Emitted != 6 {
		t.Fatalf("stats = %+v", s)
	}
}

func TestReorderSlackHoldsBackRecentEvents(t *testing.T) {
	r := NewReorderer(ReorderConfig{Sources: 1, Slack: 10, Lag: 1 << 60, MaxPending: 1 << 10})
	r.Add(0, evAt(100), 100)
	r.Add(0, evAt(105), 105)
	if got := release(r, 0); len(got) != 0 {
		t.Fatalf("released %v inside the slack window", got)
	}
	r.Add(0, evAt(111), 111) // watermark = 111-10 = 101
	if got := release(r, 0); !slices.Equal(got, []int64{100}) {
		t.Fatalf("released %v, want [100]", got)
	}
	// A straggler within the slack is still ordered correctly.
	r.Add(0, evAt(102), 102)
	r.Add(0, evAt(120), 120) // watermark = 110
	if got := release(r, 0); !slices.Equal(got, []int64{102, 105}) {
		t.Fatalf("released %v, want [102 105]", got)
	}
}

func TestReorderIdlesourceDoesNotFreezeWatermark(t *testing.T) {
	r := NewReorderer(ReorderConfig{Sources: 2, Slack: 0, Lag: 10, MaxPending: 1 << 10})
	r.Add(0, evAt(5), 18)
	r.Add(0, evAt(7), 18)

	// At now=20 source 1 has been silent for 20 >= 10 and source 0 has not.
	if got := release(r, 20); !slices.Equal(got, []int64{5, 7}) {
		t.Fatalf("released %v, want [5 7]", got)
	}

	// Before the idle timeout the silent source still holds the watermark.
	r2 := NewReorderer(ReorderConfig{Sources: 2, Slack: 0, Lag: 10, MaxPending: 1 << 10})
	r2.Add(0, evAt(5), 5)
	if got := release(r2, 5); len(got) != 0 {
		t.Fatalf("released %v before the idle timeout", got)
	}
}

func TestReorderCountsLateEvents(t *testing.T) {
	r := NewReorderer(ReorderConfig{Sources: 1, Slack: 0, Lag: 1 << 60, MaxPending: 1 << 10})
	r.Add(0, evAt(10), 10)
	r.Add(0, evAt(20), 20)
	release(r, 0) // releases 10 (watermark 20 releases both actually)
	r.Add(0, evAt(4), 4)
	got := release(r, 0)
	if !slices.Equal(got, []int64{4}) {
		t.Fatalf("late event released as %v", got)
	}
	if s := r.Stats(); s.Late != 1 {
		t.Fatalf("Late = %d, want 1", s.Late)
	}
}

func TestReorderForcesReleaseWhenFull(t *testing.T) {
	r := NewReorderer(ReorderConfig{Sources: 2, Slack: 0, Lag: 1 << 60, MaxPending: 3})
	for _, ts := range []int64{30, 10, 20} { // source 1 never reports
		r.Add(0, evAt(ts), ts)
	}
	got := release(r, 0)
	if !slices.Equal(got, []int64{10}) {
		t.Fatalf("released %v, want the oldest only", got)
	}
	if s := r.Stats(); s.Forced != 1 {
		t.Fatalf("Forced = %d, want 1", s.Forced)
	}
}

func TestReorderStableForEqualTimestamps(t *testing.T) {
	r := NewReorderer(ReorderConfig{Sources: 1, Slack: 0, Lag: 1 << 60, MaxPending: 1 << 10})
	var evs []*event.Event
	for i := 0; i < 5; i++ {
		e := evAt(50)
		e.PID = uint32(i)
		evs = append(evs, e)
		r.Add(0, e, 50)
	}
	for i := 0; i < 5; i++ {
		got, ok := r.Next(1 << 62)
		if !ok || got != evs[i] {
			t.Fatalf("arrival order not preserved at %d", i)
		}
	}
}

func TestHeapOrdersRandomInput(t *testing.T) {
	var h eventHeap
	in := []int64{9, 3, 7, 1, 8, 2, 5, 4, 6, 0, 3, 3}
	for i, k := range in {
		h.push(node{key: k, n: uint64(i)})
	}
	var out []int64
	for len(h) > 0 {
		out = append(out, h.pop().key)
	}
	if !slices.IsSorted(out) || len(out) != len(in) {
		t.Fatalf("heap output %v", out)
	}
}

func TestReorderForcesABatchOnceFull(t *testing.T) {
	r := NewReorderer(ReorderConfig{Sources: 2, Lag: 1 << 60, MaxPending: 8, ForceBatch: 3})
	for ts := int64(1); ts <= 7; ts++ { // source 1 never reports
		r.Add(0, evAt(ts), ts)
	}
	if got := release(r, 0); len(got) != 0 {
		t.Fatalf("released %v before the reorderer was full", got)
	}
	r.Add(0, evAt(8), 8)
	if got := release(r, 0); !slices.Equal(got, []int64{1, 2, 3}) {
		t.Fatalf("released %v, want the three oldest", got)
	}
	// below MaxPending again, so nothing is forced until it fills up
	r.Add(0, evAt(9), 9)
	if got := release(r, 0); len(got) != 0 {
		t.Fatalf("released %v below MaxPending", got)
	}
	if s := r.Stats(); s.Forced != 3 || s.Pending != 6 {
		t.Fatalf("stats = %+v", s)
	}
}

type arrival struct {
	src     SourceID
	ts, now int64
}

func TestReorderFloors(t *testing.T) {
	caughtUp := []arrival{{0, 60, 60}, {0, 65, 65}, {1, 50, 52}}
	behind := []arrival{{0, 60, 60}, {0, 65, 65}, {1, 50, 90}}
	unseen := []arrival{{0, 50, 50}}

	var tests = []struct {
		name   string
		maxLag int64
		adds   []arrival
		now    int64
		want   []int64
	}{
		{"caught up source holds lag", 100, caughtUp, 70, []int64{50, 60}},
		{"caught up source releases past lag", 100, caughtUp, 80, []int64{50, 60, 65}},
		{"behind source holds max lag", 100, behind, 100, []int64{50}},
		{"behind source releases past max lag", 100, behind, 165, []int64{50, 60, 65}},
		{"unseen source holds max lag", 100, unseen, 70, nil},
		{"unseen source releases past max lag", 100, unseen, 150, []int64{50}},
		{"max lag defaults to lag", 0, behind, 100, []int64{50, 60, 65}},
		{"future timestamp is capped at arrival", 100, []arrival{{0, 1 << 50, 50}, {1, 60, 60}}, 60, nil},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewReorderer(ReorderConfig{Sources: 2, Lag: 10, MaxLag: tt.maxLag, MaxPending: 1 << 10})
			for _, a := range tt.adds {
				r.Add(a.src, evAt(a.ts), a.now)
			}
			assert.Equal(t, tt.want, release(r, tt.now))
		})
	}
}

func TestReorderRejectsMaxLagBelowLag(t *testing.T) {
	assert.Panics(t, func() {
		NewReorderer(ReorderConfig{Sources: 1, Lag: 10, MaxLag: 5, MaxPending: 1})
	})
}

func BenchmarkWatermark(b *testing.B) {
	r := NewReorderer(ReorderConfig{Sources: 2, Lag: 850e6, MaxLag: 2650e6, MaxPending: 1 << 10})
	now := time.Now().UnixNano()
	r.Add(0, evAt(now-1e6), now)
	r.Add(1, evAt(now-2e9), now)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		now++
		_ = r.Watermark(now)
	}
}
