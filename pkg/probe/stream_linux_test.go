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

package probe

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestStream(handler ebpf.EventRecordHandler) *eventStream {
	return newEventStream("events", handler, ebpf.NewClock(), &StreamStats{}, nil)
}

func noopHandler(*ebpf.EventRecord) error { return nil }

// recordAt builds a record stamped with the given time since boot.
func recordAt(ts uint64) *ebpf.EventRecord {
	return &ebpf.EventRecord{Header: ebpf.Header{Timestamp: ts}}
}

func TestStreamBeatsOnEventTime(t *testing.T) {
	failure := errors.New("failure")
	s := newTestStream(func(*ebpf.EventRecord) error { return failure })
	require.False(t, s.IsStarted())

	base := s.clock.Now()
	require.ErrorIs(t, s.handle(recordAt(base)), failure)
	assert.True(t, s.IsStarted())
	assert.Equal(t, int64(base), s.newest.Load())
	assert.Equal(t, uint64(1), s.stats.Events.Load())

	// within the beat interval the atomics are left alone
	require.ErrorIs(t, s.handle(recordAt(base+uint64(beatInterval)-1)), failure)
	assert.Equal(t, int64(base), s.newest.Load())
	assert.Equal(t, uint64(1), s.stats.Events.Load())

	require.ErrorIs(t, s.handle(recordAt(base+uint64(beatInterval))), failure)
	assert.Equal(t, int64(base)+beatInterval, s.newest.Load())
	assert.Equal(t, uint64(3), s.stats.Events.Load())
}

// A quiet host may not produce a record for a long time. The stream is only behind if
// there are records left to read.
func TestStreamDelay(t *testing.T) {
	s := newTestStream(noopHandler)
	s.flow.EventDelayTimeout = time.Second

	require.NoError(t, s.handle(recordAt(s.clock.Now()-uint64(2*time.Second))))
	reason, ok := s.IsHealthy(0)
	assert.False(t, ok)
	assert.Contains(t, string(reason), string(health.ReasonEventDelay))

	s.idle()
	_, ok = s.IsHealthy(0)
	assert.True(t, ok)
}

// The supervisor drives ObservePressure, here with a synthetic clock.
func TestLostRecordsDegradeTheStream(t *testing.T) {
	tests := []struct {
		name string
		lose func(c *ebpf.Stats, second int)
		want string
	}{
		{
			name: "sustained",
			lose: func(c *ebpf.Stats, _ int) {
				c.RingbufFull += 600
				c.ArenaBusy += 400
			},
			want: "dropping 10.0%",
		},
		{
			name: "process state",
			lose: func(c *ebpf.Stats, second int) {
				if second == 100 {
					c.RingbufFull++
					c.StateLost++
				}
			},
			want: "1 critical events lost",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestStream(noopHandler)
			now := time.Now()
			var counters ebpf.Stats
			for second := range 140 { // past the default window and sustain
				s.stats.Events.Add(9000)
				tt.lose(&counters, second)
				s.stats.store(counters)
				now = now.Add(time.Second)
				s.ObservePressure(now)
			}
			reason, ok := s.IsHealthy(0)
			assert.False(t, ok)
			assert.Contains(t, string(reason), string(health.ReasonPressure))
			assert.Contains(t, string(reason), tt.want)
		})
	}
}

func TestStreamRestartAfterCloseIsNoop(t *testing.T) {
	s := newTestStream(noopHandler)
	require.ErrorIs(t, s.restart(context.Background()), ebpf.ErrNotInitialized)
	s.MarkTerminated()
	require.NoError(t, s.restart(context.Background()))
}

func TestStatsJSON(t *testing.T) {
	var s Stats
	s.EventsProcessed.Store(1)
	s.EventsExcluded.Store(2)
	s.EventsUnknown.Store(3)
	s.EventsMalformed.Store(4)
	s.ProcessesMissed.Store(5)
	s.ProcessResyncs.Store(6)
	s.Stream.Events.Store(7)
	s.Stream.store(ebpf.Stats{RingbufFull: 8, ArenaBusy: 9, StateLost: 10, Skipped: 11})
	s.Stream.HooksSilent.Store(12)
	want := `{
		"events.processed": 1, "events.excluded": 2, "events.unknown": 3, "events.malformed": 4,
		"processes.missed": 5, "process.resyncs": 6,
		"stream": {
			"events": 7, "ringbuf.full": 8, "arena.busy": 9, "state.lost": 10, "runs.skipped": 11,
			"hooks.silent": 12
		}%s
	}`
	b, err := json.Marshal(&s)
	require.NoError(t, err)
	assert.JSONEq(t, fmt.Sprintf(want, ""), string(b))

	s.Approvers.Store(&map[string]ApproverStats{
		"openat": {Approvals: 13, Rejections: 14},
		"mmap":   {AcceptAllRule: "Shellcode"},
	})
	b, err = json.Marshal(&s)
	require.NoError(t, err)
	assert.JSONEq(t, fmt.Sprintf(want, `, "approver": {
		"openat": {"approvals": 13, "rejections": 14},
		"mmap": {"approvals": 0, "rejections": 0, "accept.all.rule": "Shellcode"}
	}`), string(b))
}

func BenchmarkStreamHandle(b *testing.B) {
	s := newTestStream(noopHandler)
	rec := recordAt(s.clock.Now())
	for b.Loop() {
		rec.Header.Timestamp += 500
		if err := s.handle(rec); err != nil {
			b.Fatal(err)
		}
	}
}
