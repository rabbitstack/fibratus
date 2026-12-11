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

package etw

import (
	"testing"

	"github.com/rabbitstack/fibratus/pkg/sys/etw"
	"github.com/stretchr/testify/assert"
)

func props(lost, rtLost, logLost, written uint32, thread uintptr) *etw.EventTraceProperties {
	return &etw.EventTraceProperties{
		EventsLost:          lost,
		RealTimeBuffersLost: rtLost,
		LogBuffersLost:      logLost,
		BuffersWritten:      written,
		LoggerThreadID:      thread,
		NumberOfBuffers:     64,
		FreeBuffers:         lost % 64,
	}
}

func TestStatsAccumulator(t *testing.T) {
	tests := []struct {
		name    string
		samples []*etw.EventTraceProperties
		rebase  int // index of the sample preceded by a rebase, -1 for none
		want    Stats
	}{
		{
			name:    "first sample counts in full",
			samples: []*etw.EventTraceProperties{props(10, 2, 1, 100, 7)},
			rebase:  -1,
			want:    Stats{EventsLost: 10, BuffersLost: 2, BuffersWritten: 100, NumberOfBuffers: 64, FreeBuffers: 10},
		},
		{
			name:    "samples of one session add deltas",
			samples: []*etw.EventTraceProperties{props(10, 2, 0, 100, 7), props(15, 2, 0, 180, 7), props(15, 3, 0, 200, 7)},
			rebase:  -1,
			want:    Stats{EventsLost: 15, BuffersLost: 3, BuffersWritten: 200, NumberOfBuffers: 64, FreeBuffers: 15},
		},
		{
			name:    "our restart starts a new session from zero",
			samples: []*etw.EventTraceProperties{props(10, 0, 0, 100, 7), props(4, 0, 0, 30, 9)},
			rebase:  1,
			want:    Stats{EventsLost: 14, BuffersWritten: 130, NumberOfBuffers: 64, FreeBuffers: 4},
		},
		{
			name:    "session recreated behind our back is detected by its thread",
			samples: []*etw.EventTraceProperties{props(10, 0, 0, 100, 7), props(12, 0, 0, 120, 8)},
			rebase:  -1,
			want:    Stats{EventsLost: 22, BuffersWritten: 220, NumberOfBuffers: 64, FreeBuffers: 12},
		},
		{
			name:    "session recreated behind our back is detected by its counters",
			samples: []*etw.EventTraceProperties{props(10, 0, 0, 100, 0), props(3, 0, 0, 20, 0)},
			rebase:  -1,
			want:    Stats{EventsLost: 13, BuffersWritten: 120, NumberOfBuffers: 64, FreeBuffers: 3},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var sample StatsSample
			var got Stats
			for i, p := range tt.samples {
				if i == tt.rebase {
					sample.reset()
				}
				got = sample.add(p)
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestStatsChannelKeepsTheLatestSample(t *testing.T) {
	tr := newTraceBase("fibratus-test", etw.KernelTraceControlGUID, nil)
	tr.publishStats(Stats{EventsLost: 1})
	tr.publishStats(Stats{EventsLost: 5}) // nobody read the first one, it must not block

	select {
	case s := <-tr.Stats():
		assert.Equal(t, uint64(5), s.EventsLost)
	default:
		t.Fatal("no sample")
	}
	select {
	case s := <-tr.Stats():
		t.Fatalf("stale sample left behind: %+v", s)
	default:
	}
}

func TestStopStatsWithoutStart(t *testing.T) {
	tr := newTraceBase("fibratus-test", etw.KernelTraceControlGUID, nil)
	tr.stopStats() // Start restarts a running session through Stop before any sampler exists
}
