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
	"time"

	"github.com/rabbitstack/fibratus/pkg/sys/etw"
)

// statsInterval is how often the session statistics are sampled.
const statsInterval = 5 * time.Second

// Stats are the statistics of a trace. The loss and write counters are
// cumulative over the lifetime of the trace, across session restarts. The
// buffer counts are gauges of the running session.
type Stats struct {
	EventsLost      uint64 // events dropped because no buffer was free
	BuffersLost     uint64 // buffers that couldn't be delivered to the consumer
	BuffersWritten  uint64
	NumberOfBuffers uint32
	FreeBuffers     uint32
	loggerThreadID  uintptr
}

// StatsSample folds the counters of successive session instances into
// lifetime totals.
type StatsSample struct {
	total Stats
	prev  Stats
}

// reset resets the stats counters to begin at zero.
func (s *StatsSample) reset() { s.prev = Stats{} }

// add folds a sample of the current session into the totals.
func (s *StatsSample) add(p *etw.EventTraceProperties) Stats {
	cur := Stats{
		EventsLost:     uint64(p.EventsLost),
		BuffersLost:    uint64(p.RealTimeBuffersLost),
		BuffersWritten: uint64(p.BuffersWritten),
		loggerThreadID: p.LoggerThreadID,
	}

	if (s.prev.loggerThreadID != 0 && cur.loggerThreadID != s.prev.loggerThreadID) ||
		cur.EventsLost < s.prev.EventsLost ||
		cur.BuffersLost < s.prev.BuffersLost ||
		cur.BuffersWritten < s.prev.BuffersWritten {
		s.reset()
	}

	s.total.EventsLost += cur.EventsLost - s.prev.EventsLost
	s.total.BuffersLost += cur.BuffersLost - s.prev.BuffersLost
	s.total.BuffersWritten += cur.BuffersWritten - s.prev.BuffersWritten
	s.total.NumberOfBuffers = p.NumberOfBuffers
	s.total.FreeBuffers = p.FreeBuffers
	s.prev = cur
	return s.total
}

// Stats returns the channel that receives the statistics every statsInterval
// while the session runs. It keeps only the latest sample. A slow reader skips
// samples but loses no counts, since they are cumulative. The channel is never
// closed and outlives session restarts.
func (t *trace) Stats() <-chan Stats { return t.stats }

// startStats spawns the sampler of the session that has just started.
func (t *trace) startStats() {
	t.stopStats()
	t.sample.reset()
	quit, done := make(chan struct{}), make(chan struct{})
	t.statsQuit, t.statsDone = quit, done
	go func() {
		defer close(done)
		tick := time.NewTicker(statsInterval)
		defer tick.Stop()
		for {
			select {
			case <-quit:
				t.sampleStats() // the losses since the last tick
				return
			case <-tick.C:
				t.sampleStats()
			}
		}
	}()
}

// stopStats stops the sampler and waits for it. Call it before the session
// is stopped so the final sample still finds the session.
func (t *trace) stopStats() {
	if t.statsQuit == nil {
		return
	}
	close(t.statsQuit)
	<-t.statsDone
	t.statsQuit, t.statsDone = nil, nil
}

func (t *trace) sampleStats() {
	props, err := etw.QueryTrace(t.name)
	if err == nil {
		t.publishStats(t.sample.add(&props))
	}
}

// publishStats replaces the pending sample. The sampler is the only sender,
// so the send can't block once the channel is drained.
func (t *trace) publishStats(s Stats) {
	select {
	case <-t.stats:
	default:
	}
	t.stats <- s
}
