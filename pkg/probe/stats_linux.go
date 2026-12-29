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
	"encoding/json"
	"expvar"
	"sync"
	"sync/atomic"

	"github.com/rabbitstack/fibratus/internal/ebpf"
)

var (
	publishStats sync.Once
	// published is the probe statistics reported by the expvar.
	published atomic.Pointer[Stats]
)

// Stats stores the runtime statistics of the probe.
type Stats struct {
	EventsProcessed atomic.Uint64 // events offered to the handlers and consumers
	EventsExcluded  atomic.Uint64 // events of the processes that are left out
	EventsUnknown   atomic.Uint64 // records of a type no event exists for
	EventsMalformed atomic.Uint64 // records that couldn't be decoded

	ProcessesMissed atomic.Uint64 // events whose process was absent from the state
	ProcessResyncs  atomic.Uint64 // scans merged into the state to make up for lost records

	Stream StreamStats

	// Approvers is what the programs did to the events of each type that rules may
	// narrow down. It has no entries without a rule set.
	Approvers atomic.Pointer[map[string]ApproverStats]
}

// StreamStats represents the statistics of the ring buffer and of the programs that
// fill it.
type StreamStats struct {
	Events      atomic.Uint64 // records read
	RingbufFull atomic.Uint64 // records lost because the reader fell behind
	ArenaBusy   atomic.Uint64 // records lost for the lack of memory to assemble them
	StateLost   atomic.Uint64 // how many of the lost records the process state depends on
	RunsSkipped atomic.Uint64 // runs of the programs that the kernel left out

	CallstacksFailed atomic.Uint64 // callstacks that are missing or have gaps
}

// store records a sample of the counters of the programs.
func (s *StreamStats) store(c ebpf.Stats) {
	s.RingbufFull.Store(c.RingbufFull)
	s.ArenaBusy.Store(c.ArenaBusy)
	s.StateLost.Store(c.StateLost)
	s.RunsSkipped.Store(c.Skipped)
	s.CallstacksFailed.Store(c.CallstackFailed)
}

// load returns the number of records that were lost, and the number of all records,
// read or lost. It feeds the pressure monitor of the stream watchdog.
func (s *StreamStats) load() (lost, offered uint64) {
	lost = s.RingbufFull.Load() + s.ArenaBusy.Load()
	return lost, lost + s.Events.Load()
}

type StreamStatsJSON struct {
	Events      uint64 `json:"events"`
	RingbufFull uint64 `json:"ringbuf.full"`
	ArenaBusy   uint64 `json:"arena.busy"`
	StateLost   uint64 `json:"state.lost"`
	RunsSkipped uint64 `json:"runs.skipped"`

	CallstacksFailed uint64 `json:"callstacks.failed"`
}

func (s *StreamStats) snapshot() StreamStatsJSON {
	return StreamStatsJSON{
		Events:      s.Events.Load(),
		RingbufFull: s.RingbufFull.Load(),
		ArenaBusy:   s.ArenaBusy.Load(),
		StateLost:   s.StateLost.Load(),
		RunsSkipped: s.RunsSkipped.Load(),

		CallstacksFailed: s.CallstacksFailed.Load(),
	}
}

// ApproverStats tells what became of the events of a type.
type ApproverStats struct {
	Approvals  uint64 `json:"approvals"`
	Rejections uint64 `json:"rejections"`
	// AcceptAllRule is the rule that keeps the events from being narrowed down.
	AcceptAllRule string `json:"accept.all.rule,omitempty"`
}

// MarshalJSON encodes a snapshot of the counters.
func (s *Stats) MarshalJSON() ([]byte, error) {
	var approvers map[string]ApproverStats
	if a := s.Approvers.Load(); a != nil {
		approvers = *a
	}
	return json.Marshal(struct {
		EventsProcessed uint64 `json:"events.processed"`
		EventsExcluded  uint64 `json:"events.excluded"`
		EventsUnknown   uint64 `json:"events.unknown"`
		EventsMalformed uint64 `json:"events.malformed"`

		ProcessesMissed uint64 `json:"processes.missed"`
		ProcessResyncs  uint64 `json:"process.resyncs"`

		Stream StreamStatsJSON `json:"stream"`

		Approver map[string]ApproverStats `json:"approver,omitempty"`
	}{
		EventsProcessed: s.EventsProcessed.Load(),
		EventsExcluded:  s.EventsExcluded.Load(),
		EventsUnknown:   s.EventsUnknown.Load(),
		EventsMalformed: s.EventsMalformed.Load(),
		ProcessesMissed: s.ProcessesMissed.Load(),
		ProcessResyncs:  s.ProcessResyncs.Load(),
		Stream:          s.Stream.snapshot(),
		Approver:        approvers,
	})
}

// ExpvarPublish exposes the statistics under the probe variable. Expvar names can
// only be published once, so the statistics that called it last are reported.
func (s *Stats) ExpvarPublish() {
	published.Store(s)
	publishStats.Do(func() {
		expvar.Publish("probe", expvar.Func(func() any { return published.Load() }))
	})
}
