/*
 * Copyright 2019-2026 by Nedim Sabic Sabic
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

	libetw "github.com/rabbitstack/fibratus/internal/etw"
)

// publishStats guards the one-time publication of the probe statistics.
var publishStats sync.Once

// Stats stores numerous probe runtime statistics.
type Stats struct {
	MmapRundowns atomic.Uint32
	FileRundowns atomic.Uint32
	KCBRundowns  atomic.Uint32

	FileObjectsUnresolved atomic.Uint64

	KCBUnresolved           atomic.Uint64
	IODevicesUnresolved     atomic.Uint64
	IODevicesLoadFailures   atomic.Uint32
	IODevicesLoaded         atomic.Uint32
	RegistryDataCompletions atomic.Uint64
	RegistryDataReads       atomic.Uint64

	EventsProcessed atomic.Uint64
	EventsExcluded  atomic.Uint64

	Approver  ApproverStats
	Callstack CallstackStats

	KernelSession TraceStats
	UserSession   TraceStats
}

// TraceStats represents trace statistics.
type TraceStats struct {
	Events         atomic.Uint64 // records delivered to the callback
	EventsLost     atomic.Uint64
	BuffersLost    atomic.Uint64
	BuffersWritten atomic.Uint64
	Buffers        atomic.Uint32
	FreeBuffers    atomic.Uint32
}

// store records a statistics sample of the session.
func (s *TraceStats) store(st libetw.Stats) {
	s.EventsLost.Store(st.EventsLost)
	s.BuffersLost.Store(st.BuffersLost)
	s.BuffersWritten.Store(st.BuffersWritten)
	s.Buffers.Store(st.NumberOfBuffers)
	s.FreeBuffers.Store(st.FreeBuffers)
}

// load returns the events the session lost and the events it was offered,
// delivered or lost. It feeds the pressure monitor of the trace watchdog.
func (s *TraceStats) load() (lost, offered uint64) {
	lost = s.EventsLost.Load()
	return lost, lost + s.Events.Load()
}

type TraceStatsJSON struct {
	Records        uint64 `json:"events"`
	EventsLost     uint64 `json:"events.lost"`
	BuffersLost    uint64 `json:"buffers.lost"`
	BuffersWritten uint64 `json:"buffers.written"`
	Buffers        uint32 `json:"buffers"`
	FreeBuffers    uint32 `json:"buffers.free"`
}

func (s *TraceStats) snapshot() TraceStatsJSON {
	return TraceStatsJSON{
		Records:        s.Events.Load(),
		EventsLost:     s.EventsLost.Load(),
		BuffersLost:    s.BuffersLost.Load(),
		BuffersWritten: s.BuffersWritten.Load(),
		Buffers:        s.Buffers.Load(),
		FreeBuffers:    s.FreeBuffers.Load(),
	}
}

// MarshalJSON encodes a snapshot of the counters.
func (s *Stats) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		MmapRundowns uint32 `json:"mmap.rundowns"`
		FileRundowns uint32 `json:"file.rundowns"`
		KCBRundowns  uint32 `json:"kcb.rundowns"`

		FileObjectsUnresolved   uint64 `json:"file.objects.unresolved"`
		KCBUnresolved           uint64 `json:"kcb.unresolved"`
		IODevicesUnresolved     uint64 `json:"device.names.unresolved"`
		IODevicesLoadFailures   uint32 `json:"device.load.failures"`
		IODevicesLoaded         uint32 `json:"device.loaded"`
		RegistryDataCompletions uint64 `json:"registry.data.completions"`
		RegistryDataReads       uint64 `json:"registry.data.reads"`

		EventsProcessed uint64 `json:"events.processed"`
		EventsExcluded  uint64 `json:"events.excluded"`

		Approver struct {
			FileApprovals      uint64 `json:"file.approvals"`
			FileRejections     uint64 `json:"file.rejections"`
			RegistryApprovals  uint64 `json:"registry.approvals"`
			RegistryRejections uint64 `json:"registry.rejections"`
			ProcessApprovals   uint64 `json:"process.approvals"`
			ProcessRejections  uint64 `json:"process.rejections"`
		} `json:"approver"`

		Callstack struct {
			Flushes                     uint64            `json:"flushes"`
			FlushesProcs                map[string]uint64 `json:"flushes.procs"`
			FlushesEvents               map[string]uint64 `json:"flushes.events"`
			UnorderedMatches            uint64            `json:"unordered.matches"`
			UnorderedEnqueued           uint64            `json:"unordered.enqueued"`
			SurrogateProcessCompletions uint64            `json:"surrogate.completions"`
		} `json:"callstack"`

		Traces struct {
			Kernel TraceStatsJSON `json:"kernel"`
			User   TraceStatsJSON `json:"user"`
		} `json:"traces"`
	}{
		MmapRundowns:            s.MmapRundowns.Load(),
		FileRundowns:            s.FileRundowns.Load(),
		KCBRundowns:             s.KCBRundowns.Load(),
		KCBUnresolved:           s.KCBUnresolved.Load(),
		IODevicesUnresolved:     s.IODevicesUnresolved.Load(),
		IODevicesLoadFailures:   s.IODevicesLoadFailures.Load(),
		IODevicesLoaded:         s.IODevicesLoaded.Load(),
		FileObjectsUnresolved:   s.FileObjectsUnresolved.Load(),
		RegistryDataCompletions: s.RegistryDataCompletions.Load(),
		RegistryDataReads:       s.RegistryDataReads.Load(),

		EventsProcessed: s.EventsProcessed.Load(),
		EventsExcluded:  s.EventsExcluded.Load(),

		Approver: struct {
			FileApprovals      uint64 `json:"file.approvals"`
			FileRejections     uint64 `json:"file.rejections"`
			RegistryApprovals  uint64 `json:"registry.approvals"`
			RegistryRejections uint64 `json:"registry.rejections"`
			ProcessApprovals   uint64 `json:"process.approvals"`
			ProcessRejections  uint64 `json:"process.rejections"`
		}{
			FileApprovals:      s.Approver.FileApprovals.Load(),
			FileRejections:     s.Approver.FileRejections.Load(),
			RegistryApprovals:  s.Approver.RegistryApprovals.Load(),
			RegistryRejections: s.Approver.RegistryRejections.Load(),
			ProcessApprovals:   s.Approver.ProcessApprovals.Load(),
			ProcessRejections:  s.Approver.ProcessRejections.Load(),
		},
		Callstack: struct {
			Flushes                     uint64            `json:"flushes"`
			FlushesProcs                map[string]uint64 `json:"flushes.procs"`
			FlushesEvents               map[string]uint64 `json:"flushes.events"`
			UnorderedMatches            uint64            `json:"unordered.matches"`
			UnorderedEnqueued           uint64            `json:"unordered.enqueued"`
			SurrogateProcessCompletions uint64            `json:"surrogate.completions"`
		}{
			Flushes:                     s.Callstack.Flushes.Load(),
			FlushesProcs:                s.Callstack.Procs(),
			FlushesEvents:               s.Callstack.Events(),
			UnorderedMatches:            s.Callstack.UnorderedMatches.Load(),
			UnorderedEnqueued:           s.Callstack.UnorderedEnqueued.Load(),
			SurrogateProcessCompletions: s.Callstack.SurrogateProcessCompletions.Load(),
		},
		Traces: struct {
			Kernel TraceStatsJSON `json:"kernel"`
			User   TraceStatsJSON `json:"user"`
		}{
			Kernel: s.KernelSession.snapshot(),
			User:   s.UserSession.snapshot(),
		},
	})
}

// ExpvarPublish exposes the statistics under the probe variable.
func (s *Stats) ExpvarPublish() {
	publishStats.Do(func() {
		expvar.Publish("probe", expvar.Func(func() any { return s }))
	})
}
