//go:build windows

/*
 * Copyright 2021-present by Nedim Sabic Sabic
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

package rules

import (
	"fmt"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/policy"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/util/testutil"
	"github.com/stretchr/testify/require"
)

const benchPairs = 1024

// benchEvents builds the pid-distinct events that seed and complete a two step chain.
func benchEvents(first, second event.Type) (seeds, ends []*event.Event) {
	seeds = make([]*event.Event, benchPairs)
	ends = make([]*event.Event, benchPairs)
	for i := range seeds {
		pid := uint32(i + 1)
		seeds[i] = makeEvent(first, pid)
		ends[i] = makeEvent(second, pid, testutil.WithOffset(time.Millisecond))
	}
	return
}

func BenchmarkSequenceEvaluate(b *testing.B) {
	const (
		unlinked = `
			sequence
			  maxspan 1m
			  |evt.name = 'CreateProcess'|
			  |evt.name = 'CreateFile'|`
		linked = `
			sequence
			  maxspan 1m
			  |evt.name = 'CreateProcess'| by ps.pid
			  |evt.name = 'CreateFile'| by ps.pid`
		threeSteps = `
			sequence
			  maxspan 1m
			  |evt.name = 'CreateProcess'| by ps.pid
			  |evt.name = 'CreateFile'| by ps.pid
			  |evt.name = 'Connect'| by ps.pid`
	)

	b.Run("complete unlinked", func(b *testing.B) {
		b.ReportAllocs()
		seq := seqRule(b, unlinked)
		seeds, ends := benchEvents(event.CreateProcess, event.CreateFile)
		matches := 0
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			j := i % benchPairs
			evalSeq(seq, seeds[j])
			if _, ok := evalSeq(seq, ends[j]); ok {
				matches++
			}
		}
		b.StopTimer()
		require.Equal(b, b.N, matches)
	})

	b.Run("complete linked by pid", func(b *testing.B) {
		b.ReportAllocs()
		seq := seqRule(b, linked)
		seeds, ends := benchEvents(event.CreateProcess, event.CreateFile)
		matches := 0
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			j := i % benchPairs
			evalSeq(seq, seeds[j])
			if _, ok := evalSeq(seq, ends[j]); ok {
				matches++
			}
		}
		b.StopTimer()
		require.Equal(b, b.N, matches)
	})

	b.Run("complete three steps", func(b *testing.B) {
		b.ReportAllocs()
		seq := seqRule(b, threeSteps)
		seeds, mids := benchEvents(event.CreateProcess, event.CreateFile)
		ends := make([]*event.Event, benchPairs)
		for i := range ends {
			ends[i] = makeEvent(event.Connect, uint32(i+1), testutil.WithOffset(2*time.Millisecond))
		}
		matches := 0
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			j := i % benchPairs
			evalSeq(seq, seeds[j])
			evalSeq(seq, mids[j])
			if _, ok := evalSeq(seq, ends[j]); ok {
				matches++
			}
		}
		b.StopTimer()
		require.Equal(b, b.N, matches)
	})

	// the events that match no step or find no chain waiting for them
	b.Run("no match", func(b *testing.B) {
		b.ReportAllocs()
		seq := seqRule(b, linked)
		evts := []*event.Event{
			makeEvent(event.RegSetValue, 1),
			makeEvent(event.LoadModule, 1),
			makeEvent(event.CreateFile, 1), // matches the last step, no chain pending
		}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			evalSeq(seq, evts[i%len(evts)])
		}
	})

	// seeds arrive for pids that never complete, so the chains
	// wait in the stage until the span elapses
	b.Run("with pending chains", func(b *testing.B) {
		b.ReportAllocs()
		seq := seqRule(b, linked)
		// leave room for one more chain, so that none is evicted
		const pending = maxChains - 1
		for i := 0; i < pending; i++ {
			evalSeq(seq, makeEvent(event.CreateProcess, uint32(100_000+i)))
		}
		require.Equal(b, pending, seq.Len())
		seeds, ends := benchEvents(event.CreateProcess, event.CreateFile)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			j := i % benchPairs
			evalSeq(seq, seeds[j])
			evalSeq(seq, ends[j])
		}
		b.StopTimer()
		require.Equal(b, pending, seq.Len())
	})

	const bound = `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| as e1
		  |evt.name = 'CreateFile' and ps.sid = $e1.ps.sid|`

	// pairs share the sid, so the bound condition holds
	b.Run("complete bound fields", func(b *testing.B) {
		b.ReportAllocs()
		seq := seqRule(b, bound)
		seeds, ends := benchEvents(event.CreateProcess, event.CreateFile)
		for _, evt := range append(seeds, ends...) {
			evt.PS.SID = "S-1-5-21"
		}
		matches := 0
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			j := i % benchPairs
			evalSeq(seq, seeds[j])
			if _, ok := evalSeq(seq, ends[j]); ok {
				matches++
			}
		}
		b.StopTimer()
		require.Equal(b, b.N, matches)
	})

	// a single pending chain that the bound condition never lets complete
	b.Run("bound fields mismatch", func(b *testing.B) {
		b.ReportAllocs()
		seq := seqRule(b, bound)
		seeds, ends := benchEvents(event.CreateProcess, event.CreateFile)
		seeds[0].PS.SID = "S-1-5-21"
		for _, evt := range ends {
			evt.PS.SID = "S-1-5-99"
		}
		evalSeq(seq, seeds[0])
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if _, ok := evalSeq(seq, ends[i%benchPairs]); ok {
				b.Fatal("unexpected match")
			}
		}
	})
}

// BenchmarkSequenceBoundPending feeds the events of the bound step while many
// chains wait in the stage. No chain matches the events.
func BenchmarkSequenceBoundPending(b *testing.B) {
	const pending = 2000
	const (
		equality = `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| as e1
		  |evt.name = 'CreateFile' and ps.name = 'target.exe' and ps.sid = $e1.ps.sid|`
		// the bound field isn't compared for equality, so all the chains are tried
		ordering = `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| as e1
		  |evt.name = 'CreateFile' and ps.name = 'target.exe' and ps.pid > $e1.ps.pid|`
	)

	mk := func(typ event.Type, name string, pid uint32, sid string, off time.Duration) *event.Event {
		return testutil.MakeEvent(typ, testutil.WithOffset(off),
			testutil.WithPS(testutil.MakePS(pid, name, testutil.PSSID(sid))))
	}
	setup := func(b *testing.B, condition string) *SequenceEvaluator {
		seq := seqRule(b, condition)
		for i := 0; i < pending; i++ {
			evalSeq(seq, mk(event.CreateProcess, "p.exe", uint32(1000+i), fmt.Sprintf("S-%d", i), 0))
		}
		require.Equal(b, pending, seq.Len())
		return seq
	}
	run := func(b *testing.B, condition string, evt *event.Event) {
		b.ReportAllocs()
		seq := setup(b, condition)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			evalSeq(seq, evt)
		}
	}

	// the event fails the condition that doesn't reference the chain
	b.Run("event rejected", func(b *testing.B) {
		run(b, equality, mk(event.CreateFile, "other.exe", 1, "S-x", time.Millisecond))
	})

	// the event passes it, but no chain has the value of the bound field
	b.Run("indexed lookup", func(b *testing.B) {
		run(b, equality, mk(event.CreateFile, "target.exe", 1, "S-x", time.Millisecond))
	})

	// the event passes it, and every chain is tried
	b.Run("every chain tried", func(b *testing.B) {
		run(b, ordering, mk(event.CreateFile, "target.exe", 1, "S-x", time.Millisecond))
	})
}

// seedingRuleSet has the sequences whose first step matches every process
// start, as several of the shipped sequences do.
func seedingRuleSet(b *testing.B, n int) *RuleSet {
	defs := make([]*policy.RuleDef, n)
	for i := range defs {
		defs[i] = def(fmt.Sprintf("seq%d", i), fmt.Sprintf(`
			sequence
			  maxspan 10m
			  by ps.uuid
			    |evt.name = 'CreateProcess'|
			    |evt.name = 'CreateFile' and file.name = 'f%d'|`, i))
	}
	rs, err := newRuleSet([]*policy.Policy{behaviour("p", defs...)})
	require.NoError(b, err)
	return rs
}

// BenchmarkRuleSetSequenceSeeds measures the process starts that seed a chain in
// every sequence of the rule set.
func BenchmarkRuleSetSequenceSeeds(b *testing.B) {
	rs := seedingRuleSet(b, 6)
	evts := make([]*event.Event, benchPairs)
	for i := range evts {
		evts[i] = makeEvent(event.CreateProcess, uint32(i+1), testutil.WithPS(testutil.MakePS(uint32(i+1), "p.exe", seqNum(uint64(i+1)))))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rs.Evaluate(evts[i%len(evts)])
	}
}

// BenchmarkRuleSetProcessExit measures the process exit that the sequences
// holding many chains are told about.
func BenchmarkRuleSetProcessExit(b *testing.B) {
	for _, chains := range []int{64, 1024, 8192} {
		b.Run(fmt.Sprintf("%d chains", chains), func(b *testing.B) {
			rs := seedingRuleSet(b, 6)
			for i := 0; i < chains; i++ {
				pid := uint32(i + 1)
				rs.Evaluate(makeEvent(event.CreateProcess, pid,
					testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(pid))),
					testutil.WithPS(testutil.MakePS(pid, "p.exe", seqNum(uint64(pid))))))
			}
			// the exits of the processes without chains, so the ladder stays full
			exit := testutil.MakeEvent(event.TerminateProcess,
				testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(1<<30))))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				rs.Evaluate(exit)
			}
		})
	}
}

// seqNum sets the sequence number the process uuid is derived from.
func seqNum(n uint64) testutil.PSOption { return func(ps *pstypes.PS) { ps.SeqNum = n } }
