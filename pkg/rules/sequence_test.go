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

	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/rulemodel"
	"github.com/rabbitstack/fibratus/pkg/util/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seqRule compiles the sequence condition into its evaluator.
func seqRule(t testing.TB, condition string) *SequenceEvaluator {
	t.Helper()
	prog, err := eval.NewProgram("seq", condition, eval.WithModel(rulemodel.New()))
	require.NoError(t, err)
	require.IsType(t, &ast.SequenceExpr{}, prog.GetExpr())
	seq, err := MakeSequenceEvaluator(prog)
	require.NoError(t, err)
	return seq.(*SequenceEvaluator)
}

func evalSeq(seq *SequenceEvaluator, evt *event.Event) ([]*event.Event, bool) {
	ctx := eval.AcquireCtx()
	defer ctx.Release()
	return seq.Evaluate(evt, ctx)
}

// requireClone asserts the chain holds a copy of the matched event. The events
// are pooled, so the chain must not keep a reference to the original.
func requireClone(t *testing.T, orig, got *event.Event) {
	t.Helper()
	require.NotSame(t, orig, got)
	assert.Equal(t, orig.Timestamp, got.Timestamp)
	assert.Equal(t, orig.Type, got.Type)
	assert.Equal(t, orig.PID, got.PID)
	assert.Same(t, orig.PS, got.PS)
}

// requireMatch asserts the match has the expected events in order. The chain
// holds copies of the earlier events, so they are compared by their fields.
func requireMatch(t *testing.T, want, got []*event.Event) {
	t.Helper()
	require.Len(t, got, len(want))
	for i := range want {
		assert.Equal(t, want[i].Timestamp, got[i].Timestamp)
		assert.Equal(t, want[i].Type, got[i].Type)
		assert.Equal(t, want[i].PID, got[i].PID)
		assert.Same(t, want[i].PS, got[i].PS)
	}
}

func pendingSeq(seq *SequenceEvaluator) int { return seq.Len() }

func makeEvent(typ event.Type, pid uint32, opts ...testutil.EventOption) *event.Event {
	opts = append([]testutil.EventOption{
		testutil.WithPID(pid),
		testutil.WithPS(testutil.MakePS(pid, "p.exe", testutil.PSSID("S-1-5-18"))),
	}, opts...)
	return testutil.MakeEvent(typ, opts...)
}

func TestSequenceUnconstrained(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1s
		  |evt.name = 'CreateProcess'|
		  |evt.name = 'CreateFile'|
	`)

	e1 := makeEvent(event.CreateProcess, 1)
	e2 := makeEvent(event.CreateFile, 1, testutil.WithOffset(10*time.Millisecond))

	_, ok := evalSeq(rule, e1)
	assert.False(t, ok)
	assert.Equal(t, 1, pendingSeq(rule))

	evts, ok := evalSeq(rule, e2)
	require.True(t, ok)
	requireMatch(t, []*event.Event{e1, e2}, evts)
	assert.Equal(t, 0, pendingSeq(rule))

	// the sequence doesn't match again without the first step
	_, ok = evalSeq(rule, makeEvent(event.CreateFile, 1))
	assert.False(t, ok)
}

func TestSequenceWrongOrder(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1s
		  |evt.name = 'CreateProcess'|
		  |evt.name = 'CreateFile'|
	`)
	_, ok := evalSeq(rule, makeEvent(event.CreateFile, 1))
	assert.False(t, ok)
	_, ok = evalSeq(rule, makeEvent(event.CreateProcess, 1, testutil.WithOffset(time.Millisecond)))
	assert.False(t, ok)
	assert.Equal(t, 1, pendingSeq(rule))
}

// The callstack linker gives up on the event whose stack walk never arrives after a couple
// of seconds, so the event is delivered after the events that followed it.
func TestSequenceLateEventDoesNotAdvanceChain(t *testing.T) {
	const ms = time.Millisecond

	for _, tt := range []struct{ name, condition string }{
		{"unlinked", `
			sequence
			  maxspan 1m
			  |evt.name = 'CreateProcess'|
			  |evt.name = 'CreateFile'|
			  |evt.name = 'Connect'|`},
		{"joined by link", `
			sequence
			  maxspan 1m
			  by ps.pid
			  |evt.name = 'CreateProcess'|
			  |evt.name = 'CreateFile'|
			  |evt.name = 'Connect'|`},
		{"bound fields", `
			sequence
			  maxspan 1m
			  |evt.name = 'CreateProcess'| as e1
			  |evt.name = 'CreateFile' and ps.pid = $e1.ps.pid| as e2
			  |evt.name = 'Connect' and ps.pid = $e2.ps.pid|`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rule := seqRule(t, tt.condition)
			at := func(typ event.Type, d time.Duration) *event.Event {
				return makeEvent(typ, 1, testutil.WithOffset(d))
			}
			e1, e2, e3 := at(event.CreateProcess, 10*ms), at(event.CreateFile, 20*ms), at(event.Connect, 30*ms)

			for _, e := range []*event.Event{
				e1,
				at(event.CreateFile, 9*ms), // precedes the first step
				e2,
				at(event.Connect, 15*ms), // precedes the second step
			} {
				_, ok := evalSeq(rule, e)
				require.False(t, ok)
				// the late event leaves the chain waiting for the events to come
				require.Equal(t, 1, pendingSeq(rule))
			}

			evts, ok := evalSeq(rule, e3)
			require.True(t, ok)
			requireMatch(t, []*event.Event{e1, e2, e3}, evts)
		})
	}
}

// The order of the events that share the timestamp is not known, so the order of delivery decides.
func TestSequenceEqualTimestampsAdvanceChain(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1s
		  |evt.name = 'CreateProcess'|
		  |evt.name = 'CreateFile'|
	`)
	e1, e2 := makeEvent(event.CreateProcess, 1), makeEvent(event.CreateFile, 1)
	_, ok := evalSeq(rule, e1)
	require.False(t, ok)
	evts, ok := evalSeq(rule, e2)
	require.True(t, ok)
	requireMatch(t, []*event.Event{e1, e2}, evts)
}

func TestSequenceThreeSteps(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1s
		  |evt.name = 'CreateProcess'|
		  |evt.name = 'CreateFile'|
		  |evt.name = 'Connect'|
	`)
	e1 := makeEvent(event.CreateProcess, 1)
	e2 := makeEvent(event.CreateFile, 1, testutil.WithOffset(time.Millisecond))
	e3 := makeEvent(event.Connect, 1, testutil.WithOffset(2*time.Millisecond))

	_, ok := evalSeq(rule, e1)
	assert.False(t, ok)
	_, ok = evalSeq(rule, e2)
	assert.False(t, ok)
	// a chain in the middle of the ladder is not a match
	assert.Equal(t, 1, pendingSeq(rule))
	evts, ok := evalSeq(rule, e3)
	require.True(t, ok)
	requireMatch(t, []*event.Event{e1, e2, e3}, evts)
}

func TestSequenceEventAdvancesSingleStage(t *testing.T) {
	// both steps match the same events, but one event can't seed
	// the chain and complete it at the same time
	rule := seqRule(t, `
		sequence
		  maxspan 1s
		  |evt.name = 'CreateFile'|
		  |evt.name = 'CreateFile'|
	`)
	e1 := makeEvent(event.CreateFile, 1)
	e2 := makeEvent(event.CreateFile, 1, testutil.WithOffset(time.Millisecond))

	_, ok := evalSeq(rule, e1)
	require.False(t, ok)
	evts, ok := evalSeq(rule, e2)
	require.True(t, ok)
	requireMatch(t, []*event.Event{e1, e2}, evts)
}

func TestSequenceSingleStageMiddleStepDoesNotSkip(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1s
		  |evt.name = 'CreateFile'|
		  |evt.name = 'CreateFile'|
		  |evt.name = 'CreateFile'|
	`)
	var matched int
	for i := range 2 {
		_, ok := evalSeq(rule, makeEvent(event.CreateFile, 1, testutil.WithOffset(time.Duration(i)*time.Millisecond)))
		if ok {
			matched++
		}
	}
	// two events can't satisfy three steps
	assert.Equal(t, 0, matched)
	_, ok := evalSeq(rule, makeEvent(event.CreateFile, 1, testutil.WithOffset(5*time.Millisecond)))
	assert.True(t, ok)
}

func TestSequenceJoinedByLink(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| by ps.pid
		  |evt.name = 'CreateFile'| by ps.pid
	`)

	_, ok := evalSeq(rule, makeEvent(event.CreateProcess, 1))
	require.False(t, ok)
	_, ok = evalSeq(rule, makeEvent(event.CreateProcess, 2, testutil.WithOffset(time.Millisecond)))
	require.False(t, ok)
	assert.Equal(t, 2, pendingSeq(rule))

	// no chain was started by the process
	_, ok = evalSeq(rule, makeEvent(event.CreateFile, 3, testutil.WithOffset(2*time.Millisecond)))
	assert.False(t, ok)

	evts, ok := evalSeq(rule, makeEvent(event.CreateFile, 2, testutil.WithOffset(3*time.Millisecond)))
	require.True(t, ok)
	require.Len(t, evts, 2)
	assert.Equal(t, uint32(2), evts[0].PID)
	assert.Equal(t, 1, pendingSeq(rule))

	evts, ok = evalSeq(rule, makeEvent(event.CreateFile, 1, testutil.WithOffset(4*time.Millisecond)))
	require.True(t, ok)
	assert.Equal(t, uint32(1), evts[0].PID)
	assert.Equal(t, 0, pendingSeq(rule))
}

func TestSequenceGlobalLink(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  by ps.pid
		  |evt.name = 'CreateProcess'|
		  |evt.name = 'CreateFile'|
		  |evt.name = 'Connect'|
	`)
	_, ok := evalSeq(rule, makeEvent(event.CreateProcess, 1))
	require.False(t, ok)
	_, ok = evalSeq(rule, makeEvent(event.CreateFile, 1))
	require.False(t, ok)
	_, ok = evalSeq(rule, makeEvent(event.Connect, 2))
	assert.False(t, ok)
	evts, ok := evalSeq(rule, makeEvent(event.Connect, 1))
	require.True(t, ok)
	assert.Len(t, evts, 3)
}

func TestSequenceNewerSeedSupersedesPendingChain(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| by ps.pid
		  |evt.name = 'CreateFile'| by ps.pid
	`)
	old := makeEvent(event.CreateProcess, 1)
	recent := makeEvent(event.CreateProcess, 1, testutil.WithOffset(time.Millisecond))
	_, _ = evalSeq(rule, old)
	_, _ = evalSeq(rule, recent)
	assert.Equal(t, 1, pendingSeq(rule))

	evts, ok := evalSeq(rule, makeEvent(event.CreateFile, 1, testutil.WithOffset(2*time.Millisecond)))
	require.True(t, ok)
	requireClone(t, recent, evts[0])
}

func TestSequenceBoundFields(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| as e1
		  |evt.name = 'CreateFile' and ps.sid = $e1.ps.sid|
	`)

	proc := testutil.MakeEvent(event.CreateProcess, testutil.WithPS(testutil.MakePS(1, "a.exe", testutil.PSSID("S-1-5-21"))))
	_, ok := evalSeq(rule, proc)
	require.False(t, ok)

	// the bound condition doesn't hold
	_, ok = evalSeq(rule, testutil.MakeEvent(event.CreateFile,
		testutil.WithOffset(time.Millisecond),
		testutil.WithPS(testutil.MakePS(2, "b.exe", testutil.PSSID("S-1-5-99")))))
	assert.False(t, ok)
	assert.Equal(t, 1, pendingSeq(rule))

	file := testutil.MakeEvent(event.CreateFile,
		testutil.WithOffset(2*time.Millisecond),
		testutil.WithPS(testutil.MakePS(3, "c.exe", testutil.PSSID("S-1-5-21"))))
	evts, ok := evalSeq(rule, file)
	require.True(t, ok)
	requireMatch(t, []*event.Event{proc, file}, evts)
	assert.Equal(t, 0, pendingSeq(rule))
}

func TestSequenceBoundFieldsKeepMultiplePendingChains(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| as e1
		  |evt.name = 'CreateFile' and ps.sid = $e1.ps.sid|
	`)
	mk := func(typ event.Type, pid uint32, sid string, off time.Duration) *event.Event {
		return testutil.MakeEvent(typ, testutil.WithOffset(off),
			testutil.WithPS(testutil.MakePS(pid, "x.exe", testutil.PSSID(sid))))
	}
	a := mk(event.CreateProcess, 1, "A", 0)
	b := mk(event.CreateProcess, 2, "B", time.Millisecond)
	_, _ = evalSeq(rule, a)
	_, _ = evalSeq(rule, b)
	// no key joins the chains, so both stay pending
	assert.Equal(t, 2, pendingSeq(rule))

	evts, ok := evalSeq(rule, mk(event.CreateFile, 9, "B", 2*time.Millisecond))
	require.True(t, ok)
	requireClone(t, b, evts[0])
	assert.Equal(t, 1, pendingSeq(rule))

	evts, ok = evalSeq(rule, mk(event.CreateFile, 9, "A", 3*time.Millisecond))
	require.True(t, ok)
	requireClone(t, a, evts[0])
	assert.Equal(t, 0, pendingSeq(rule))
}

func TestSequenceBoundFieldsPickOldestChain(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| as e1
		  |evt.name = 'CreateFile' and ps.sid = $e1.ps.sid|
	`)
	mk := func(typ event.Type, pid uint32, off time.Duration) *event.Event {
		return testutil.MakeEvent(typ, testutil.WithOffset(off),
			testutil.WithPS(testutil.MakePS(pid, "x.exe", testutil.PSSID("S"))))
	}
	first := mk(event.CreateProcess, 1, 0)
	second := mk(event.CreateProcess, 2, time.Millisecond)
	_, _ = evalSeq(rule, first)
	_, _ = evalSeq(rule, second)

	evts, ok := evalSeq(rule, mk(event.CreateFile, 3, 2*time.Millisecond))
	require.True(t, ok)
	requireClone(t, first, evts[0])
	assert.Equal(t, 1, pendingSeq(rule))
}

func TestSequenceBoundFieldsAcrossSeveralAliases(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| as e1
		  |evt.name = 'CreateFile' and ps.sid = $e1.ps.sid| as e2
		  |evt.name = 'Connect' and ps.sid = $e1.ps.sid and ps.pid != $e2.ps.pid|
	`)
	mk := func(typ event.Type, pid uint32, sid string, off time.Duration) *event.Event {
		return testutil.MakeEvent(typ, testutil.WithOffset(off),
			testutil.WithPS(testutil.MakePS(pid, "x.exe", testutil.PSSID(sid))))
	}
	_, _ = evalSeq(rule, mk(event.CreateProcess, 1, "A", 0))
	_, _ = evalSeq(rule, mk(event.CreateFile, 2, "A", time.Millisecond))

	// same pid as the second step
	_, ok := evalSeq(rule, mk(event.Connect, 2, "A", 2*time.Millisecond))
	assert.False(t, ok)
	// the sid differs from the first step
	_, ok = evalSeq(rule, mk(event.Connect, 3, "B", 3*time.Millisecond))
	assert.False(t, ok)

	evts, ok := evalSeq(rule, mk(event.Connect, 3, "A", 4*time.Millisecond))
	require.True(t, ok)
	assert.Len(t, evts, 3)
}

func TestSequenceBoundFieldsWithLink(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  by ps.pid
		  |evt.name = 'CreateProcess'| as e1
		  |evt.name = 'CreateFile' and ps.name = $e1.ps.name|
	`)
	mk := func(typ event.Type, pid uint32, name string, off time.Duration) *event.Event {
		return testutil.MakeEvent(typ, testutil.WithOffset(off), testutil.WithPS(testutil.MakePS(pid, name)))
	}
	_, _ = evalSeq(rule, mk(event.CreateProcess, 1, "a.exe", 0))
	// the link matches, the bound condition doesn't
	_, ok := evalSeq(rule, mk(event.CreateFile, 1, "b.exe", time.Millisecond))
	assert.False(t, ok)
	// the bound condition matches, the link doesn't
	_, ok = evalSeq(rule, mk(event.CreateFile, 2, "a.exe", 2*time.Millisecond))
	assert.False(t, ok)
	_, ok = evalSeq(rule, mk(event.CreateFile, 1, "a.exe", 3*time.Millisecond))
	assert.True(t, ok)
}

func TestSequenceInvalidBoundReferences(t *testing.T) {
	var tests = []struct {
		name string
		cond string
		err  string
	}{
		{
			"unknown alias",
			`sequence maxspan 1m |evt.name = 'CreateProcess'| as e1 |evt.name = 'CreateFile' and ps.sid = $e2.ps.sid|`,
			"unknown or a later sequence alias $e2",
		},
		{
			"alias of the same step",
			`sequence maxspan 1m |evt.name = 'CreateProcess' and ps.sid = $e1.ps.sid| as e1 |evt.name = 'CreateFile'|`,
			"unknown or a later sequence alias $e1",
		},
		{
			"alias of the later step",
			`sequence maxspan 1m |evt.name = 'CreateProcess' and ps.sid = $e2.ps.sid| as e1 |evt.name = 'CreateFile'| as e2`,
			"unknown or a later sequence alias $e2",
		},
		{
			"duplicate alias",
			`sequence maxspan 1m |evt.name = 'CreateProcess'| as e1 |evt.name = 'CreateFile'| as e1 |evt.name = 'Connect'|`,
			"duplicate alias $e1",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewRule(&policy.RuleDef{ID: "x", Name: "x", Condition: tt.cond}, nil, rulemodel.New())
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.err)
		})
	}
}

func TestSequenceSweepDropsExpiredChains(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| by ps.pid
		  |evt.name = 'CreateFile'| by ps.pid
		  |evt.name = 'Connect'| by ps.pid
	`)
	now := time.Now()
	_, _ = evalSeq(rule, makeEvent(event.CreateProcess, 1, testutil.WithTimestamp(now)))
	_, _ = evalSeq(rule, makeEvent(event.CreateProcess, 2, testutil.WithTimestamp(now.Add(30*time.Second))))
	// move the oldest chain to the second stage
	_, _ = evalSeq(rule, makeEvent(event.CreateFile, 1, testutil.WithTimestamp(now.Add(31*time.Second))))
	require.Equal(t, 2, pendingSeq(rule))

	rule.Sweep(now.Add(59 * time.Second).UnixNano())
	require.Equal(t, 2, pendingSeq(rule), "the chains are within the maxspan")

	// the chain is dropped from whichever stage it occupies
	rule.Sweep(now.Add(61 * time.Second).UnixNano())
	require.Equal(t, 1, pendingSeq(rule))
	_, ok := evalSeq(rule, makeEvent(event.Connect, 1, testutil.WithTimestamp(now.Add(62*time.Second))))
	assert.False(t, ok)

	// the event past the deadline of the remaining chain sweeps it too
	_, _ = evalSeq(rule, makeEvent(event.Connect, 3, testutil.WithTimestamp(now.Add(91*time.Second))))
	assert.Equal(t, 0, pendingSeq(rule))
}

func TestSequenceSweepWithoutMaxSpan(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  |evt.name = 'CreateProcess'| by ps.pid
		  |evt.name = 'CreateFile'| by ps.pid
	`)
	_, _ = evalSeq(rule, makeEvent(event.CreateProcess, 1))
	rule.Sweep(time.Now().Add(24 * time.Hour).UnixNano())
	assert.Equal(t, 1, pendingSeq(rule))
}

func TestSequenceChainsShareTheCopyOfTheEvent(t *testing.T) {
	first := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| by ps.pid
		  |evt.name = 'CreateFile'| by ps.pid
	`)
	second := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| by ps.pid
		  |evt.name = 'Connect'| by ps.pid
	`)
	seed := makeEvent(event.CreateProcess, 1)
	ctx := eval.AcquireCtx()
	_, _ = first.Evaluate(seed, ctx)
	_, _ = second.Evaluate(seed, ctx)
	ctx.Release()

	evts1, ok := evalSeq(first, makeEvent(event.CreateFile, 1))
	require.True(t, ok)
	evts2, ok := evalSeq(second, makeEvent(event.Connect, 1))
	require.True(t, ok)
	requireClone(t, seed, evts1[0])
	assert.Same(t, evts1[0], evts2[0], "the sequences keep one copy of the event")
}

func TestSequenceEventTimestampBeyondMaxSpan(t *testing.T) {
	// the second event arrives before any sweep, but its
	// timestamp is past the deadline
	rule := seqRule(t, `
		sequence
		  maxspan 1s
		  |evt.name = 'CreateProcess'| by ps.pid
		  |evt.name = 'CreateFile'| by ps.pid
	`)
	_, _ = evalSeq(rule, makeEvent(event.CreateProcess, 1))
	_, ok := evalSeq(rule, makeEvent(event.CreateFile, 1, testutil.WithOffset(2*time.Second)))
	assert.False(t, ok)
	assert.Equal(t, 0, pendingSeq(rule))

	_, _ = evalSeq(rule, makeEvent(event.CreateProcess, 1))
	_, ok = evalSeq(rule, makeEvent(event.CreateFile, 1, testutil.WithOffset(500*time.Millisecond)))
	assert.True(t, ok)
}

func TestSequenceExpire(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| by ps.pid
		  |evt.name = 'CreateFile'| by ps.pid
	`)
	_, _ = evalSeq(rule, makeEvent(event.CreateProcess, 10, testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(10)))))
	_, _ = evalSeq(rule, makeEvent(event.CreateProcess, 20, testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(20)))))
	require.Equal(t, 2, pendingSeq(rule))

	terminate := func(pid uint32) *event.Event {
		return testutil.MakeEvent(event.TerminateProcess, testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(pid))))
	}

	rule.Expire(terminate(10))

	assert.Equal(t, 1, pendingSeq(rule))
	_, ok := evalSeq(rule, makeEvent(event.CreateFile, 10))
	assert.False(t, ok)
	_, ok = evalSeq(rule, makeEvent(event.CreateFile, 20))
	assert.True(t, ok)
	require.Equal(t, 0, pendingSeq(rule))
}

func TestSequenceExpireTerminateProcessFinalStage(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| by ps.pid
		  |evt.name = 'CreateProcess'| by ps.parent.pid
	`)

	_, _ = evalSeq(rule, makeEvent(event.CreateProcess, 10, testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(10))), testutil.WithPS(testutil.MakePS(10, "rundll32.exe", testutil.PSPpid(30)))))
	_, _ = evalSeq(rule, makeEvent(event.CreateProcess, 20, testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(20))), testutil.WithPS(testutil.MakePS(20, "cmd.exe", testutil.PSParent(testutil.MakePS(99, "explorer.exe"))))))
	require.Equal(t, 2, pendingSeq(rule))

	terminate := func(pid uint32) *event.Event {
		return testutil.MakeEvent(event.TerminateProcess, testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(pid))))
	}

	// the next step joins on the parent, so the spawned process
	// may exit before its child arrives. The chains stay alive.
	rule.Expire(terminate(10))
	assert.Equal(t, 2, pendingSeq(rule))
	rule.Expire(terminate(20))
	assert.Equal(t, 2, pendingSeq(rule))

	// the child spawned after the parent exited completes the sequence
	_, ok := evalSeq(rule, makeEvent(event.CreateProcess, 30, testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(30))), testutil.WithPS(testutil.MakePS(30, "calc.exe", testutil.PSParent(testutil.MakePS(10, "rundll32.exe"))))))
	assert.True(t, ok)
}

func TestSequenceExpireTerminateProcessNoParentLink(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| by ps.pid
		  |evt.name = 'CreateFile'| by ps.pid
	`)
	_, _ = evalSeq(rule, makeEvent(event.CreateProcess, 10, testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(10)))))
	require.Equal(t, 1, pendingSeq(rule))

	// the next step doesn't join on the parent, so the exit expires the chain
	rule.Expire(testutil.MakeEvent(event.TerminateProcess, testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(10)))))
	assert.Equal(t, 0, pendingSeq(rule))
}

func TestSequenceExpireByJoinKey(t *testing.T) {
	file := event.NewParam(params.FilePath, params.Path, params.Str(`C:\Temp\evil.sys`))

	var tests = []struct {
		name    string
		by      string
		expired bool
	}{
		{"process unique id", "ps.uuid", true},
		{"process id", "ps.pid", true},
		{"thread process id", "evt.pid", true},
		{"file path", "file.path", false},
		{"image name", "ps.exe", false},
		{"file path and process id", "file.path, ps.pid", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := seqRule(t, `
				sequence
				  maxspan 1m
				  |evt.name = 'CreateFile'| by `+tt.by+`
				  |evt.name = 'WriteFile'| by `+tt.by+`
			`)
			ps := testutil.WithPS(testutil.MakePS(10, "cmd.exe"))
			_, _ = evalSeq(rule, makeEvent(event.CreateFile, 10, testutil.WithParams(file), ps))
			require.Equal(t, 1, pendingSeq(rule))

			rule.Expire(testutil.MakeEvent(event.TerminateProcess, testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(10)))))

			_, ok := evalSeq(rule, makeEvent(event.WriteFile, 10, testutil.WithParams(file), ps))
			assert.Equal(t, !tt.expired, ok)
		})
	}
}

func TestSequenceExitIndexIsBounded(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| by ps.pid
		  |evt.name = 'CreateFile'| by ps.pid
	`)
	terminate := func(pid uint32) *event.Event {
		return testutil.MakeEvent(event.TerminateProcess, testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(pid))))
	}
	spawn := func(pid uint32) *event.Event {
		return makeEvent(event.CreateProcess, pid, testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(pid))))
	}

	// the completed chains leave their entries behind until the processes exit
	for pid := uint32(1); pid <= 3*staleExits; pid++ {
		_, _ = evalSeq(rule, spawn(pid))
		_, ok := evalSeq(rule, makeEvent(event.CreateFile, pid))
		require.True(t, ok)
		require.LessOrEqual(t, rule.exitRefs, staleExits+len(rule.steps))
	}

	// the chains are still found by their process after the index is rebuilt
	_, _ = evalSeq(rule, spawn(10))
	_, _ = evalSeq(rule, spawn(20))
	require.Equal(t, 2, pendingSeq(rule))
	rule.Expire(terminate(10))
	assert.Equal(t, 1, pendingSeq(rule))
	rule.Expire(terminate(10))
	assert.Equal(t, 1, pendingSeq(rule), "the exit of the process without chains is a no-op")
	rule.Expire(terminate(20))
	assert.Equal(t, 0, pendingSeq(rule))
	assert.Empty(t, rule.exits[10])
}

func TestSequenceExpireRemoteThread(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateThread'|
		  |evt.name = 'CreateFile'|
	`)
	// thread created by the process 10 in the process 20
	_, _ = evalSeq(rule, makeEvent(event.CreateThread, 10, testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(20)))))

	terminate := func(pid uint32) *event.Event {
		return testutil.MakeEvent(event.TerminateProcess, testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(pid))))
	}

	// the creator terminates, but the target process is alive
	rule.Expire(terminate(10))
	assert.Equal(t, 1, pendingSeq(rule))
	rule.Expire(terminate(20))
	assert.Equal(t, 0, pendingSeq(rule))
}

func TestSequenceStageKeepsChainsOrdered(t *testing.T) {
	st := newSequenceStage()
	ids := func() []uint64 {
		var out []uint64
		for c := st.all.head; c != nil; c = st.all.next(c) {
			out = append(out, c.id)
		}
		return out
	}
	mk := func(id uint64) *SequenceChain { return &SequenceChain{id: id, link: chainKey{id: id}} }
	c1, c2, c3, c4 := mk(1), mk(2), mk(3), mk(4)

	// a chain that advances from the previous stage can be older than those waiting
	st.add(c3, nil, eval.KeyNever)
	st.add(c1, nil, eval.KeyNever)
	st.add(c4, nil, eval.KeyNever)
	st.add(c2, nil, eval.KeyNever)
	assert.Equal(t, []uint64{1, 2, 3, 4}, ids())
	assert.Equal(t, 4, st.len())

	st.remove(c2)
	assert.Equal(t, []uint64{1, 3, 4}, ids())
	st.remove(c1)
	st.remove(c4)
	assert.Equal(t, []uint64{3}, ids())
	assert.Same(t, st.all.head, st.all.tail)

	// removing a chain that isn't stored is a no-op
	st.remove(c2)
	st.remove(c3)
	assert.Empty(t, ids())
	assert.Nil(t, st.all.tail)
	assert.Zero(t, st.len())
}

func TestSequenceStageIndexesChainsByKey(t *testing.T) {
	st := newSequenceStage()
	mk := func(id uint64) *SequenceChain { return &SequenceChain{id: id, link: chainKey{id: id}} }
	c1, c2, c3, c4 := mk(1), mk(2), mk(3), mk(4)

	st.add(c1, "a", eval.KeyOK)
	st.add(c2, "b", eval.KeyOK)
	st.add(c3, "a", eval.KeyOK)
	st.add(c4, nil, eval.KeyScan)
	require.Len(t, st.buckets, 2)
	assert.Equal(t, 1, st.scan)
	assert.Same(t, c1, st.buckets["a"].head)
	assert.Same(t, c3, st.buckets["a"].tail)
	assert.Same(t, c2, st.buckets["b"].head)
	assert.Equal(t, 1, st.buckets["b"].slot)

	st.remove(c1)
	assert.Same(t, c3, st.buckets["a"].head)
	st.remove(c3)
	assert.NotContains(t, st.buckets, "a", "the empty bucket is released")
	st.remove(c4)
	assert.Zero(t, st.scan)
	st.remove(c2)
	assert.Empty(t, st.buckets)
	assert.Zero(t, st.len())
}

// The oldest chain is evicted once the ladder is full.
func TestSequenceEvictsOldestChain(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| as e1
		  |evt.name = 'CreateFile' and ps.sid = $e1.ps.sid|
	`)
	mk := func(typ event.Type, sid string, off time.Duration) *event.Event {
		return testutil.MakeEvent(typ, testutil.WithOffset(off),
			testutil.WithPS(testutil.MakePS(1, "x.exe", testutil.PSSID(sid))))
	}
	before := chainEvictions.Value()
	for i := 0; i <= maxChains; i++ {
		_, _ = evalSeq(rule, mk(event.CreateProcess, fmt.Sprintf("S-%d", i), 0))
	}
	assert.Equal(t, maxChains, pendingSeq(rule))
	assert.Equal(t, before+1, chainEvictions.Value())

	// the first chain is gone, the second one is the oldest that is left
	_, ok := evalSeq(rule, mk(event.CreateFile, "S-0", time.Millisecond))
	assert.False(t, ok)
	_, ok = evalSeq(rule, mk(event.CreateFile, "S-1", time.Millisecond))
	assert.True(t, ok)
	assert.Equal(t, maxChains-1, pendingSeq(rule))
}

// The event that fails the conjuncts which don't reference the chain
// doesn't advance any chain.
func TestSequenceBoundFieldsRejectEventBeforeChains(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| as e1
		  |evt.name = 'CreateFile' and ps.name = 'target.exe' and ps.sid = $e1.ps.sid|
	`)
	mk := func(typ event.Type, name, sid string, off time.Duration) *event.Event {
		return testutil.MakeEvent(typ, testutil.WithOffset(off),
			testutil.WithPS(testutil.MakePS(1, name, testutil.PSSID(sid))))
	}
	_, _ = evalSeq(rule, mk(event.CreateProcess, "p.exe", "A", 0))

	_, ok := evalSeq(rule, mk(event.CreateFile, "other.exe", "A", time.Millisecond))
	assert.False(t, ok)
	assert.Equal(t, 1, pendingSeq(rule))

	_, ok = evalSeq(rule, mk(event.CreateFile, "target.exe", "B", time.Millisecond))
	assert.False(t, ok)
	assert.Equal(t, 1, pendingSeq(rule))

	_, ok = evalSeq(rule, mk(event.CreateFile, "target.exe", "A", time.Millisecond))
	assert.True(t, ok)
	assert.Equal(t, 0, pendingSeq(rule))
}

// The chains are looked up by the value of the bound field, whatever the type
// of the numbers is, and the oldest chain that matches wins.
func TestSequenceBoundEqualityIndex(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| as e1
		  |evt.name = 'CreateFile' and ps.name = 'target.exe' and ps.pid = $e1.ps.pid|
	`)
	require.True(t, rule.steps[0].step.Indexed())

	mk := func(typ event.Type, name string, pid uint32, off time.Duration) *event.Event {
		return testutil.MakeEvent(typ, testutil.WithOffset(off),
			testutil.WithPS(testutil.MakePS(pid, name, testutil.PSSID("S"))))
	}
	for i := uint32(1); i <= 50; i++ {
		_, _ = evalSeq(rule, mk(event.CreateProcess, "p.exe", i, 0))
	}
	// the second chain with the pid 7 is the newer one
	dup := mk(event.CreateProcess, "p.exe", 7, time.Millisecond)
	_, _ = evalSeq(rule, dup)
	assert.Equal(t, 51, pendingSeq(rule), "the newer chain with the same bound value is a separate chain")

	require.True(t, rule.lookups[1].indexed)
	require.NotEmpty(t, rule.lookups[1].buckets)

	_, ok := evalSeq(rule, mk(event.CreateFile, "target.exe", 99, 2*time.Millisecond))
	assert.False(t, ok)
	assert.Equal(t, 51, pendingSeq(rule))

	_, ok = evalSeq(rule, mk(event.CreateFile, "other.exe", 7, 2*time.Millisecond))
	assert.False(t, ok)

	evts, ok := evalSeq(rule, mk(event.CreateFile, "target.exe", 7, 2*time.Millisecond))
	require.True(t, ok)
	assert.Equal(t, uint32(7), evts[0].PS.PID)
	assert.Equal(t, testutil.BaseTime().UnixNano(), evts[0].Timestamp, "the oldest chain is picked")
	assert.Equal(t, 50, pendingSeq(rule))
}

// The chain whose value can't be indexed, e.g. a boolean, is still found,
// since the lookup then tries all of the chains.
func TestSequenceBoundEqualityIndexFallsBackToScan(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| as e1
		  |evt.name = 'CreateFile' and ps.name = 'target.exe' and ps.is_wow64 = $e1.ps.is_wow64|
	`)
	require.True(t, rule.steps[0].step.Indexed())

	mk := func(typ event.Type, name string, wow64 bool, off time.Duration) *event.Event {
		ps := testutil.MakePS(1, name, testutil.PSSID("S"))
		ps.IsWOW64 = wow64
		return testutil.MakeEvent(typ, testutil.WithOffset(off), testutil.WithPS(ps))
	}
	for i := 0; i <= indexMinChains; i++ {
		_, _ = evalSeq(rule, mk(event.CreateProcess, "p.exe", true, 0))
	}
	require.True(t, rule.lookups[1].indexed)
	require.Equal(t, indexMinChains+1, rule.lookups[1].scan)

	_, ok := evalSeq(rule, mk(event.CreateFile, "target.exe", false, time.Millisecond))
	assert.False(t, ok)
	_, ok = evalSeq(rule, mk(event.CreateFile, "target.exe", true, time.Millisecond))
	assert.True(t, ok)
	assert.Equal(t, indexMinChains, rule.lookups[1].scan)
}

// The bound values are evaluated once per chain, and are not carried over to the next stage.
func TestSequenceBoundValuesCachedPerChain(t *testing.T) {
	rule := seqRule(t, `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| as e1
		  |evt.name = 'CreateFile' and ps.pid > $e1.ps.pid|
		  |evt.name = 'Connect' and ps.sid = $e1.ps.sid|
	`)
	mk := func(typ event.Type, pid uint32, off time.Duration) *event.Event {
		return testutil.MakeEvent(typ, testutil.WithOffset(off),
			testutil.WithPS(testutil.MakePS(pid, "x.exe", testutil.PSSID("S"))))
	}
	_, _ = evalSeq(rule, mk(event.CreateProcess, 10, 0))
	chain := func() *SequenceChain {
		for _, st := range rule.lookups {
			if st.all.head != nil {
				return st.all.head
			}
		}
		return nil
	}
	require.Nil(t, chain().ext)

	// the event doesn't satisfy the step, but the chain caches the values
	_, ok := evalSeq(rule, mk(event.CreateFile, 5, time.Millisecond))
	assert.False(t, ok)
	require.NotNil(t, chain().ext.bound)

	_, ok = evalSeq(rule, mk(event.CreateFile, 11, time.Millisecond))
	assert.False(t, ok)
	require.Equal(t, 1, pendingSeq(rule))
	assert.Nil(t, chain().ext, "the chain of the next stage evaluates its own values")

	_, ok = evalSeq(rule, mk(event.Connect, 12, 2*time.Millisecond))
	assert.True(t, ok)
}
