//go:build linux && integration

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

package probes

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"path"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/internal/ebpf/approver"
	"github.com/rabbitstack/fibratus/internal/ebpf/approver/approvertest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The syscalls in these tests fail, so the record has the path as the caller spelled it.
const missingDir = "/nonexistent"

// returnValue returns what the kernel returned to the failed syscall.
func returnValue(err error) int64 {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return -int64(errno)
	}
	return 0
}

// eventGenerator makes random approvers and random syscalls. The values stem from a small
// domain, so they have something to do with each other.
type eventGenerator struct{ *rand.Rand }

func (g eventGenerator) oneOf(values ...string) string { return values[g.IntN(len(values))] }

func (g eventGenerator) text(n int) string {
	var sb strings.Builder
	for range n {
		sb.WriteString(g.oneOf("a", "b", "B", "/a", "/b", "/B.", "\u00e9", "\u212a", "\xff"))
	}
	return sb.String()
}

func (g eventGenerator) pattern() approver.Pattern {
	var sb strings.Builder
	for range g.IntN(12) {
		sb.WriteString(g.oneOf("a", "b", "B", "/a", "/b", "\u00e9", "\u212a", "*", "*", "?"))
	}
	return approver.Pattern{Text: sb.String(), Fold: g.IntN(2) == 0}
}

func (g eventGenerator) option() int64 {
	// none of these is a valid operation
	return []int64{-1000, 1 << 28}[g.IntN(2)] + g.Int64N(300)
}

func (g eventGenerator) flagByte() uint8 { return []uint8{0, 1, 2, 0x40}[g.IntN(4)] }

func (g eventGenerator) flags() uint32 {
	return binary.LittleEndian.Uint32([]byte{g.flagByte(), g.flagByte(), g.flagByte(), g.flagByte()})
}

func (g eventGenerator) values(attr approver.Attribute) approver.Values {
	switch attr {
	case approver.Retval:
		return approver.Numbers{{From: g.Int64N(30) - 30, To: g.Int64N(3) - 2}}
	case approver.PrctlOption:
		var numbers approver.Numbers
		for range 1 + g.IntN(100) {
			n := g.option()
			numbers = append(numbers, approver.Range{From: n, To: n + g.Int64N(3)})
		}
		return numbers
	case approver.FileFlags, approver.MemProtection:
		var flags approver.Flags
		for range 1 + g.IntN(3) {
			flags.Accept(g.IntN(4), g.flagByte())
		}
		return flags
	case approver.FilePath:
		return approver.Strings{{Text: missingDir + "/*" + strconv.Itoa(g.IntN(10)) + g.oneOf("", "*")}}
	default:
		var patterns approver.Strings
		for range 1 + g.IntN(5) {
			patterns = append(patterns, g.pattern())
		}
		return patterns
	}
}

func (g eventGenerator) approvers(attrs []approver.Attribute) []approver.Approver {
	approvers := make([]approver.Approver, 1+g.IntN(8))
	for i := range approvers {
		for _, attr := range attrs {
			if g.IntN(2) == 0 {
				approvers[i] = append(approvers[i], approver.Condition{Attribute: attr, Values: g.values(attr)})
			}
		}
		if len(approvers[i]) == 0 {
			attr := attrs[g.IntN(len(attrs))]
			approvers[i] = append(approvers[i], approver.Condition{Attribute: attr, Values: g.values(attr)})
		}
	}
	return approvers
}

// The programs have to come to the same conclusions as the mirror, which is what the unit
// tests rely on.
func TestApproversInKernel(t *testing.T) {
	const rounds, eventsPerRound = 100, 500
	c := startCapture(t)

	var g eventGenerator
	// These make a syscall whose record can be recognised by the number, and return its
	// attributes.
	syscalls := []struct {
		typ        uint16
		attributes []approver.Attribute
		call       func(n int) approvertest.Event
	}{
		{unix.SYS_SYMLINK, []approver.Attribute{approver.Retval, approver.FilePath, approver.FilePathTarget},
			func(n int) approvertest.Event {
				length := g.IntN(30)
				if g.IntN(10) == 0 {
					length = g.IntN(1000)
				}
				target, link := "/"+g.text(length), path.Join(missingDir, strconv.Itoa(n))
				ret := returnValue(unix.Symlink(target, link))
				return approvertest.Event{approver.Retval: ret, approver.FilePath: link, approver.FilePathTarget: target}
			}},
		{unix.SYS_OPENAT, []approver.Attribute{approver.Retval, approver.FilePath, approver.FileFlags},
			func(n int) approvertest.Event {
				file := path.Join(missingDir, strconv.Itoa(n))
				flags := g.flags()
				_, err := unix.Openat(unix.AT_FDCWD, file, int(flags), 0)
				return approvertest.Event{approver.Retval: returnValue(err), approver.FilePath: file, approver.FileFlags: uint64(flags)}
			}},
		{unix.SYS_MPROTECT, []approver.Attribute{approver.Retval, approver.MemProtection},
			func(n int) approvertest.Event {
				protection, address := g.flags(), uintptr(n)<<1|1 // which must be aligned
				_, _, errno := unix.RawSyscall(unix.SYS_MPROTECT, address, 1, uintptr(protection))
				return approvertest.Event{approver.Retval: -int64(errno), approver.MemProtection: uint64(protection)}
			}},
		{unix.SYS_PRCTL, []approver.Attribute{approver.Retval, approver.PrctlOption},
			func(n int) approvertest.Event {
				option := g.option()
				ret := returnValue(unix.Prctl(int(option), 0, 0, 0, uintptr(n)))
				return approvertest.Event{approver.Retval: ret, approver.PrctlOption: option}
			}},
	}
	// numberOf is the inverse of what the calls above do with the number
	numberOf := func(rec record) (int, bool) {
		switch rec.Type {
		case unix.SYS_PRCTL:
			return int(binary.LittleEndian.Uint64(rec.params[28:])), true
		case unix.SYS_MPROTECT:
			return int(binary.LittleEndian.Uint64(rec.params[1:]) >> 1), rec.Ret < 0 // there is no path
		}
		file, _, _ := strings.Cut(string(rec.params), "\x00")
		n, err := strconv.Atoi(strings.TrimPrefix(file, missingDir+"/"))
		return n, err == nil
	}

	verdicts := make(map[bool]int)
	next := 0
	for seed := range uint64(rounds) {
		g = eventGenerator{rand.New(rand.NewPCG(seed, 0))}
		// the events of the last type mark the end of the round
		events := withoutApprovers(unix.SYS_MEMFD_CREATE)
		for _, s := range syscalls {
			events[s.typ] = g.approvers(s.attributes)
		}
		require.NoError(t, Enable(c.manager, events))
		table, err := approver.Compile(events)
		require.NoError(t, err)

		first := next
		made := make(map[int]approvertest.Event)
		approved := make(map[int]bool)
		for ; next < first+eventsPerRound; next++ {
			s := syscalls[g.IntN(len(syscalls))]
			evt := s.call(next)
			made[next] = evt
			if approvertest.Approves(table, s.typ, evt) {
				approved[next] = true
			}
			verdicts[approved[next]]++
		}
		last := createMemfd(t)

		reported := make(map[int]bool)
		c.await(t, "end of the round", func(rec record) bool {
			switch rec.Type {
			case unix.SYS_SYMLINK, unix.SYS_OPENAT, unix.SYS_MPROTECT, unix.SYS_PRCTL:
				if n, ok := numberOf(rec); ok {
					reported[n] = true
				}
			}
			return last(rec)
		})
		for n, evt := range made {
			require.Equal(t, approved[n], reported[n], "seed %d: %q", seed, evt)
		}
	}
	assert.Greater(t, verdicts[true], rounds*eventsPerRound/10)
	assert.Greater(t, verdicts[false], rounds*eventsPerRound/10)
}

func TestApproverStats(t *testing.T) {
	c := startCapture(t)
	enable := func(options ...int64) {
		var numbers approver.Numbers
		for _, o := range options {
			numbers = append(numbers, approver.Range{From: o, To: o})
		}
		require.NoError(t, Enable(c.manager, map[uint16][]approver.Approver{
			unix.SYS_PRCTL: {{{Attribute: approver.PrctlOption, Values: numbers}}},
		}))
	}
	// the runtime and other processes may call prctl too, but not that often
	const calls = 1000
	call := func(option int) (checked, rejected uint64) {
		before, err := c.manager.ApproverStats(unix.SYS_PRCTL)
		require.NoError(t, err)
		for range calls {
			require.Error(t, unix.Prctl(option, 0, 0, 0, 0))
		}
		after, err := c.manager.ApproverStats(unix.SYS_PRCTL)
		require.NoError(t, err)
		return after.Checked - before.Checked, after.Rejected - before.Rejected
	}

	enable(-1)
	checked, rejected := call(-1)
	assert.InDelta(t, calls, checked, calls/10)
	assert.InDelta(t, 0, rejected, calls/10)
	checked, rejected = call(-2)
	assert.InDelta(t, calls, checked, calls/10)
	assert.InDelta(t, calls, rejected, calls/10)

	require.NoError(t, Enable(c.manager, withoutApprovers(unix.SYS_PRCTL)))
	checked, _ = call(-2)
	assert.InDelta(t, 0, checked, calls/10, "there is nothing to check")

	_, err := c.manager.ApproverStats(60000)
	assert.Error(t, err)
}

// The approvers can be replaced at any time. An event that the old and the new ones
// approve must not fall through the cracks.
func TestApproversAreReplacedAtomically(t *testing.T) {
	c := startCapture(t)
	approvers := func(patterns ...string) map[uint16][]approver.Approver {
		events := withoutApprovers(unix.SYS_MEMFD_CREATE)
		for _, p := range patterns {
			condition := approver.Condition{Attribute: approver.FilePathTarget, Values: approver.Strings{{Text: p}}}
			events[unix.SYS_SYMLINK] = append(events[unix.SYS_SYMLINK], approver.Approver{condition})
		}
		return events
	}
	sets := []map[uint16][]approver.Approver{
		approvers("/wanted*"),
		approvers("/a", "/b*", "*/c", "/wanted*"),
		withoutApprovers(unix.SYS_MEMFD_CREATE, unix.SYS_SYMLINK),
		approvers("*unwanted", "*wanted"),
	}
	require.NoError(t, Enable(c.manager, sets[0]))

	// every replacement waits until no program uses the old approvers anymore, which
	// takes long on a busy machine
	const period = 2 * time.Second
	done := make(chan error, 1)
	go func() {
		n := 0
		for start := time.Now(); time.Since(start) < period; n++ {
			if err := Enable(c.manager, sets[n%len(sets)]); err != nil {
				done <- err
				return
			}
		}
		t.Logf("replaced the approvers %d times", n)
		done <- nil
	}()
	for {
		// there is always room for a few events, so all of them have to arrive
		missing := 100
		for n := range missing {
			require.Error(t, unix.Symlink("/wanted", fmt.Sprintf("%s/%d", missingDir, n)))
		}
		c.await(t, "all events", func(rec record) bool {
			if rec.Type == unix.SYS_SYMLINK && bytes.HasPrefix(rec.params, []byte(missingDir)) {
				missing--
			}
			return missing == 0
		})
		select {
		case err := <-done:
			require.NoError(t, err)
			return
		default:
		}
	}
}
