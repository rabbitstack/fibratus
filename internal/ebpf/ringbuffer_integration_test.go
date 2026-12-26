//go:build integration && linux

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

package ebpf

import (
	"encoding/binary"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// injector writes arbitrary records into a ring buffer.
type injector struct {
	*Manager
	events *RingBuffer
	prog   *ebpf.Program
	input  *ebpf.Map
}

func newInjector(t *testing.T, opts RingBufferOptions) *injector {
	t.Helper()
	const size = 256
	spec := testSpec("probe")
	spec.Maps["events"] = &ebpf.MapSpec{Type: ebpf.RingBuf, MaxEntries: 64 * 1024}
	spec.Maps["input"] = &ebpf.MapSpec{Type: ebpf.Array, KeySize: 4, ValueSize: size, MaxEntries: 1}
	in := &injector{events: &RingBuffer{Name: "events", RingBufferOptions: opts}}
	in.Manager = &Manager{Probes: []*Probe{{ProbeIdentificationPair: pair("", "probe")}}, RingBuffers: []*RingBuffer{in.events}}
	startManager(t, in.Manager, spec, Options{})

	events, err := in.GetMap("events")
	require.NoError(t, err)
	in.input, err = in.GetMap("input")
	require.NoError(t, err)
	in.prog, err = ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:    ebpf.Syscall,
		Flags:   unix.BPF_F_SLEEPABLE,
		License: "GPL",
		Instructions: asm.Instructions{
			// the context holds the size of the record and the flags
			asm.LoadMem(asm.R7, asm.R1, 0, asm.Word),
			asm.LoadMem(asm.R8, asm.R1, 4, asm.Word),
			asm.StoreImm(asm.R10, -4, 0, asm.Word),
			asm.LoadMapPtr(asm.R1, in.input.FD()),
			asm.Mov.Reg(asm.R2, asm.R10),
			asm.Add.Imm(asm.R2, -4),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "exit"),
			asm.JGT.Imm(asm.R7, size, "exit"),
			asm.LoadMapPtr(asm.R1, events.FD()),
			asm.Mov.Reg(asm.R2, asm.R0),
			asm.Mov.Reg(asm.R3, asm.R7),
			asm.Mov.Reg(asm.R4, asm.R8),
			asm.FnRingbufOutput.Call(),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
			asm.Return(),
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { in.prog.Close() })
	return in
}

const (
	noWakeup    = 1 // BPF_RB_NO_WAKEUP
	forceWakeup = 2 // BPF_RB_FORCE_WAKEUP
)

func (in *injector) emit(t *testing.T, record []byte, flags uint32) {
	t.Helper()
	require.NoError(t, in.input.Put(uint32(0), append(record[:len(record):len(record)], make([]byte, 256-len(record))...)))
	ctx := binary.LittleEndian.AppendUint32(nil, uint32(len(record)))
	ctx = binary.LittleEndian.AppendUint32(ctx, flags)
	_, err := in.prog.Run(&ebpf.RunOptions{Context: ctx})
	require.NoError(t, err)
}

func await(t *testing.T, records <-chan uint32, want uint32) {
	t.Helper()
	select {
	case got := <-records:
		require.Equal(t, want, got)
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for record %d", want)
	}
}

func TestRingBufferDelivery(t *testing.T) {
	records, errs := make(chan uint32, 1024), make(chan error, 16)
	var idles atomic.Int64
	in := newInjector(t, RingBufferOptions{
		ErrChan:     errs,
		IdleHandler: func() { idles.Add(1) },
		RecordHandler: func(rec *EventRecord) error {
			records <- rec.Header.PID
			switch rec.Header.PID {
			case 100:
				panic("boom")
			case 101:
				return errors.New("rejected")
			}
			return nil
		},
	})
	report := func(message string) {
		t.Helper()
		select {
		case err := <-errs:
			require.ErrorContains(t, err, message)
		case <-time.After(2 * time.Second):
			t.Fatalf("no error about %q", message)
		}
	}

	// the programs skip the wake-up of most records
	for i := range uint32(10) {
		in.emit(t, rawRecord(i, 0), noWakeup)
		await(t, records, i)
	}
	assert.Eventually(t, func() bool { return idles.Load() > 2 }, 2*time.Second, time.Millisecond)
	start := time.Now()
	in.emit(t, rawRecord(10, 0), forceWakeup)
	await(t, records, 10)
	assert.Less(t, time.Since(start), idleTimeout/2, "a wake-up must not wait for the timeout")

	// a faulty record or handler doesn't affect the records that follow
	in.emit(t, make([]byte, 8), forceWakeup)
	report("short eBPF record")
	in.emit(t, rawRecord(100, 0), noWakeup)
	await(t, records, 100)
	report("boom")
	in.emit(t, rawRecord(101, 0), noWakeup)
	await(t, records, 101)
	report("rejected")
	in.emit(t, rawRecord(11, 0), noWakeup)
	await(t, records, 11)
}

func TestRingBufferRestart(t *testing.T) {
	records := make(chan uint32, 1024)
	in := newInjector(t, RingBufferOptions{
		SkipReaderStartup: true,
		RecordHandler:     func(rec *EventRecord) error { records <- rec.Header.PID; return nil },
	})

	in.emit(t, rawRecord(1, 0), forceWakeup)
	time.Sleep(20 * time.Millisecond)
	require.Empty(t, records, "the reader is not running yet")

	require.NoError(t, in.events.Start())
	require.NoError(t, in.events.Start(), "starting twice has no effect")
	await(t, records, 1)

	// stopping delivers what is left, even if nobody was woken up for it
	in.emit(t, rawRecord(2, 0), noWakeup)
	require.NoError(t, in.events.Stop())
	require.Len(t, records, 1)
	await(t, records, 2)

	in.emit(t, rawRecord(3, 0), noWakeup)
	require.NoError(t, in.events.Start())
	await(t, records, 3)

	in.emit(t, rawRecord(4, 0), noWakeup)
	require.NoError(t, in.Close())
	require.Len(t, records, 1)
	await(t, records, 4)
	require.ErrorIs(t, in.events.Start(), ErrNotInitialized)
}
