//go:build windows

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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	libetw "github.com/rabbitstack/fibratus/internal/etw"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/sys/etw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeTrace is a session whose Process delivers the records sent on recs
// until Close is called or the session is stopped from outside.
type fakeTrace struct {
	recs   chan *etw.EventRecord
	acks   chan struct{}
	mu     sync.Mutex
	quit   chan struct{}
	starts atomic.Int32
	stats  chan libetw.Stats
}

func newFakeTrace() *fakeTrace {
	return &fakeTrace{
		recs:  make(chan *etw.EventRecord),
		acks:  make(chan struct{}),
		quit:  make(chan struct{}),
		stats: make(chan libetw.Stats, 1),
	}
}

func (f *fakeTrace) Start() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts.Add(1)
	f.quit = make(chan struct{})
	return nil
}

// Stop simulates the session being stopped, by us or by a threat actor.
func (f *fakeTrace) Stop() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	select {
	case <-f.quit:
	default:
		close(f.quit)
	}
	return nil
}

func (f *fakeTrace) Close() error { return f.Stop() }
func (f *fakeTrace) Open() error  { return nil }
func (f *fakeTrace) Flush() error { return nil }

func (f *fakeTrace) Process(cb libetw.EventCallback, errs chan error) {
	f.mu.Lock()
	quit := f.quit
	f.mu.Unlock()
	for {
		select {
		case <-quit:
			return
		case rec := <-f.recs:
			_ = cb(rec)
			select {
			case f.acks <- struct{}{}:
			case <-quit:
				return
			}
		}
	}
}

func (*fakeTrace) CaptureState() error          { return nil }
func (*fakeTrace) IsStarted() bool              { return true }
func (*fakeTrace) IsRunning() bool              { return true }
func (*fakeTrace) Name() string                 { return "fake" }
func (*fakeTrace) Handle() etw.TraceHandle      { return 0 }
func (f *fakeTrace) Stats() <-chan libetw.Stats { return f.stats }

// send delivers a record and returns once the callback has handled it.
func (f *fakeTrace) send(ns int64) {
	f.recs <- recordAt(ns)
	<-f.acks
}
func (f *fakeTrace) stopFromOutside()     { _ = f.Stop() }
func noopCallback(*etw.EventRecord) error { return nil }
func waitTrue(t *testing.T, cond func() bool) {
	require.Eventually(t, cond, 3*time.Second, time.Millisecond)
}

// recordAt builds a record stamped with the Unix nanoseconds ns.
func recordAt(ns int64) *etw.EventRecord {
	return &etw.EventRecord{Header: etw.EventHeader{Timestamp: uint64(ns/100 + 116444736000000000)}}
}

func startFakeTrace(t *testing.T, cb libetw.EventCallback) (*Trace[*fakeTrace], *fakeTrace, *sync.WaitGroup) {
	t.Helper()
	ft := newFakeTrace()
	tr := newTrace(ft, 0, health.KernelTrace, nil)
	require.NoError(t, tr.Run())
	var wg sync.WaitGroup
	tr.start(&wg, cb, make(chan error, 16))
	t.Cleanup(func() {
		_ = tr.Shutdown()
		wg.Wait()
	})
	return tr, ft, &wg
}

func TestTraceBeatsOnEventTime(t *testing.T) {
	tr, ft, _ := startFakeTrace(t, noopCallback)
	require.False(t, tr.IsStarted())

	base := time.Now().UnixNano()
	ft.send(base)
	require.True(t, tr.IsStarted())
	assert.Equal(t, base, tr.lastEvent.Load())

	// within the beat interval the atomics are left alone
	ft.send(base + beatInterval/2)
	assert.Equal(t, base, tr.lastEvent.Load())

	ft.send(base + beatInterval)
	assert.Equal(t, base+beatInterval, tr.lastEvent.Load())

	// an older record never moves the newest event back
	ft.send(base - int64(time.Second))
	assert.Equal(t, base+beatInterval, tr.lastEvent.Load())
}

func TestStoppedSessionIsTimedOutAtOnce(t *testing.T) {
	tr, ft, _ := startFakeTrace(t, noopCallback)
	ft.send(time.Now().UnixNano())

	_, ok := tr.IsHealthy(0)
	require.True(t, ok)
	require.False(t, tr.IsTimeoutEnabled(), "a session without continuous flow may be quiet")

	ft.stopFromOutside()
	waitTrue(t, tr.stopped.Load)

	reason, ok := tr.IsHealthy(0)
	assert.False(t, ok)
	assert.Equal(t, health.ReasonSourceStopped, reason)
	assert.True(t, tr.IsTimeoutEnabled())
	assert.True(t, tr.IsTimedout(0, int64(time.Hour), 0))
}

func TestShutdownIsNotAStoppedSession(t *testing.T) {
	ft := newFakeTrace()
	tr := newTrace(ft, 0, health.KernelTrace, nil)
	require.NoError(t, tr.Run())
	var wg sync.WaitGroup
	tr.start(&wg, noopCallback, make(chan error, 16))

	require.NoError(t, tr.Shutdown())
	wg.Wait()
	assert.False(t, tr.stopped.Load())
	assert.True(t, tr.IsTerminated())
}

func TestShutdownWaitsForTheProcessingGoroutine(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	var once sync.Once
	cb := func(*etw.EventRecord) error {
		once.Do(func() { close(entered) })
		<-release
		return nil
	}
	tr, ft, _ := startFakeTrace(t, cb)
	go ft.send(time.Now().UnixNano())
	<-entered

	returned := make(chan struct{})
	go func() { _ = tr.Shutdown(); close(returned) }()
	select {
	case <-returned:
		t.Fatal("Shutdown returned while a record was still being published")
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case <-returned:
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown did not return after the processing goroutine exited")
	}
}

func TestFlowRules(t *testing.T) {
	tr, ft, _ := startFakeTrace(t, noopCallback)
	tr.flow = health.FlowConfig{NoEventsTimeout: time.Minute, EventDelayTimeout: 30 * time.Second}
	require.True(t, tr.IsTimeoutEnabled())

	ft.send(time.Now().Add(-time.Minute).UnixNano())
	reason, ok := tr.IsHealthy(0)
	assert.False(t, ok)
	assert.Contains(t, string(reason), string(health.ReasonEventDelay))

	ft.send(time.Now().UnixNano())
	_, ok = tr.IsHealthy(int64(time.Second))
	assert.True(t, ok)

	// a late record never moves the newest event back
	ft.send(time.Now().Add(-time.Hour).UnixNano())
	_, ok = tr.IsHealthy(0)
	assert.True(t, ok)

	reason, ok = tr.IsHealthy(int64(2 * time.Minute))
	assert.False(t, ok)
	assert.Contains(t, string(reason), string(health.ReasonNoEvents))
}

func TestRestartBringsTheSessionBack(t *testing.T) {
	var seen atomic.Int32
	cb := func(*etw.EventRecord) error { seen.Add(1); return nil }
	tr, ft, wg := startFakeTrace(t, cb)
	ft.send(time.Now().UnixNano())

	ft.stopFromOutside()
	waitTrue(t, tr.stopped.Load)

	require.NoError(t, tr.restart(context.Background(), wg, cb, make(chan error, 16)))
	assert.Equal(t, int32(2), ft.starts.Load())
	assert.False(t, tr.stopped.Load())
	assert.Zero(t, tr.lastEvent.Load())

	ft.send(time.Now().UnixNano())
	assert.Equal(t, int32(2), seen.Load(), "the restarted session must deliver to the same callback")
	assert.NotZero(t, tr.lastEvent.Load())
}

func TestRestartOfWedgedCallbackTimesOut(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	var once sync.Once
	cb := func(*etw.EventRecord) error {
		once.Do(func() { close(entered) })
		<-release
		return nil
	}
	tr, ft, wg := startFakeTrace(t, cb)
	go ft.send(time.Now().UnixNano())
	<-entered

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := tr.restart(ctx, wg, cb, make(chan error, 16))
	assert.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Equal(t, int32(1), ft.starts.Load(), "a session must not be started over a live callback")
	close(release)
}

func TestRestartAfterShutdownIsNoop(t *testing.T) {
	tr, ft, wg := startFakeTrace(t, noopCallback)
	require.NoError(t, tr.Shutdown())
	require.NoError(t, tr.restart(context.Background(), wg, noopCallback, make(chan error, 16)))
	assert.Equal(t, int32(1), ft.starts.Load())
}

func TestSupervisorRestartsStoppedSession(t *testing.T) {
	tr, ft, wg := startFakeTrace(t, noopCallback)
	ft.send(time.Now().UnixNano())

	s := health.NewSupervisor(health.Config{CheckInterval: 5 * time.Millisecond, NoStackDump: true})
	require.NoError(t, s.Register(tr, health.Options{
		Timeout: time.Hour,
		Policy:  health.RestartPolicy{Grace: 10 * time.Millisecond},
		Restart: func(ctx context.Context) error {
			return tr.restart(ctx, wg, noopCallback, make(chan error, 16))
		},
	}))
	s.Start(context.Background())
	defer s.Stop()

	ft.stopFromOutside()
	waitTrue(t, func() bool { return ft.starts.Load() == 2 })
	waitTrue(t, func() bool { return !tr.stopped.Load() })
	assert.Equal(t, 1, s.Reports()[0].Restarts)
}

func BenchmarkTraceBeat(b *testing.B) {
	tr := newTrace(newFakeTrace(), 0, health.KernelTrace, nil)
	ts := uint64(time.Now().UnixNano()/100 + 116444736000000000)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		// one record per microsecond of event time
		tr.beat(ts + uint64(i)*10)
	}
}
