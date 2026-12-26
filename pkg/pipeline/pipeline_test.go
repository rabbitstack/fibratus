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

package pipeline

import (
	"errors"
	"fmt"
	"math/rand"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// collector is a Sink that records what it sees and fails the test if Handle
// is ever entered concurrently.
type collector struct {
	t      *testing.T
	in     atomic.Int32
	mu     sync.Mutex
	ts     []int64
	seq    []uint64
	n      atomic.Int64
	onSeen func(*event.Event)
}

func (c *collector) Handle(ev *event.Event) {
	if c.in.Add(1) != 1 {
		c.t.Error("Handle entered concurrently")
	}
	c.mu.Lock()
	c.ts = append(c.ts, ev.Timestamp)
	c.seq = append(c.seq, ev.Num)
	c.mu.Unlock()
	c.n.Add(1)
	if c.onSeen != nil {
		c.onSeen(ev)
	}
	c.in.Add(-1)
}

// testNow is the frozen clock of the test pipeline. It is later than every
// test timestamp, so no frontier is capped, and an hour of Lag keeps every
// floor at zero.
const testNow = int64(time.Hour)

func newTestPipeline(t *testing.T, sources int, c Sink, mod func(*Config)) *Pipeline {
	t.Helper()
	cfg := DefaultConfig(sources)
	cfg.Sink = c
	cfg.Slack = 0
	cfg.Lag = time.Hour // a quiet source holds the watermark unless a test says otherwise
	cfg.Clock = func() int64 { return testNow }
	if mod != nil {
		mod(&cfg)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func put(t *testing.T, p *Pipeline, s int, ts int64, pid uint32) error {
	t.Helper()
	ev := p.Acquire(SourceID(s))
	if ev == nil {
		return ErrClosed
	}
	ev.Timestamp = ts
	ev.PID = pid
	p.Publish(SourceID(s), ev)
	return nil
}

func TestOrdersAcrossSourcesConcurrently(t *testing.T) {
	const n = 20000
	c := &collector{t: t}
	p := newTestPipeline(t, 2, c, nil)
	go p.Start()

	var wg sync.WaitGroup
	for s := 0; s < 2; s++ {
		wg.Add(1)
		go func(s int) {
			defer wg.Done()
			for i := 0; i < n; i++ {
				// source 0 owns odd timestamps, source 1 even ones, each increasing
				put(t, p, s, int64(2*i+1+s), 0)
			}
		}(s)
	}
	wg.Wait()
	p.Close()

	if len(c.ts) != 2*n {
		t.Fatalf("delivered %d of %d", len(c.ts), 2*n)
	}
	if !slices.IsSorted(c.ts) {
		t.Fatal("events were not delivered in timestamp order")
	}
	if s := p.Stats(); s.Reorder.Late != 0 || s.Reorder.Forced != 0 {
		t.Fatalf("late/forced events: %+v", s.Reorder)
	}
}

// Events ordered by a clock of their own don't care about the wall clock, which may
// have been set in the meantime.
func TestOrdersByConfiguredTime(t *testing.T) {
	c := &collector{t: t}
	p := newTestPipeline(t, 1, c, func(cfg *Config) {
		cfg.Lag = time.Nanosecond
		cfg.Clock = func() int64 { return 100 }
		cfg.Time = func(ev *event.Event) int64 { return int64(ev.PID) }
	})

	now := time.Now().UnixNano()
	require.NoError(t, put(t, p, 0, now, 2))
	require.NoError(t, put(t, p, 0, now-int64(time.Hour), 3))
	require.NoError(t, put(t, p, 0, now+int64(time.Hour), 1))
	go p.Start()
	defer p.Close()

	waitFor(t, "the events", func() bool { return c.n.Load() == 3 })
	assert.Equal(t, []int64{now + int64(time.Hour), now, now - int64(time.Hour)}, c.ts)
	assert.Zero(t, p.Stats().Reorder.Late)
}

func TestSeqIsGapFreeAndSinkIsSequential(t *testing.T) {
	const sources, n = 4, 10000
	c := &collector{t: t}
	p := newTestPipeline(t, sources, c, nil)
	go p.Start()
	var wg sync.WaitGroup
	for s := 0; s < sources; s++ {
		wg.Add(1)
		go func(s int) {
			defer wg.Done()
			for i := 0; i < n; i++ {
				put(t, p, s, int64(i*sources+s), 0)
			}
		}(s)
	}
	wg.Wait()
	p.Close()

	if len(c.seq) != sources*n {
		t.Fatalf("delivered %d of %d", len(c.seq), sources*n)
	}
	for i, s := range c.seq {
		if s != uint64(i+1) {
			t.Fatalf("seq[%d] = %d, want %d", i, s, i+1)
		}
	}
	if st := p.Stats(); st.Reorder.Pending != 0 {
		t.Fatalf("Pending = %d after Close", st.Reorder.Pending)
	}
}

// TestDrainerDeliversWithoutClose publishes from many goroutines and expects
// every releasable event to be delivered by the drainer alone.
func TestDrainerDeliversWithoutClose(t *testing.T) {
	const g, n = 8, 5000
	c := &collector{t: t}
	p := newTestPipeline(t, 1, c, nil)
	go p.Start()
	var wg sync.WaitGroup
	for i := 0; i < g; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := rand.New(rand.NewSource(int64(i)))
			for j := 0; j < n; j++ {
				put(t, p, 0, r.Int63n(1<<30), 0)
			}
		}(i)
	}
	wg.Wait()
	waitFor(t, "the drainer to deliver every event", func() bool { return c.n.Load() == g*n })
	p.Close()
}

func TestQuietSourceHoldsEventsAtMostLag(t *testing.T) {
	c := &collector{t: t}
	p := newTestPipeline(t, 2, c, func(cfg *Config) {
		cfg.Clock = nil // real clock
		cfg.Lag = 10 * time.Millisecond
		cfg.FlushInterval = 2 * time.Millisecond
	})
	go p.Start()
	defer p.Close()

	put(t, p, 0, time.Now().UnixNano(), 1) // source 1 never speaks
	deadline := time.Now().Add(2 * time.Second)
	for c.n.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the drainer never released the event of a quiet system")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestCloseFlushesInOrder(t *testing.T) {
	c := &collector{t: t}
	p := newTestPipeline(t, 2, c, nil) // source 1 silent: nothing is releasable
	for _, ts := range []int64{30, 10, 20, 5} {
		put(t, p, 0, ts, 0)
	}
	if c.n.Load() != 0 {
		t.Fatal("events released while a source was silent")
	}
	p.Close()
	if !slices.Equal(c.ts, []int64{5, 10, 20, 30}) {
		t.Fatalf("Close delivered %v", c.ts)
	}
	p.Close() // idempotent
}

// blockedSink holds the first event inside Handle until released, which keeps
// the drainer busy and lets the reorderer fill up behind it.
type blockedSink struct {
	entered chan struct{}
	release chan struct{}
	n       atomic.Int64
	once    sync.Once
}

func newBlockedSink() *blockedSink {
	return &blockedSink{entered: make(chan struct{}), release: make(chan struct{})}
}

func (b *blockedSink) Handle(*event.Event) {
	b.n.Add(1)
	b.once.Do(func() {
		close(b.entered)
		<-b.release
	})
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestAcquireBlocksWhenReorderFullAndResumes(t *testing.T) {
	sink := newBlockedSink()
	p := newTestPipeline(t, 1, sink, func(cfg *Config) { cfg.MaxPending, cfg.BatchSize = 4, 2 })
	go p.Start()

	require.NoError(t, put(t, p, 0, 1, 0)) // the drainer delivers it and parks inside the sink
	<-sink.entered

	var done atomic.Int64
	go func() {
		for i := 0; i < 10; i++ {
			put(t, p, 0, int64(10+i), 0)
			done.Add(1)
		}
	}()
	waitFor(t, "the reorderer to fill", func() bool { return p.Stats().Reorder.Pending == 4 })
	time.Sleep(50 * time.Millisecond)
	if got := done.Load(); got != 4 {
		t.Fatalf("%d emits completed while the sink was stuck, want exactly MaxPending=4", got)
	}
	if st := p.Stats(); st.Sources[0].Blocked != 1 {
		t.Fatalf("Blocked = %d, want 1", st.Sources[0].Blocked)
	}

	close(sink.release)
	waitFor(t, "the blocked producer to resume", func() bool { return done.Load() == 10 })
	p.Close()
	if sink.n.Load() != 11 {
		t.Fatalf("delivered %d of 11: nothing may be dropped", sink.n.Load())
	}
	st := p.Stats()
	if st.PendingHigh > 4 {
		t.Fatalf("PendingHigh = %d > MaxPending", st.PendingHigh)
	}
	if st.Sources[0].BlockedFor <= 0 {
		t.Fatal("BlockedFor not accounted")
	}
}

func TestCloseWakesBlockedAcquire(t *testing.T) {
	sink := newBlockedSink()
	p := newTestPipeline(t, 1, sink, func(cfg *Config) { cfg.MaxPending, cfg.BatchSize = 2, 2 })
	go p.Start()

	require.NoError(t, put(t, p, 0, 1, 0))
	<-sink.entered
	put(t, p, 0, 2, 0)
	put(t, p, 0, 3, 0) // reorderer is now full

	errc := make(chan error, 1)
	go func() { errc <- put(t, p, 0, 2, 0) }()
	waitFor(t, "the producer to block", func() bool { return p.Stats().Sources[0].Blocked == 1 })

	closed := make(chan struct{})
	go func() { p.Close(); close(closed) }() // waits for the stuck sink, but must wake the producer first
	select {
	case err := <-errc:
		if !errors.Is(err, ErrClosed) {
			t.Fatalf("blocked Emit returned %v, want ErrClosed", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not wake the blocked producer")
	}
	close(sink.release)
	<-closed
}

func TestSlowSinkKeepsReorderBounded(t *testing.T) {
	var n atomic.Int64
	sink := SinkFunc(func(*event.Event) { n.Add(1); time.Sleep(20 * time.Microsecond) })
	p := newTestPipeline(t, 2, sink, func(cfg *Config) { cfg.MaxPending, cfg.BatchSize = 100, 16 })
	go p.Start()

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for s := 0; s < 2; s++ {
		wg.Add(1)
		go func(s int) {
			defer wg.Done()
			ts := time.Now().UnixNano()
			for {
				select {
				case <-stop:
					return
				default:
				}
				ts++
				_ = put(t, p, s, time.Now().Unix(), 1203)
			}
		}(s)
	}
	time.Sleep(300 * time.Millisecond)
	close(stop)
	wg.Wait()

	st := p.Stats()
	// each goroutine can pass the room check once more before it inserts
	if limit := 100 + 2; st.PendingHigh > limit {
		t.Fatalf("PendingHigh = %d, want <= %d", st.PendingHigh, limit)
	}
	if st.Sources[0].Blocked+st.Sources[1].Blocked == 0 {
		t.Fatal("producers never blocked: the test did not exercise back-pressure")
	}
	p.Close()
}

func TestSinkPanicIsContained(t *testing.T) {
	var seen atomic.Int64
	var onPanic atomic.Int64
	sink := SinkFunc(func(ev *event.Event) {
		if seen.Add(1) == 1 {
			panic("handler bug")
		}
	})
	p := newTestPipeline(t, 1, sink, func(cfg *Config) {
		cfg.OnPanic = func(*event.Event, any) { onPanic.Add(1) }
	})
	go p.Start()
	for i := 0; i < 5; i++ {
		put(t, p, 0, int64(i+1), 0)
	}
	// the panic must not stop the drainer: later events still flow
	waitFor(t, "the events after the panic", func() bool { return seen.Load() == 5 })
	p.Close()
	if st := p.Stats(); st.Panics != 1 || onPanic.Load() != 1 || st.Reorder.Pending != 0 {
		t.Fatalf("stats = %+v onPanic=%d", st, onPanic.Load())
	}
}

func TestAfterCloseNothingIsAccepted(t *testing.T) {
	c := &collector{t: t}
	p := newTestPipeline(t, 1, c, nil)
	p.Close()
	if err := put(t, p, 0, time.Now().Unix(), 1023); !errors.Is(err, ErrClosed) {
		t.Fatalf("published after close = %v", err)
	}
	p.Publish(0, &event.Event{Timestamp: 1})
	if c.n.Load() != 0 || p.Stats().Reorder.Pending != 0 {
		t.Fatal("late publish was delivered or leaked")
	}
}

// TestCloseRacingPublishers closes the pipeline while callbacks are still
// publishing. Every event inserted before Close is delivered by it, and none
// reaches the sink once Close has returned.
func TestCloseRacingPublishers(t *testing.T) {
	for i := 0; i < 500; i++ {
		var closed atomic.Bool
		var late atomic.Int64
		sink := SinkFunc(func(*event.Event) {
			if closed.Load() {
				late.Add(1)
			}
		})
		p := newTestPipeline(t, 1, sink, nil)
		go p.Start()

		var wg sync.WaitGroup
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for ts := int64(1); ; ts++ {
					ev := p.Acquire(0)
					if ev == nil {
						return
					}
					ev.Timestamp = ts
					runtime.Gosched() // widen the window between Acquire and Publish
					p.Publish(0, ev)
				}
			}()
		}
		runtime.Gosched()
		p.Close()
		closed.Store(true)
		wg.Wait()

		require.Zero(t, late.Load(), "events handled after Close returned")
		require.Zero(t, p.Stats().Reorder.Pending, "events stranded in the reorderer")
	}
}

func TestRecycleReleasesCallstack(t *testing.T) {
	var s stage
	big, small := s.get(), s.get()
	big.Callstack = make([]callstack.Frame, 0, 1000)
	small.Callstack.Init(8)
	s.put(big)
	s.put(small)
	if big.Callstack != nil || small.Callstack != nil {
		t.Fatalf("recycled events kept frames: cap(big)=%d cap(small)=%d", cap(big.Callstack), cap(small.Callstack))
	}
}

func TestParkedPointerIsRecycledCloneSurvives(t *testing.T) {
	var parked, cloned *event.Event
	sink := SinkFunc(func(ev *event.Event) {
		if ev.PID == 7 {
			parked, cloned = ev, ev.Clone()
		}
	})
	p := newTestPipeline(t, 1, sink, nil)
	for i, pid := range []uint32{7, 9, 9, 9} {
		put(t, p, 0, int64(i+1), pid)
	}
	p.Close()
	if parked == nil || cloned == nil {
		t.Fatal("sink never saw the PID 7 event")
	}
	if parked.PID == 7 || len(parked.Params) != 0 {
		t.Fatalf("parked pointer still holds the event (PID=%d params=%d)", parked.PID, len(parked.Params))
	}
	if cloned.PID != 7 {
		t.Fatalf("clone lost the data: %+v", cloned)
	}
}

func TestConfigValidation(t *testing.T) {
	ok := DefaultConfig(2)
	ok.Sink = SinkFunc(func(*event.Event) {})
	if _, err := New(ok); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*Config){
		"no sink":    func(c *Config) { c.Sink = nil },
		"no sources": func(c *Config) { c.Sources = 0 },
		"no pending": func(c *Config) { c.MaxPending = 0 },
		"no lag":     func(c *Config) { c.Lag = 0 },
		"no flush":   func(c *Config) { c.FlushInterval = 0 },
		"no batch":   func(c *Config) { c.BatchSize = 0 },
		"max lag":    func(c *Config) { c.MaxLag = c.Lag - 1 },
		"negative":   func(c *Config) { c.MaxLag = -1 },
	} {
		c := ok
		mod(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// TestSourcesNeverRunTheSink wedges the sink and expects the sources to keep
// publishing while there is room. A source that ran the sink itself would
// get stuck in it, and stop reading its own buffers.
func TestSourcesNeverRunTheSink(t *testing.T) {
	sink := newBlockedSink()
	p := newTestPipeline(t, 1, sink, nil)
	go p.Start()

	published := make(chan struct{})
	go func() {
		defer close(published)
		for ts := int64(1); ts <= 10; ts++ {
			if err := put(t, p, 0, ts, 0); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	select {
	case <-published:
	case <-time.After(3 * time.Second):
		t.Fatal("a source got stuck running the sink")
	}
	<-sink.entered // the drainer took the first event
	close(sink.release)
	p.Close()
	assert.EqualValues(t, 10, sink.n.Load())
}

// startParked starts the drainer with a tick that never fires and waits until
// it has finished its first round, so only a nudge can wake it up.
func startParked(t *testing.T, p *Pipeline) {
	t.Helper()
	go p.Start()
	waitFor(t, "the drainer to start", p.IsStarted)
	time.Sleep(20 * time.Millisecond) // the first round is a single empty pop
}

func TestBlockedAcquireWakesTheDrainer(t *testing.T) {
	c := &collector{t: t}
	p := newTestPipeline(t, 2, c, func(cfg *Config) {
		cfg.MaxPending, cfg.BatchSize, cfg.FlushInterval = 4, 2, time.Hour
	})
	startParked(t, p)

	for ts := int64(1); ts <= 4; ts++ { // source 1 is silent, so only a forced release can pop
		require.NoError(t, put(t, p, 0, ts, 0))
	}

	got := make(chan *event.Event, 1)
	go func() { got <- p.Acquire(0) }()
	select {
	case ev := <-got:
		require.NotNil(t, ev)
		p.Release(0, ev)
	case <-time.After(2 * time.Second):
		t.Fatal("Acquire waited for the next tick instead of waking the drainer")
	}
	assert.EqualValues(t, 1, p.Stats().Sources[0].Blocked)
	p.Close()
}

func TestMaxPendingBelowLagWindowForcesReleases(t *testing.T) {
	c := &collector{t: t}
	p := newTestPipeline(t, 2, c, func(cfg *Config) { cfg.MaxPending, cfg.BatchSize = 8, 4 }) // source 1 silent, Lag 1h
	go p.Start()
	for ts := int64(1); ts <= 100; ts++ {
		require.NoError(t, put(t, p, 0, ts, 0))
	}
	// every insert past MaxPending waits for the oldest event to be forced out
	st := p.Stats()
	assert.GreaterOrEqual(t, st.Reorder.Forced, uint64(92))
	assert.LessOrEqual(t, st.PendingHigh, 8)
	assert.GreaterOrEqual(t, c.n.Load(), int64(92))
	p.Close()
	if !slices.IsSorted(c.ts) || len(c.ts) != 100 {
		t.Fatalf("delivered %d events, sorted=%v", len(c.ts), slices.IsSorted(c.ts))
	}
}

func TestAcquireWithRoomDoesNotBlock(t *testing.T) {
	c := &collector{t: t}
	p := newTestPipeline(t, 2, c, func(cfg *Config) {
		cfg.MaxPending, cfg.BatchSize, cfg.FlushInterval = 4, 2, time.Hour
	})
	startParked(t, p)
	for ts := int64(1); ts <= 4; ts++ { // source 1 is silent, so the reorderer fills up
		require.NoError(t, put(t, p, 0, ts, 0))
	}

	// the fifth waits for a forced release, the sixth finds the room it left
	for i := 0; i < 2; i++ {
		ev := p.Acquire(0)
		require.NotNil(t, ev)
		p.Release(0, ev)
	}
	assert.EqualValues(t, 1, p.Stats().Sources[0].Blocked, "Acquire waited for room the reorderer had")
	p.Close()
}

func TestOnLateHookIsWired(t *testing.T) {
	c := &collector{t: t}
	var behind, delay atomic.Int64
	p := newTestPipeline(t, 1, c, func(cfg *Config) {
		cfg.OnLate = func(_ SourceID, b, d int64) { behind.Store(b); delay.Store(d) }
		cfg.Clock = func() int64 { return 1000 }
	})
	go p.Start()
	put(t, p, 0, 10, 0)
	put(t, p, 0, 20, 0)
	waitFor(t, "both events to be released", func() bool { return c.n.Load() == 2 }) // lastEmitted = 20
	put(t, p, 0, 4, 0)                                                               // behind the released stream
	p.Close()
	if behind.Load() != 16 || delay.Load() != 996 {
		t.Fatalf("hook got behind=%d delay=%d, want 16 and 996", behind.Load(), delay.Load())
	}
	if p.Stats().Reorder.Late != 1 {
		t.Fatalf("Late = %d", p.Stats().Reorder.Late)
	}
}

func TestHeartbeatStopsWhileSinkIsWedged(t *testing.T) {
	sink := newBlockedSink()
	p := newTestPipeline(t, 1, sink, func(cfg *Config) { cfg.Lag = time.Millisecond })
	require.Equal(t, health.Pipeline, p.WatchdogID())
	go p.Start()

	// the drainer keeps an idle pipeline beating
	waitFor(t, "the first heartbeat", p.IsStarted)
	first := p.LastHeartbeat()
	waitFor(t, "an idle heartbeat", func() bool { return p.LastHeartbeat() != first })

	go put(t, p, 0, 1, 0)
	<-sink.entered
	wedged := p.LastHeartbeat()
	time.Sleep(100 * time.Millisecond) // ten ticks of the coarse clock
	assert.Equal(t, wedged, p.LastHeartbeat(), "a wedged sink must stop the heartbeat")

	close(sink.release)
	waitFor(t, "the heartbeat to resume", func() bool { return p.LastHeartbeat() != wedged })

	p.Close()
	assert.True(t, p.IsTerminated())
}

// BenchmarkPublish measures the cost of an event through the pipeline with a
// sink that does no work, from Acquire to delivery.
func BenchmarkPublish(b *testing.B) {
	for _, sources := range []int{1, 2} {
		b.Run(fmt.Sprintf("sources=%d", sources), func(b *testing.B) {
			cfg := DefaultConfig(sources)
			cfg.Sink = SinkFunc(func(*event.Event) {})
			cfg.Slack = 0
			p, err := New(cfg)
			require.NoError(b, err)
			go p.Start()

			b.ReportAllocs()
			b.ResetTimer()
			base := time.Now().UnixNano()
			var wg sync.WaitGroup
			for s := 0; s < sources; s++ {
				wg.Add(1)
				go func(s int) {
					defer wg.Done()
					for i := s; i < b.N; i += sources {
						ev := p.Acquire(SourceID(s))
						ev.Timestamp = base + int64(i)
						p.Publish(SourceID(s), ev)
					}
				}(s)
			}
			wg.Wait()
			p.Close()
		})
	}
}

var workSink uint64

// work stands for a fixed amount of CPU work, such as parsing a record or
// running the handlers on an event.
//
//go:noinline
func work(n int) {
	x := workSink
	for i := 0; i < n; i++ {
		x = x*6364136223846793005 + 1442695040888963407
	}
	workSink = x
}

// BenchmarkEndToEnd runs two sources that do some work to build each event
// and a sink that does twice as much to handle it. The sources and the sink
// overlap only if the sources don't deliver events themselves.
func BenchmarkEndToEnd(b *testing.B) {
	const parse, handle = 500, 1000
	cfg := DefaultConfig(2)
	cfg.Sink = SinkFunc(func(*event.Event) { work(handle) })
	cfg.Slack = 0
	p, err := New(cfg)
	require.NoError(b, err)
	go p.Start()

	b.ResetTimer()
	base := time.Now().UnixNano()
	var wg sync.WaitGroup
	for s := 0; s < 2; s++ {
		wg.Add(1)
		go func(s int) {
			defer wg.Done()
			for i := s; i < b.N; i += 2 {
				work(parse)
				ev := p.Acquire(SourceID(s))
				ev.Timestamp = base + int64(i)
				p.Publish(SourceID(s), ev)
			}
		}(s)
	}
	wg.Wait()
	p.Close()
}

// BenchmarkLockedSources runs two sources on goroutines locked to their
// threads, like the ETW callbacks are. Building an event costs more than
// handling it, so the sources set the pace. A source that blocks on a lock
// the drainer holds puts its thread to sleep, and waking it is slow.
func BenchmarkLockedSources(b *testing.B) {
	const parse, handle = 1000, 300
	cfg := DefaultConfig(2)
	cfg.Sink = SinkFunc(func(*event.Event) { work(handle) })
	cfg.Slack = 0
	p, err := New(cfg)
	require.NoError(b, err)
	go p.Start()

	b.ReportAllocs()
	b.ResetTimer()
	base := time.Now().UnixNano()
	var wg sync.WaitGroup
	for s := 0; s < 2; s++ {
		wg.Add(1)
		go func(s int) {
			defer wg.Done()
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			for i := s; i < b.N; i += 2 {
				work(parse)
				ev := p.Acquire(SourceID(s))
				ev.Timestamp = base + int64(i)
				p.Publish(SourceID(s), ev)
			}
		}(s)
	}
	wg.Wait()
	p.Close()
}

// BenchmarkForcedRelease keeps the reorderer full: the second source never
// speaks, so every insert has to force the oldest event out.
func BenchmarkForcedRelease(b *testing.B) {
	cfg := DefaultConfig(2)
	cfg.Sink = SinkFunc(func(*event.Event) {})
	cfg.MaxPending = 4096
	cfg.Lag = time.Hour
	p, err := New(cfg)
	require.NoError(b, err)
	go p.Start()

	b.ReportAllocs()
	b.ResetTimer()
	base := time.Now().UnixNano()
	for i := 0; i < b.N; i++ {
		ev := p.Acquire(0)
		ev.Timestamp = base + int64(i)
		p.Publish(0, ev)
	}
	b.StopTimer()
	p.Close()
}
