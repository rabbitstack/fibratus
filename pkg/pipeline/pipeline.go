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
	"expvar"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/health"
)

// ErrClosed is returned by Acquire/Publish after Close.
var ErrClosed = errors.New("pipeline is closed")

var (
	expvarOnce sync.Once
	// expvarPipeline is the pipeline whose statistics the expvar reports.
	expvarPipeline atomic.Pointer[Pipeline]
)

// Sink is the single consumer of the pipeline: the Probe implements it and
// distributes the events to the other handlers.
//
// Handle is called sequentially, in order. The event is recycled as soon as
// Handle returns. A sink that keeps it (sequence rules holding partial
// matches, async consumers, anything handed to another goroutine) must Clone
// it first.
type Sink interface {
	Handle(*event.Event)
}

// SinkFunc adapts a function to Sink.
type SinkFunc func(*event.Event)

// Handle calls f(ev).
func (f SinkFunc) Handle(ev *event.Event) { f(ev) }

// Config configures a Pipeline. Start from DefaultConfig.
type Config struct {
	// Sources is the number of event sources. The reorderer keeps one watermark
	// frontier per source.
	Sources int

	// MaxPending bounds the events held by the reorderer, and with them the
	// memory the pipeline can pin. It is both the point where the reorderer
	// releases its oldest event early (out of strict order) instead of waiting
	// for the watermark, and the point where Acquire blocks until the drainer
	// has made room.
	MaxPending int

	// BatchSize is the maximum number of events popped per mutex acquisition.
	BatchSize int

	// Slack is the skew the reorderer tolerates before declaring an event
	// late.
	Slack time.Duration

	// FlushInterval is the flusher's tick: the worst-case extra latency of an
	// event when traffic is too low for Publish to drain it.
	FlushInterval time.Duration

	// Lag is the longest an event can wait before it is delivered. In other words
	// the largest FlushTimer among the sources plus scheduling jitter. A quiet
	// source is assumed to hold events newer than now-Lag, so it holds the
	// watermark back by at most Lag. Worst-case emission latency is about
	// Lag+Slack, and MaxPending must cover peak rate x (Lag+Slack).
	Lag time.Duration

	// OnLate, if set, is called (under the pipeline lock keep it fast) for
	// events that arrive behind the released stream. behind and delay are in
	// nanoseconds; the p99.9 of delay per source is the value to give Lag.
	OnLate LateHook

	// Sink receives the events. Must be set.
	Sink Sink

	// OnPanic is called when Sink.Handle panics. The event is dropped and the
	// pipeline keeps running (a panic must not leave the drain flag held).
	OnPanic func(ev *event.Event, v any)

	// Clock returns the current time in the same domain as Event.Timestamp
	// (UnixNano). Defaults to time.Now.
	Clock func() int64

	// Health configures the pipeline watchdog, for example with the
	// pressure monitor of the sink's consumers.
	Health []health.Option
}

// DefaultConfig returns a configuration to start tuning from.
func DefaultConfig(sources int) Config {
	return Config{
		Sources:       sources,
		MaxPending:    1 << 16,
		BatchSize:     128,
		Slack:         100 * time.Millisecond,
		Lag:           2650 * time.Millisecond,
		FlushInterval: 5 * time.Millisecond,
	}
}

func (c *Config) validate() error {
	switch {
	case c.Sink == nil:
		return errors.New("pipeline: Sink is required")
	case c.Sources < 1:
		return errors.New("pipeline: Sources must be >= 1")
	case c.MaxPending < 1:
		return errors.New("pipeline: MaxPending must be >= 1")
	case c.BatchSize < 1:
		return errors.New("pipeline: BatchSize must be >= 1")
	case c.Slack < 0:
		return errors.New("pipeline: Slack must be >= 0")
	case c.FlushInterval <= 0:
		return errors.New("pipeline: FlushInterval must be > 0")
	case c.Lag <= 0:
		return errors.New("pipeline: Lag must be > 0")
	}
	return nil
}

// Pipeline owns the pool, the reorderer and the flusher.
//
// It is the health.Pipeline watchdog. The drain-flag holder beats once per
// round, and the flusher drives a round every FlushInterval even when idle.
// A sink that never returns keeps the flag and so stops the heartbeat.
type Pipeline struct {
	health.Heartbeater

	cfg     Config
	clock   func() int64
	sink    Sink
	pool    *pool
	sources []sourceStats

	mu          sync.Mutex // guards ro and pendingHigh
	cond        *sync.Cond // on mu: signalled by every pop and by Close
	ro          *Reorderer
	pendingHigh int
	pending     atomic.Int64 // len(ro), stored under mu by every insert and pop, read lock-free by Acquire
	maxPending  int64

	added    atomic.Uint64  // events inserted; lets a drainer detect a missed wake-up
	draining atomic.Bool    // single-flight flag: held by the goroutine delivering
	batch    []*event.Event // drainer-owned scratch

	// beforeRelease, if set, runs after the last empty pop and before the drain
	// flag is released: the window a missed wake-up lives in. Tests only.
	beforeRelease func()
	emitSeq       uint64

	started   atomic.Bool
	closed    atomic.Bool
	closeOnce sync.Once
	quit      chan struct{}
	done      chan struct{}
	panics    atomic.Uint64
}

// New builds a pipeline. Call Start to launch the flusher.
func New(cfg Config) (*Pipeline, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() int64 { return time.Now().UnixNano() }
	}
	p := &Pipeline{
		cfg:   cfg,
		clock: clock,
		sink:  cfg.Sink,
		pool:  newPool(),
		batch: make([]*event.Event, cfg.BatchSize),
		quit:  make(chan struct{}),
		done:  make(chan struct{}),
	}
	p.sources = make([]sourceStats, cfg.Sources)
	p.cond = sync.NewCond(&p.mu)
	p.maxPending = int64(cfg.MaxPending)
	p.ro = NewReorderer(cfg.Sources, int64(cfg.Slack), int64(cfg.Lag), cfg.MaxPending)
	p.ro.SetLateHook(cfg.OnLate)
	p.InitHeartbeat(health.Pipeline, cfg.Health...)
	return p, nil
}

// Start launches the flusher. Calling it more than once is a no-op.
func (p *Pipeline) Start() {
	if p.started.CompareAndSwap(false, true) {
		p.flusher()
	}
}

// Close stops the flusher, delivers everything that is left in timestamp
// order and returns. Safe to call more than once. If the sink is wedged
// Close waits for it, so run it with a timeout.
func (p *Pipeline) Close() {
	p.closeOnce.Do(func() {
		p.MarkTerminated()
		// set under the lock, so an insert either lands before the final
		// flush or sees the pipeline closed
		p.mu.Lock()
		p.closed.Store(true)
		p.cond.Broadcast() // wake callbacks blocked in Acquire
		p.mu.Unlock()
		// claiming the started flag prevents a Start that runs late from
		// launching a flusher nobody would stop
		if !p.started.CompareAndSwap(false, true) {
			close(p.quit)
			<-p.done
		}
		for !p.draining.CompareAndSwap(false, true) { // wait out an active drainer
			time.Sleep(50 * time.Microsecond)
		}
		p.run(true)
		p.draining.Store(false)
	})
}

// Stats returns a snapshot of all counters. Safe from any goroutine.
func (p *Pipeline) Stats() Stats {
	p.mu.Lock()
	s := Stats{Reorder: p.ro.Stats(), PendingHigh: p.pendingHigh}
	p.mu.Unlock()
	s.Panics = p.panics.Load()
	for i := range p.sources {
		src := &p.sources[i]
		s.Sources = append(s.Sources, SourceStats{
			ID:         SourceID(i),
			Acquired:   src.acquired.Load(),
			Published:  src.published.Load(),
			Blocked:    src.blocked.Load(),
			BlockedFor: time.Duration(src.blockedNs.Load()),
			Abandoned:  src.abandoned.Load(),
		})
	}
	return s
}

// ExpvarPublish exposes the pipeline statistics under the pipeline variable.
// Expvar names are global and can only be published once, so the pipeline that
// called it last is the one reported.
func (p *Pipeline) ExpvarPublish() {
	expvarPipeline.Store(p)
	expvarOnce.Do(func() {
		expvar.Publish("pipeline", expvar.Func(func() any { return expvarPipeline.Load().Stats() }))
	})
}

func (p *Pipeline) insert(sourceID SourceID, ev *event.Event) {
	now := p.clock()
	p.mu.Lock()
	if p.closed.Load() { // a callback that outlived the sources' shutdown
		p.mu.Unlock()
		p.pool.put(ev)
		return
	}
	p.ro.Add(sourceID, ev, now)
	l := p.ro.Len()
	p.pending.Store(int64(l))
	if l > p.pendingHigh {
		p.pendingHigh = l
	}
	p.mu.Unlock()
	p.added.Add(1)
	p.drain()
}

func (p *Pipeline) flusher() {
	defer close(p.done)
	t := time.NewTicker(p.cfg.FlushInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			p.drain()
		case <-p.quit:
			return
		}
	}
}

// drain delivers whatever is ready, unless another goroutine is already doing
// it. The added counter closes the window in which that goroutine decided it
// was done just before our event arrived: if it moved, we go round again.
func (p *Pipeline) drain() {
	for {
		if !p.draining.CompareAndSwap(false, true) {
			return
		}
		seq := p.run(false)
		if p.beforeRelease != nil {
			p.beforeRelease()
		}
		p.draining.Store(false)
		if p.added.Load() == seq {
			return
		}
	}
}

// run delivers batches until a pop comes back short and returns the value of
// added observed before that pop. A short batch means nothing more was
// releasable at that moment, so no confirming empty pop is needed (it cost a
// lock and a clock read per event): anything inserted afterwards moves added,
// and drain goes round again. Only the drain-flag holder may call it.
func (p *Pipeline) run(all bool) uint64 {
	for {
		p.Heartbeat()
		seq := p.added.Load()
		n := p.pop(all)
		for i := 0; i < n; i++ {
			ev := p.batch[i]
			p.batch[i] = nil
			p.dispatch(ev)
		}
		if n < len(p.batch) {
			return seq
		}
	}
}

// pop moves up to BatchSize releasable events from the reorderer into p.batch.
func (p *Pipeline) pop(all bool) int {
	n := 0
	p.mu.Lock()
	var wm int64 = math.MaxInt64
	if !all {
		wm = p.ro.Watermark(p.clock())
	}
	for n < len(p.batch) {
		ev, more := p.ro.Next(wm)
		if !more {
			break
		}
		p.batch[n] = ev
		n++
	}
	if n > 0 {
		p.pending.Store(int64(p.ro.Len()))
		p.cond.Broadcast() // room for blocked Acquire calls
	}
	p.mu.Unlock()
	return n
}

func (p *Pipeline) dispatch(ev *event.Event) {
	p.emitSeq++
	ev.Seq = p.emitSeq
	p.handle(ev)
	p.pool.put(ev)
}

func (p *Pipeline) handle(ev *event.Event) {
	defer func() {
		if v := recover(); v != nil {
			p.panics.Add(1)
			if p.cfg.OnPanic != nil {
				p.cfg.OnPanic(ev, v)
			}
		}
	}()
	p.sink.Handle(ev)
}

// SourceStats are the per-source counters.
type SourceStats struct {
	ID         SourceID      `json:"id"`
	Acquired   uint64        `json:"acquired"`   // events handed out
	Published  uint64        `json:"published"`  // events handed to the reorderer
	Abandoned  uint64        `json:"abandoned"`  // acquired but released unpublished
	Blocked    uint64        `json:"blocked"`    // Acquire calls that had to wait for room
	BlockedFor time.Duration `json:"blocked.ns"` // total time spent waiting
}

// sourceStats holds one event source counters. The padding keeps each source on
// its own cache line. Different sources run on different goroutines and would
// otherwise false-share.
type sourceStats struct {
	acquired  atomic.Uint64
	published atomic.Uint64
	abandoned atomic.Uint64
	blocked   atomic.Uint64
	blockedNs atomic.Int64
	_         [24]byte
}

// waitForRoom blocks until the reorderer has room or the pipeline closes.
// It reports whether there is room.
func (p *Pipeline) waitForRoom(stats *sourceStats) bool {
	stats.blocked.Add(1)
	t0 := time.Now()
	defer func() { stats.blockedNs.Add(int64(time.Since(t0))) }()
	for {
		if p.closed.Load() {
			return false
		}
		// Help: if nobody is delivering, becoming the drainer forces the
		// oldest events out. If someone is, its next pop wakes us.
		p.drain()

		p.mu.Lock()
		for p.ro.Len() >= p.cfg.MaxPending && !p.closed.Load() {
			p.cond.Wait() // woken by every pop and by Close
		}
		full := p.ro.Len() >= p.cfg.MaxPending
		p.mu.Unlock()
		if !full {
			return true
		}
	}
}

// Acquire returns a reset event for the caller to fill, or nil if the pipeline
// is closed. Source is the index of the ETW/eBPF source the event comes from.
//
// Acquire is where back-pressure happens: while the reorderer holds
// MaxPending events it blocks (helping to drain meanwhile) until there is
// room. The callback then stops returning. A sink that never returns therefore
// stalls the event worker thread.
//
// A non-nil event must be handed back with exactly one of Publish or Release,
// with the same source. Set Timestamp before Publish: the reorderer sorts on
// it. All methods are safe for concurrent use.
func (p *Pipeline) Acquire(sourceID SourceID) *event.Event {
	if p.closed.Load() {
		return nil
	}
	s := &p.sources[sourceID]
	if p.pending.Load() >= p.maxPending && !p.waitForRoom(s) {
		return nil
	}
	s.acquired.Add(1)
	return p.pool.get()
}

// Publish hands an event to the reorderer. The event belongs to the
// pipeline from here on and it should not be touched it again.
func (p *Pipeline) Publish(sourceID SourceID, ev *event.Event) {
	p.sources[sourceID].published.Add(1)
	p.insert(sourceID, ev)
}

// Release gives back an acquired event without publishing it.
func (p *Pipeline) Release(sourceID SourceID, ev *event.Event) {
	p.sources[sourceID].abandoned.Add(1)
	p.pool.put(ev)
}
