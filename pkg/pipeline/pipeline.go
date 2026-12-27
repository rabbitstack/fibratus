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
	"golang.org/x/sys/cpu"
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

	// FlushInterval is the drainer's tick: the longest a releasable event
	// waits for delivery.
	FlushInterval time.Duration

	// Lag is the longest a caught up source takes to deliver an event. A quiet
	// source whose newest event arrived within Lag of its timestamp is assumed
	// to hold nothing older than now-Lag, so it holds the watermark back by at
	// most Lag.
	Lag time.Duration

	// MaxLag is how long a source that is behind, or hasn't delivered anything
	// yet, holds the watermark back. Zero means Lag. Worst-case emission
	// latency is about MaxLag+Slack, and MaxPending must cover peak rate x
	// (MaxLag+Slack).
	MaxLag time.Duration

	// OnLate, if set, is called (under the pipeline lock keep it fast) for
	// events that arrive behind the released stream. behind and delay are in
	// nanoseconds; the p99.9 of delay per source is the value to give Lag.
	OnLate LateHook

	// Sink receives the events. Must be set.
	Sink Sink

	// OnPanic is called when Sink.Handle panics. The event is dropped and the
	// drainer keeps running.
	OnPanic func(ev *event.Event, v any)

	// Clock returns the current time in the same domain as the time the events
	// are published with, which is Event.Timestamp (UNIX nanoseconds) unless the
	// source calls PublishAt. Defaults to time.Now.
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
	case c.MaxLag != 0 && c.MaxLag < c.Lag:
		return errors.New("pipeline: MaxLag must be 0 or >= Lag")
	}
	return nil
}

// Pipeline owns the events, the reorderer and the drainer.
//
// The drainer is the only goroutine that runs the sink. The sources never
// do, so a slow sink holds a source back only through Acquire, and a source
// is never kept from reading its own buffers to deliver another one's events.
// A source only stages its events, and the drainer moves them into the
// reorderer, so a source never waits for the reorderer either.
//
// It is the health.Pipeline watchdog. The drainer beats once per round and
// runs a round every FlushInterval even when idle. A sink that never returns
// stops the heartbeat.
type Pipeline struct {
	health.Heartbeater

	cfg     Config
	clock   func() int64
	sink    Sink
	sources []sourceStats
	stages  []stage

	pending    atomic.Int64 // events published and not yet released, read lock-free by Acquire
	maxPending int64
	closed     atomic.Bool

	// The sources access the fields above for every event, and the drainer writes
	// the ones below. Without the padding they share a cache line.
	_ cpu.CacheLinePad

	mu          sync.Mutex // guards ro and pendingHigh
	cond        *sync.Cond // on mu: signalled by every pop and by Close
	ro          *Reorderer
	pendingHigh int

	batch    []*event.Event // drainer-owned scratch
	spare    [][]staged     // drainer-owned, swapped with the stages
	recycled []*event.Event // drainer-owned, delivered since the last collection
	turn     int            // the stage whose free list is topped up first
	trimmed  int64          // when the free lists were last trimmed
	emitSeq  uint64

	wake      chan struct{} // nudges the drainer when a source runs out of room
	started   atomic.Bool
	closeOnce sync.Once
	quit      chan struct{}
	done      chan struct{}
	panics    atomic.Uint64
}

// New builds a pipeline. Events are only delivered once Start runs the drainer.
func New(cfg Config) (*Pipeline, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	clock := cfg.Clock
	if clock == nil {
		clock = func() int64 { return time.Now().UnixNano() }
	}
	p := &Pipeline{
		cfg:      cfg,
		clock:    clock,
		sink:     cfg.Sink,
		batch:    make([]*event.Event, cfg.BatchSize),
		recycled: make([]*event.Event, 0, cfg.BatchSize),
		wake:     make(chan struct{}, 1),
		quit:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	p.sources = make([]sourceStats, cfg.Sources)
	p.stages = make([]stage, cfg.Sources)
	p.spare = make([][]staged, cfg.Sources)
	p.cond = sync.NewCond(&p.mu)
	p.maxPending = int64(cfg.MaxPending)
	p.ro = NewReorderer(ReorderConfig{
		Sources:    cfg.Sources,
		Slack:      int64(cfg.Slack),
		Lag:        int64(cfg.Lag),
		MaxLag:     int64(cfg.MaxLag),
		MaxPending: cfg.MaxPending,
		ForceBatch: cfg.BatchSize,
	})
	p.ro.SetLateHook(cfg.OnLate)
	p.InitHeartbeat(health.Pipeline, cfg.Health...)
	return p, nil
}

// Start runs the drainer until Close. It blocks, so run it on a goroutine of
// its own. Calling it more than once is a no-op.
func (p *Pipeline) Start() {
	if p.started.CompareAndSwap(false, true) {
		p.drainer()
	}
}

// Close stops the drainer, delivers everything that is left in timestamp
// order and returns. Safe to call more than once. If the sink is wedged
// Close waits for it, so run it with a timeout.
func (p *Pipeline) Close() {
	p.closeOnce.Do(func() {
		p.MarkTerminated()
		p.mu.Lock()
		p.closed.Store(true)
		p.cond.Broadcast() // wake callbacks blocked in Acquire
		p.mu.Unlock()
		// an insert either lands before the final flush or sees the
		// pipeline closed
		for i := range p.stages {
			p.stages[i].barrier()
		}
		// claiming the started flag prevents a Start that runs late from
		// launching a drainer nobody would stop
		if !p.started.CompareAndSwap(false, true) {
			close(p.quit)
			<-p.done
		}
		// the drainer is gone, so Close is the only one delivering
		p.run(true)
	})
}

// Stats returns a snapshot of all counters. Safe from any goroutine.
func (p *Pipeline) Stats() Stats {
	p.mu.Lock()
	s := Stats{Reorder: p.ro.Stats(), PendingHigh: p.pendingHigh}
	p.mu.Unlock()
	// staged events wait for delivery too
	s.Reorder.Pending = int(max(p.pending.Load(), 0))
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

func (p *Pipeline) insert(sourceID SourceID, ev *event.Event, ts int64) {
	if !p.stages[sourceID].add(ev, ts, p.clock(), &p.closed) {
		p.stages[sourceID].put(ev) // a callback that outlived the sources' shutdown
		return
	}
	p.pending.Add(1)
}

// collect moves the staged events into the reorderer and hands the delivered
// events back to the sources. Only the drainer, or Close once the drainer has
// stopped, may call it, with mu held.
func (p *Pipeline) collect() {
	recycled := p.recycled
	// rotate the first stage so no source is always the one left short
	p.turn = (p.turn + 1) % len(p.stages)
	for k := range p.stages {
		i := (p.turn + k) % len(p.stages)
		var events []staged
		events, recycled = p.stages[i].swap(p.spare[i][:0], recycled)
		for _, s := range events {
			p.ro.add(SourceID(i), s.ev, s.ts, s.now)
		}
		clear(events) // don't pin the events
		if cap(events) > maxSpare {
			events = nil // a burst shouldn't keep its staging memory
		}
		p.spare[i] = events
	}
	// the sources have what they need, the rest goes to the garbage collector
	clear(p.recycled[:cap(p.recycled)])
	p.recycled = p.recycled[:0]
	if l := p.ro.Len(); l > p.pendingHigh {
		p.pendingHigh = l
	}
}

// drainer delivers whatever is releasable on every tick, and at once when a
// source runs out of room. Events that become releasable in between wait for
// the tick, which batches the delivery instead of waking the drainer per
// event.
func (p *Pipeline) drainer() {
	defer close(p.done)
	t := time.NewTicker(p.cfg.FlushInterval)
	defer t.Stop()
	for {
		p.run(false)
		select {
		case <-t.C:
		case <-p.wake:
		case <-p.quit:
			return
		}
	}
}

// run delivers batches until a pop comes back short. Only the drainer, or
// Close once the drainer has stopped, may call it.
func (p *Pipeline) run(all bool) {
	for {
		p.Heartbeat()
		n := p.pop(all)
		for i := range n {
			ev := p.batch[i]
			p.batch[i] = nil
			p.dispatch(ev)
		}
		if n < len(p.batch) {
			return
		}
	}
}

// pop moves up to BatchSize releasable events from the reorderer into p.batch.
func (p *Pipeline) pop(all bool) int {
	n := 0
	wm := int64(math.MaxInt64)
	p.mu.Lock()
	p.collect()
	// read after the collection, so every event that arrived before now is
	// in the reorderer
	now := p.clock()
	if now-p.trimmed >= int64(trimInterval) {
		p.trimmed = now
		for i := range p.stages {
			p.stages[i].trim()
		}
	}
	if !all {
		wm = p.ro.Watermark(now)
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
		p.pending.Add(-int64(n))
		p.cond.Broadcast() // room for blocked Acquire calls
	}
	p.mu.Unlock()
	return n
}

func (p *Pipeline) dispatch(ev *event.Event) {
	p.emitSeq++
	ev.Num = p.emitSeq
	p.handle(ev)
	ev.Reset()
	p.recycled = append(p.recycled, ev)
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
	p.mu.Lock()
	for p.pending.Load() >= p.maxPending && !p.closed.Load() {
		// every wait nudges the drainer, since the room a pop made may have
		// gone to another source before this one woke up
		select {
		case p.wake <- struct{}{}:
		default:
		}
		p.cond.Wait() // woken by every pop and by Close
	}
	ok := !p.closed.Load()
	p.mu.Unlock()
	stats.blockedNs.Add(int64(time.Since(t0)))
	return ok
}

// Acquire returns a reset event for the caller to fill, or nil if the pipeline
// is closed. Source is the index of the ETW/eBPF source the event comes from.
//
// Acquire is where back-pressure happens: while the reorderer holds
// MaxPending events it blocks until the drainer has made room. The callback
// then stops returning. A sink that never returns therefore stalls the event
// worker thread, and so does a pipeline that is full before Start.
//
// A non-nil event must be handed back with exactly one of Publish, PublishAt or
// Release, with the same source. Set Timestamp before Publish: the reorderer
// sorts on it. All methods are safe for concurrent use.
func (p *Pipeline) Acquire(sourceID SourceID) *event.Event {
	if p.closed.Load() {
		return nil
	}
	s := &p.sources[sourceID]
	if p.pending.Load() >= p.maxPending && !p.waitForRoom(s) {
		return nil
	}
	s.acquired.Add(1)
	return p.stages[sourceID].get()
}

// Publish hands an event to the reorderer. The event belongs to the
// pipeline from here on and it should not be touched it again.
func (p *Pipeline) Publish(sourceID SourceID, ev *event.Event) {
	if ev != nil {
		p.PublishAt(sourceID, ev, ev.Timestamp)
	}
}

// PublishAt is Publish for the sources whose events also have a time that nobody
// can set. The reorderer sorts on that one instead of the timestamp. If the wall
// clock was set back, it would hold the event until the time comes again.
func (p *Pipeline) PublishAt(sourceID SourceID, ev *event.Event, ts int64) {
	p.sources[sourceID].published.Add(1)
	p.insert(sourceID, ev, ts)
}

// Release gives back an acquired event without publishing it.
func (p *Pipeline) Release(sourceID SourceID, ev *event.Event) {
	p.sources[sourceID].abandoned.Add(1)
	p.stages[sourceID].put(ev)
}
