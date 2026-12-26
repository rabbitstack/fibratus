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
	"bytes"
	"context"
	"errors"
	"expvar"
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/bytecode"
	"github.com/rabbitstack/fibratus/internal/ebpf/kernel"
	"github.com/rabbitstack/fibratus/internal/ebpf/probes"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/pipeline"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"
)

const (
	// ebpfSource identifies the ring buffer as the pipeline's only source.
	ebpfSource = pipeline.SourceID(0)

	// pipelineLag is the longest a record is assumed to take from being
	// reserved in the ring buffer to being published. Unlike ETW sessions, the
	// ring buffer wakes the consumer immediately, so it is short.
	pipelineLag = 10 * time.Millisecond
	// pipelineSlack absorbs the skew between records reserved concurrently on
	// different CPUs.
	pipelineSlack = time.Millisecond

	// maxRecentExits is the number of process exits remembered to discard
	// duplicate reports.
	maxRecentExits = 1024
	// maxMmaps bounds the file mappings retained per process.
	maxMmaps = 4096
	// maxAncestors bounds the length of the parent chain a process retains.
	// Without a bound, a program that keeps forking and exiting would pin the
	// state of every one of its predecessors.
	maxAncestors = 64
	// statsInterval is how often kernel counters and clock offsets are sampled.
	statsInterval = time.Second
	// resyncInterval is the shortest time between two scans of the running
	// processes that repair the state after events were lost.
	resyncInterval = 30 * time.Second
)

// Probe statistics exposed through the expvar endpoint.
var (
	eventsProcessed = expvar.NewInt("ebpf.events.processed")
	eventsExcluded  = expvar.NewInt("ebpf.events.excluded")
	eventsUnknown   = expvar.NewInt("ebpf.events.unknown")
	parseErrors     = expvar.NewInt("ebpf.events.parse.errors")
	processMisses   = expvar.NewInt("ebpf.process.misses")
	stateResyncs    = expvar.NewInt("ebpf.process.resyncs")
	ringbufDrops    = expvar.NewInt("ebpf.ringbuf.drops")
	arenaDrops      = expvar.NewInt("ebpf.arena.drops")
	compatSyscalls  = expvar.NewInt("ebpf.syscalls.compat")
)

// Probe is the Linux event producer. It consumes the records emitted by the
// eBPF programs, turns them into events, maintains the process state and routes
// the events to handlers and consumers.
//
// Two goroutines are involved in processing. The source goroutine reads the
// ring buffer and calls ProcessEvent, which decodes the records. Events then
// flow through the pipeline into Handle, which is never called concurrently and
// owns the process state.
type Probe struct {
	PlatformProbe

	psnap    ps.Snapshotter
	manager  *ebpf.Manager
	events   *ebpf.RingBuffer
	clock    *ebpf.Clock
	mapper   *ps.Mapper
	pipeline *pipeline.Pipeline

	// passTypes marks the event types that pass when the rule engine runs.
	// It is nil in the forward mode.
	passTypes atomic.Pointer[[event.MaxEvent]bool]

	wg         sync.WaitGroup
	ctx        context.Context
	cancelFunc context.CancelFunc
	started    atomic.Bool
	closeOnce  sync.Once
	closeErr   error

	errs chan error

	// recentExits is owned by the pipeline sink
	recentExits exitSet

	// missed is set when an event refers to a process absent from the state
	missed atomic.Bool
	// repair is the scan waiting to be merged into the state by the sink
	repair atomic.Pointer[snapshot]
}

// Init prepares the probe to start. The events the kernel programs emit are the
// ones enabled in the configuration, minus the ones no rule consumes if the rule
// set is applied.
func (p *Probe) Init() error {
	if p.started.Load() {
		return errors.New("probe: already started")
	}
	return nil
}

// ApplyRuleSet recomputes the enabled event types from the rule set. If the
// probe is running, it attaches the programs of the event types the rules start
// using and detaches the ones no rule needs anymore.
func (p *Probe) ApplyRuleSet(rs *rules.RuleSet) error {
	pass := new([event.MaxEvent]bool)
	for _, t := range event.AllTypes() {
		pass[t] = rs.ContainsEventType(t) || isLifecycleType(t)
	}
	p.passTypes.Store(pass)
	p.rs.Store(rs)

	if !p.started.Load() {
		return nil
	}
	return p.manager.UpdateActivatedProbes(probes.Selectors(p.syscalls()))
}

// isDropped determines if the events of the type are dropped. When the rule
// engine runs, only the enabled types pass. Otherwise, the sensor forwards the
// events and the configuration tells which types are dropped.
func (p *Probe) isDropped(t event.Type) bool {
	pass := p.passTypes.Load()
	if pass == nil {
		return p.config.EventSource.HasDropType(t)
	}
	return !pass[t]
}

// isLifecycleType reports whether the process state depends on the type.
func isLifecycleType(t event.Type) bool {
	return t == event.Execve || t == event.Clone || t == event.Exit
}

// enabledTypes returns the event types the kernel programs have to emit.
func (p *Probe) enabledTypes() []event.Type {
	cfg := &p.config.EventSource
	var types []event.Type
	for _, t := range event.AllTypes() {
		var disabled bool
		switch t {
		case event.Openat, event.Unlink, event.Rename:
			disabled = !cfg.EnableFileIOEvents
		case event.Connect, event.Accept:
			disabled = !cfg.EnableNetEvents
		case event.Mmap, event.ProcessVMRead, event.ProcessVMWrite:
			disabled = !cfg.EnableMemEvents
		}
		if isLifecycleType(t) || (!disabled && !p.isDropped(t)) {
			types = append(types, t)
		}
	}
	return types
}

// syscalls returns the syscalls the kernel programs have to instrument.
func (p *Probe) syscalls() []uint32 {
	// they keep the working directory in the process state current
	nrs := []uint32{unix.SYS_CHDIR, unix.SYS_FCHDIR}
	for _, t := range p.enabledTypes() {
		nrs = append(nrs, t.Syscalls()...)
	}
	return nrs
}

// Start loads the instrumentation, captures the state of the running processes
// and starts delivering events. On failure the probe is closed.
func (p *Probe) Start() error {
	if !p.started.CompareAndSwap(false, true) {
		return errors.New("probe: already started")
	}
	if err := p.start(); err != nil {
		return errors.Join(err, p.Close())
	}
	return nil
}

func (p *Probe) start() error {
	if err := kernel.CheckRequirements(); err != nil {
		return err
	}
	editors, err := probes.MapSpecEditors()
	if err != nil {
		return err
	}
	err = p.manager.Init(bytes.NewReader(bytecode.Probe), ebpf.Options{
		ActivatedProbes: probes.Selectors(p.syscalls()),
		MapSpecEditors:  editors,
	})
	if err != nil {
		return err
	}
	log.Infof("loaded eBPF programs on kernel %s", kernel.Host())

	// The programs are attached before the running processes are captured. Records
	// gather in the ring buffer in the meantime, so nothing is lost in between.
	if err := p.manager.Start(); err != nil {
		return err
	}
	snap, err := p.scan()
	if err != nil {
		return fmt.Errorf("capturing process state: %w", err)
	}
	p.seed(snap)
	log.Infof("process state captured: processes=%d", p.psnap.Size())

	p.startPipeline()

	log.Info("starting eBPF probe")
	if err := p.events.Start(); err != nil {
		return err
	}

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		t := time.NewTicker(statsInterval)
		defer t.Stop()
		var (
			lost     uint64
			lastScan = time.Now()
		)
		for {
			select {
			case <-p.ctx.Done():
				return
			case <-t.C:
				drops := p.sample()
				if drops == lost && !p.missed.Load() || time.Since(lastScan) < resyncInterval {
					continue
				}
				lost, lastScan = drops, time.Now()
				p.missed.Store(false)
				p.resync()
			}
		}
	}()

	return nil
}

// startPipeline starts the goroutines that deliver events to handlers and
// consumers, and report the runtime errors. It does not touch the kernel.
func (p *Probe) startPipeline() {
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			select {
			case <-p.ctx.Done():
				return
			case err := <-p.errs:
				if err != nil && !errors.Is(err, filter.ErrEventFilteredOut) {
					log.Errorf("probe runtime error: %v", err)
				}
			}
		}
	}()

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		p.pipeline.Start()
	}()

	for _, pc := range p.consumers {
		pc.Start(p.ctx, &p.wg)
	}
}

// Close detaches the instrumentation, delivers the events still in flight to
// handlers and consumers and releases the kernel resources. It is safe to call
// more than once.
func (p *Probe) Close() error {
	p.closeOnce.Do(func() {
		// no more records are produced and the ring buffer is drained
		p.closeErr = p.manager.Close()

		p.pipeline.Close()

		p.cancelFunc()
		p.wg.Wait()
	})
	return p.closeErr
}

// sample mirrors the cumulative kernel counters into expvars and keeps the
// clock current. It returns the number of records lost so far.
func (p *Probe) sample() uint64 {
	p.clock.Sync()
	stats, err := p.manager.Stats()
	if err != nil {
		return 0
	}
	ringbufDrops.Set(int64(stats.RingbufDrops))
	arenaDrops.Set(int64(stats.ArenaBusy))
	compatSyscalls.Set(int64(stats.CompatSyscalls))
	return stats.Drops()
}

// ProcessEvent is the entry point for every record delivered by the eBPF
// source. The record is either decoded and committed to the pipeline or
// discarded. It is not retained. It must not be called concurrently.
func (p *Probe) ProcessEvent(rec *ebpf.EventRecord) error {
	if isStateRecord(rec.Header.Type) {
		return p.publish(rec)
	}

	t := event.RecordType(rec.Header.Type)
	if t == event.Unknown {
		eventsUnknown.Add(1)
		return nil
	}
	if !isLifecycleType(t) {
		// Shipping events to outputs generates events of our own, which would
		// feed back into the probe
		if event.DropCurrentProc && rec.Header.PID == uint32(os.Getpid()) {
			eventsExcluded.Add(1)
			return nil
		}
		if p.isDropped(t) {
			eventsExcluded.Add(1)
			return nil
		}
	}

	return p.publish(rec)
}

// isStateRecord reports whether the record only feeds the process state.
func isStateRecord(typ uint32) bool {
	return typ == ebpf.RecordThreadExit || typ == unix.SYS_CHDIR || typ == unix.SYS_FCHDIR
}

// publish turns the record into an event and commits it to the pipeline.
func (p *Probe) publish(rec *ebpf.EventRecord) error {
	evt := p.pipeline.Acquire(ebpfSource)
	if evt == nil {
		return pipeline.ErrClosed
	}
	if err := p.parse(evt, rec); err != nil {
		p.pipeline.Release(ebpfSource, evt)
		parseErrors.Add(1)
		return err
	}
	p.pipeline.Publish(ebpfSource, evt)
	return nil
}

// parse decodes the record into the event. The process state found in the
// record travels to the sink with the event, which merges it into the state of
// the process.
func (p *Probe) parse(evt *event.Event, rec *ebpf.EventRecord) error {
	if isStateRecord(rec.Header.Type) {
		// an event of unknown type carries state changes only
		evt.PID, evt.Tid = rec.Header.PID, rec.Header.TID
		evt.Timestamp = p.clock.Time(rec.Header.Timestamp).UnixNano()
		if rec.Header.Type != ebpf.RecordThreadExit {
			cur := rec.Params()
			evt.PS = &pstypes.PS{Cwd: cur.Str(), StartBootTime: rec.Task.StartBootTime}
			return cur.Err()
		}
		return nil
	}

	if err := evt.Parse(rec, p.clock); err != nil {
		return err
	}
	if rec.Header.Type == ebpf.RecordExec || (rec.Header.Type == ebpf.RecordFork && evt.IsCreateProcess()) {
		var err error
		evt.PS, err = p.mapper.Proc(rec)
		return err
	}
	return nil
}

// Handle implements pipeline.Sink. It updates the process state and routes the
// event to the handlers and consumers.
func (p *Probe) Handle(evt *event.Event) {
	// The scan reflects the state at the time it finished, so it is merged once
	// all earlier events have been handled.
	if snap := p.repair.Load(); snap != nil && evt.Time().After(p.clock.Time(snap.end)) {
		p.repair.Store(nil)
		p.merge(snap)
	}

	if evt.Type == event.Unknown {
		p.updateState(evt)
		return
	}

	if !p.handleEvent(evt) {
		return
	}
	eventsProcessed.Add(1)

	// Events the state depends on make it this far even if unwanted
	if p.isDropped(evt.Type) ||
		p.config.EventSource.HasDropProcess(evt.PS) ||
		evt.IsDropped(p.config.IsCaptureSet()) {
		eventsExcluded.Add(1)
		return
	}

	if err := p.sendEventToHandlers(evt); err != nil {
		p.report(err)
		return
	}
	if err := p.sendEventToConsumers(evt); err != nil {
		p.report(err)
	}
}

func (p *Probe) report(err error) {
	select {
	case p.errs <- err:
	default:
	}
}

// updateState applies the changes carried by an event that is not surfaced.
func (p *Probe) updateState(evt *event.Event) {
	if evt.PS == nil {
		if err := p.psnap.RemoveThread(evt.PID, evt.Tid); err != nil {
			p.report(err)
		}
		return
	}
	proc := p.find(evt.PID)
	if proc == nil || !sameInstance(proc, evt.PS.StartBootTime) || evt.PS.Cwd == "" || proc.Cwd == evt.PS.Cwd {
		return
	}
	// the state is read without locking, hence it is replaced
	proc = proc.Clone()
	proc.Cwd = evt.PS.Cwd
	p.psnap.Put(proc)
}

// handleEvent applies the event to the process state and attaches the state to
// the event. It reports false if the event must be discarded.
func (p *Probe) handleEvent(evt *event.Event) bool {
	proc := evt.PS
	evt.PS = nil

	ok := true
	succeeded := evt.Params.GetInt64ByName(params.Retval) >= 0

	switch {
	case evt.Type == event.Execve && proc != nil:
		p.execProcess(evt, proc)
	case evt.Type == event.Clone && proc != nil:
		p.forkProcess(evt, proc)
	case evt.Type == event.Clone && succeeded && evt.IsCreateThread():
		evt.PS = p.findProcess(evt)
		if evt.PS != nil {
			if err := p.psnap.AddThread(pstypes.Thread{Tid: evt.Tid, Pid: evt.PID}); err != nil {
				p.report(err)
			}
		}
	case evt.Type == event.Mmap && succeeded:
		evt.PS = p.findProcess(evt)
		addMmap(evt)
	case evt.Type == event.Exit:
		ok = p.exitProcess(evt)
	default:
		evt.PS = p.findProcess(evt)
	}

	if ok {
		setExecveParams(evt)
	}

	return ok
}

// execProcess replaces the process state after a successful execve. Threads and
// memory mappings don't survive the new image, but the parent does. It remains
// the process that created this one, even if it has exited since.
func (p *Probe) execProcess(evt *event.Event, proc *pstypes.PS) {
	if prev := p.find(evt.PID); prev != nil && sameInstance(prev, proc.StartBootTime) {
		proc.Ppid, proc.Parent = prev.Ppid, prev.Parent
	} else {
		p.link(proc)
	}
	if err := p.psnap.AddProcess(proc); err != nil {
		p.report(err)
	}
	evt.PS = proc
}

// forkProcess adds the child created by a successful clone. Until it executes
// something else, the child runs the image of its parent.
func (p *Probe) forkProcess(evt *event.Event, proc *pstypes.PS) {
	if known := p.find(proc.PID); known != nil && known.StartBootTime == proc.StartBootTime {
		// The process was captured by a scan that ran after the fork
		evt.PS = known
		return
	}

	p.link(proc)
	// with CLONE_PARENT, the parent of the child isn't the process that forked
	siblings := evt.Params.GetUint64ByName(params.CloneFlags)&unix.CLONE_PARENT != 0
	if parent := p.find(proc.Ppid); parent != nil && !siblings {
		// A program is free to overwrite its arguments in memory, so the ones
		// recorded on execution are preferred.
		if len(parent.Args) > 0 && parent.Exe == proc.Exe {
			proc.Args, proc.Cmdline = parent.Args, parent.Cmdline
		}
		proc.Envs = parent.Envs
		parent.RLock()
		proc.Mmaps = slices.Clone(parent.Mmaps)
		parent.RUnlock()
	}

	if err := p.psnap.AddProcess(proc); err != nil {
		p.report(err)
	}
	evt.PS = proc
}

// exitProcess removes the process. It reports false for a duplicate report of
// an exit, which happens when the last threads of a process die concurrently.
func (p *Probe) exitProcess(evt *event.Event) bool {
	key := exitKey{pid: evt.PID, start: evt.Params.GetUint64ByName(params.StartBootTime)}
	if key.start != 0 && !p.recentExits.add(key) {
		return false
	}

	proc := p.find(evt.PID)
	if proc == nil || !sameInstance(proc, key.start) {
		// the identifier may already belong to a newer process
		evt.PS = p.newProcess(evt)
		return true
	}

	evt.PS = proc
	if err := p.psnap.RemoveProcess(evt.PID); err != nil {
		p.report(err)
	}

	return true
}

// findProcess returns the state of the process that generated the event. A
// process that is missing, because its creation was lost, is reconstructed from
// what the event tells about it. The next scan completes the rest.
func (p *Probe) findProcess(evt *event.Event) *pstypes.PS {
	start := evt.Params.GetUint64ByName(params.StartBootTime)
	if proc := p.find(evt.PID); proc != nil && sameInstance(proc, start) {
		return p.refreshIdentity(evt, proc)
	}
	if evt.PID == 0 {
		return nil
	}

	processMisses.Add(1)
	p.missed.Store(true)

	proc := p.newProcess(evt)
	p.link(proc)
	p.psnap.Put(proc)

	return proc
}

// refreshIdentity keeps the user and group current. The credentials belong to
// threads, so only those of the main thread stand for the process.
func (p *Probe) refreshIdentity(evt *event.Event, proc *pstypes.PS) *pstypes.PS {
	if evt.Tid != evt.PID {
		return proc
	}
	uid, gid := evt.Params.GetUint32ByName(params.UID), evt.Params.GetUint32ByName(params.GID)
	if proc.UID == uid && proc.GID == gid {
		return proc
	}
	proc = proc.Clone()
	proc.UID, proc.GID = uid, gid
	p.psnap.Put(proc)
	return proc
}

// find returns the process with the given identifier, or nil.
func (p *Probe) find(pid uint32) *pstypes.PS {
	proc, _ := p.psnap.Find(pid)
	return proc
}

// newProcess builds the process state from the parameters common to all events.
func (p *Probe) newProcess(evt *event.Event) *pstypes.PS {
	start := evt.Params.GetUint64ByName(params.StartBootTime)
	return &pstypes.PS{
		PID:           evt.PID,
		Ppid:          evt.Params.GetUint32ByName(params.ProcessParentID),
		Name:          evt.GetParamAsString(params.ProcessName),
		UID:           evt.Params.GetUint32ByName(params.UID),
		GID:           evt.Params.GetUint32ByName(params.GID),
		StartBootTime: start,
		StartTime:     p.clock.Time(start),
		Threads:       make(map[uint32]pstypes.Thread),
	}
}

// link attaches the parent state to the process.
func (p *Probe) link(proc *pstypes.PS) {
	proc.Parent = nil
	if proc.Ppid == 0 || proc.Ppid == proc.PID {
		return
	}
	parent := p.find(proc.Ppid)
	if parent == nil {
		return
	}
	// a parent can't be younger than its child, unless the identifier was reused
	if proc.StartBootTime != 0 && parent.StartBootTime > proc.StartBootTime {
		return
	}
	proc.Parent = parent

	ancestor := proc
	for i := 0; i < maxAncestors && ancestor != nil; i++ {
		ancestor = ancestor.Parent
	}
	if ancestor != nil {
		ancestor.Parent = nil
	}
}

// sameInstance reports whether the state belongs to the process instance with
// the given start time. A zero start time on either side matches anything.
func sameInstance(proc *pstypes.PS, startBootTime uint64) bool {
	return startBootTime == 0 || proc.StartBootTime == 0 || proc.StartBootTime == startBootTime
}

// addMmap records a file backed mapping on the process state. Anonymous
// mappings are frequent (heap, stacks, JIT) and unmapping isn't observed, so
// only the useful set of shared objects and mapped files is retained.
func addMmap(evt *event.Event) {
	if evt.PS == nil ||
		evt.Params.GetUint64ByName(params.MmapFlags)&unix.MAP_ANONYMOUS != 0 ||
		!evt.Params.Contains(params.FD) || evt.Params.GetInt64ByName(params.FD) < 0 {
		return
	}
	mmap := pstypes.Mmap{
		BaseAddress: va.Address(evt.Params.GetUint64ByName(params.MemBaseAddress)),
		Size:        evt.Params.GetUint64ByName(params.MemRegionSize),
		Protection:  evt.Params.GetUint32ByName(params.MemProtect),
		Type:        "file",
		File:        evt.GetParamAsString(params.FilePath),
	}
	evt.PS.PutMmap(mmap, maxMmaps)
}

// setExecveParams completes the executable path and command line parameters
// from the process state.
func setExecveParams(evt *event.Event) {
	if evt.PS == nil || evt.Params.Contains(params.Exe) {
		return
	}
	evt.SetParam(params.Exe, params.Str(evt.PS.Exe))
	evt.SetParam(params.Cmdline, params.Str(evt.PS.Cmdline))
}

// exitKey identifies a process instance.
type exitKey struct {
	pid   uint32
	start uint64
}

// exitSet remembers the most recent process exits.
type exitSet struct {
	seen map[exitKey]struct{}
	ring []exitKey
	next int
}

// add inserts the key and reports whether it wasn't already present.
func (s *exitSet) add(k exitKey) bool {
	if s.seen == nil {
		s.seen = make(map[exitKey]struct{}, maxRecentExits)
		s.ring = make([]exitKey, 0, maxRecentExits)
	}
	if _, ok := s.seen[k]; ok {
		return false
	}
	if len(s.ring) < maxRecentExits {
		s.ring = append(s.ring, k)
	} else {
		delete(s.seen, s.ring[s.next])
		s.ring[s.next] = k
		s.next = (s.next + 1) % maxRecentExits
	}
	s.seen[k] = struct{}{}
	return true
}

// has reports whether the key is present.
func (s *exitSet) has(k exitKey) bool {
	_, ok := s.seen[k]
	return ok
}

// GetPipeline returns the pipeline, so the application can supervise it.
func (p *Probe) GetPipeline() *pipeline.Pipeline { return p.pipeline }

// New builds the new probe. The probe registers its watchdogs with the given
// supervisor on Start. The supervisor is optional.
func New(ctx context.Context, psnap ps.Snapshotter, config *config.Config, sup *health.Supervisor) (*Probe, error) {
	if psnap == nil {
		return nil, errors.New("probe: process snapshotter is required")
	}
	if config == nil {
		return nil, errors.New("probe: configuration is required")
	}

	ctx, cancel := context.WithCancel(ctx)

	clock := ebpf.NewClock()
	p := &Probe{
		ctx:        ctx,
		cancelFunc: cancel,
		config:     config,
		psnap:      psnap,
		clock:      clock,
		mapper:     ps.NewMapper(clock),
		errs:       make(chan error, 1000),
	}
	p.supervisor = sup
	p.processKiller = NewProcessKiller(NewProcessKillerOS())
	p.events = &ebpf.RingBuffer{
		Name: probes.EventsRingBuffer,
		RingBufferOptions: ebpf.RingBufferOptions{
			RecordHandler:     p.ProcessEvent,
			ErrChan:           p.errs,
			SkipReaderStartup: true,
		},
	}
	p.manager = &ebpf.Manager{Probes: probes.All(), RingBuffers: []*ebpf.RingBuffer{p.events}}

	c := pipeline.DefaultConfig(1)
	c.Lag = pipelineLag
	c.Slack = pipelineSlack
	c.Sink = p
	c.Health = []health.Option{health.WithPressure(health.PressureConfig{Counters: p.consumerLoad})}
	c.OnPanic = p.onSinkPanic
	var err error
	p.pipeline, err = pipeline.New(c)
	if err != nil {
		p.cancelFunc()
		return nil, err
	}
	p.pipeline.ExpvarPublish()

	return p, nil
}
