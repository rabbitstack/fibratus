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
	log "github.com/sirupsen/logrus"
)

const (
	// ebpfSource identifies the ring buffer as the pipeline's only source.
	ebpfSource = pipeline.SourceID(0)

	// pipelineLag is the longest a record is assumed to take from being
	// reserved in the ring buffer to being published. The programs wake the
	// reader every 5 ms at most, and it polls the ring buffer in the meantime.
	pipelineLag = 20 * time.Millisecond
	// pipelineSlack absorbs the skew between records reserved concurrently on
	// different CPUs.
	pipelineSlack = time.Millisecond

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
	stateDrops      = expvar.NewInt("ebpf.process.drops")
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

	// missed is set when an event refers to a process absent from the state
	missed atomic.Bool
	// repair is the scan waiting to be merged into the state by the sink
	repair atomic.Pointer[ps.Scan]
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
	return p.manager.UpdateActivatedProbes(probes.Selectors(p.enabledTypes()...))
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

// enabledTypes returns the event types the kernel programs have to emit, apart
// from what the process state needs.
func (p *Probe) enabledTypes() []uint16 {
	cfg := &p.config.EventSource
	var types []uint16
	for _, t := range event.AllTypes() {
		var disabled bool
		switch t {
		case event.Openat, event.Unlink, event.Rename, event.Mkdir, event.Rmdir,
			event.Symlink, event.Mount, event.Dup:
			disabled = !cfg.EnableFileIOEvents
		case event.Connect, event.Accept:
			disabled = !cfg.EnableNetEvents
		case event.Mmap, event.MemfdCreate, event.ProcessVMRead, event.ProcessVMWrite:
			disabled = !cfg.EnableMemEvents
		}
		if !disabled && !t.OnlyState() && !p.isDropped(t) {
			types = append(types, uint16(t))
		}
	}
	return types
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
	excluded, err := probes.ExcludedFunctions()
	if err != nil {
		return err
	}
	if len(excluded) > 0 {
		log.Warnf("kernel %s lacks the hooks of the eBPF functions %v", kernel.Host(), excluded)
	}
	err = p.manager.Init(bytes.NewReader(bytecode.Probe), ebpf.Options{
		ActivatedProbes:   probes.Selectors(p.enabledTypes()...),
		ExcludedFunctions: excluded,
		Constants:         map[string]any{probes.ReportSensor: !event.DropCurrentProc},
		MapSpecEditors:    editors,
	})
	if err != nil {
		return err
	}
	log.Infof("loaded eBPF programs on kernel %s", kernel.Host())
	if err := p.manager.RunProgram(probes.IdentifySensor); err != nil {
		return err
	}

	// The programs are attached before the running processes are captured. Records
	// gather in the ring buffer in the meantime, so nothing is lost in between.
	if err := p.manager.Start(); err != nil {
		return err
	}
	scan, err := p.scan()
	if err != nil {
		return fmt.Errorf("capturing process state: %w", err)
	}
	p.psnap.Merge(scan)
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
// clock current. It returns the number of lost records that the process state
// depends on.
func (p *Probe) sample() uint64 {
	p.clock.Sync()
	stats, err := p.manager.Stats()
	if err != nil {
		return 0
	}
	ringbufDrops.Set(int64(stats.RingbufFull))
	arenaDrops.Set(int64(stats.ArenaBusy))
	stateDrops.Set(int64(stats.StateLost))
	return stats.StateLost
}

// scan captures the state of the running processes. It is safe to call while
// events are being processed.
func (p *Probe) scan() (*ps.Scan, error) {
	scan := ps.NewScan(p.mapper)
	scan.Start = p.clock.Now()
	if err := p.manager.RunIterator(probes.TaskIterator, scan.Add); err != nil {
		return nil, err
	}
	scan.End = p.clock.Now()
	return scan, nil
}

// resync scans the running processes to repair the state after events were
// lost. The result is merged by the sink, which owns the state.
func (p *Probe) resync() {
	scan, err := p.scan()
	if err != nil {
		p.report(fmt.Errorf("resynchronizing process state: %w", err))
		return
	}
	p.repair.Store(scan)
}

// ProcessEvent is the entry point for every record delivered by the eBPF
// source. The record is either decoded and committed to the pipeline or
// discarded. It is not retained. It must not be called concurrently.
func (p *Probe) ProcessEvent(rec *ebpf.EventRecord) error {
	t := event.Type(rec.Header.Type)
	if !t.IsKnown() {
		eventsUnknown.Add(1)
		return nil
	}
	if !t.OnlyState() && !isLifecycleType(t) && p.isDropped(t) {
		eventsExcluded.Add(1)
		return nil
	}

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
	err := evt.Parse(rec, p.clock)
	if err != nil || rec.Header.Image == 0 {
		return err
	}
	evt.PS, err = p.mapper.Proc(rec)
	return err
}

// Handle implements pipeline.Sink. It updates the process state and routes the
// event to the handlers and consumers.
func (p *Probe) Handle(evt *event.Event) {
	// The scan reflects the state at the time it finished, so it is merged once
	// all earlier events have been handled.
	if scan := p.repair.Load(); scan != nil && evt.Time().After(p.clock.Time(scan.End)) {
		p.repair.Store(nil)
		added, updated, removed := p.psnap.Merge(scan)
		stateResyncs.Add(1)
		log.Infof("process state resynchronized: added=%d updated=%d removed=%d", added, updated, removed)
	}

	if evt.IsState() {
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
	proc := p.findProcess(evt)
	switch evt.Type {
	case event.ExitThread:
		p.psnap.RemoveThread(proc, evt.Tid)
	case event.Chdir:
		p.psnap.SetCwd(proc, evt.GetParamAsString(params.FilePath), p.clock.BootTime(evt.Time()))
	}
}

// handleEvent applies the event to the process state and attaches the state to
// the event. It reports false if the event must be discarded.
func (p *Probe) handleEvent(evt *event.Event) bool {
	switch {
	case evt.Type == event.Execve && evt.PS != nil:
		p.psnap.Exec(evt.PS)
	case evt.Type == event.Clone && evt.PS != nil:
		p.psnap.Fork(evt.PS)
	case evt.Type == event.Exit:
		proc, ok := p.psnap.Exit(evt.PID, evt.Params.GetUint64ByName(params.StartBootTime))
		if !ok {
			return false
		}
		if proc == nil {
			proc = p.mapper.PartialProc(evt)
		}
		evt.PS = proc
	default:
		evt.PS = p.findProcess(evt)
		switch {
		case evt.IsCreateThread():
			p.psnap.AddThread(evt.PS, evt.Tid)
		case evt.IsMapFile():
			evt.PS = p.psnap.AddMmap(evt.PS, p.mapper.Mmap(evt))
		}
	}
	setExecveParams(evt)
	return true
}

// findProcess returns the state of the process that generated the event. A
// process that is missing, because its creation was lost, is reconstructed from
// what the event tells about it. The next scan completes the rest.
func (p *Probe) findProcess(evt *event.Event) *pstypes.PS {
	proc, ok := p.psnap.FindInstance(evt.PID, evt.Params.GetUint64ByName(params.StartBootTime))
	if !ok {
		processMisses.Add(1)
		p.missed.Store(true)
		proc = p.mapper.PartialProc(evt)
		p.psnap.Put(proc)
		return proc
	}
	// the credentials belong to threads, and the main one stands for the process
	if evt.Tid != evt.PID {
		return proc
	}
	return p.psnap.SetUser(proc, evt.Params.GetUint32ByName(params.UID), evt.Params.GetUint32ByName(params.GID))
}

// setExecveParams completes the executable path and command line parameters
// from the process state. Executions carry their own, which differ from the ones
// of the process if they fail.
func setExecveParams(evt *event.Event) {
	if evt.Type == event.Execve {
		return
	}
	evt.SetParam(params.Exe, params.Str(evt.PS.Exe))
	evt.SetParam(params.Cmdline, params.Str(evt.PS.Cmdline))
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
