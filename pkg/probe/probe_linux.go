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
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/pipeline"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/rules"
	sysebpf "github.com/rabbitstack/fibratus/pkg/sys/ebpf"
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

	// maxPendingRecords bounds the records held back while the state of the
	// running processes is being captured.
	maxPendingRecords = 1 << 16

	// maxRecentExits is the number of process exits remembered to discard
	// duplicate reports.
	maxRecentExits = 1024
	// maxMmaps bounds the file mappings retained per process.
	maxMmaps = 4096
	// maxAncestors bounds the length of the parent chain a process retains.
	// Without a bound, a program that keeps forking and exiting would pin the
	// state of every one of its predecessors.
	maxAncestors = 64
	// maxCmdlineSize bounds the bytes read from /proc/<pid>/cmdline.
	maxCmdlineSize = 32 * 1024

	// statsInterval is how often kernel counters and clock offsets are sampled.
	statsInterval = time.Second

	procRoot = "/proc"

	// nsPerClockTick converts the USER_HZ ticks of /proc/<pid>/stat, which is
	// always 100 on x86-64.
	nsPerClockTick = uint64(time.Second / 100)
)

// Probe statistics exposed through the expvar endpoint.
var (
	eventsProcessed = expvar.NewInt("ebpf.events.processed")
	eventsExcluded  = expvar.NewInt("ebpf.events.excluded")
	eventsUnknown   = expvar.NewInt("ebpf.events.unknown")
	parseErrors     = expvar.NewInt("ebpf.events.parse.errors")
	pendingQueued   = expvar.NewInt("ebpf.startup.pending.queued")
	pendingOverflow = expvar.NewInt("ebpf.startup.pending.overflows")
	replayApplied   = expvar.NewInt("ebpf.startup.replay.applied")
	snapshotUpserts = expvar.NewInt("ebpf.startup.snapshot.upserts")
	lateSnapshots   = expvar.NewInt("ebpf.startup.snapshot.late")
	enrichmentMiss  = expvar.NewInt("ebpf.enrichment.miss")
	ringbufDrops    = expvar.NewInt("ebpf.ringbuf.drops")
	approverDrops   = expvar.NewInt("ebpf.approver.drops")
)

// Probe is the Linux event producer. It consumes the records emitted by the
// eBPF programs, turns them into events, maintains the process state and routes
// the events to handlers and consumers.
//
// Two goroutines are involved in processing. The source goroutine reads the
// ring buffer and calls ProcessEvent, which decodes records and gathers the
// information that has to be read while the process is likely still alive.
// Events then flow through the pipeline into Handle, which is never called
// concurrently and owns the process state.
type Probe struct {
	PlatformProbe

	psnap    ps.Snapshotter
	manager  *ebpf.Manager
	decoder  *event.ParamDecoder
	pipeline *pipeline.Pipeline

	// filterPlan is the in-kernel prefilter of the CLI filter, and rulesPlan
	// the one of the applied rule set. The kernel admits the union of both.
	filterPlan *rules.ApproverPlan
	rulesPlan  *rules.ApproverPlan
	// enabled are the event types the kernel programs were started with
	enabled []event.Type
	// passTypes marks the event types that pass when the rule engine runs.
	// It is nil in the forward mode.
	passTypes atomic.Pointer[[event.MaxEvent]bool]

	wg         sync.WaitGroup
	sourceWG   sync.WaitGroup
	ctx        context.Context
	cancelFunc context.CancelFunc
	started    atomic.Bool
	closeOnce  sync.Once
	closeErr   error

	errs chan error

	// procRoot is the procfs mount point
	procRoot string

	// The startup state below is owned by the source goroutine. Close touches
	// it only after that goroutine has finished.
	baselined  bool
	pending    []pendingRecord
	maxPending int
	snapshots  []uint32 // identifiers of the captured processes

	// recentExits is owned by the pipeline sink
	recentExits exitSet
}

// pendingRecord is a record waiting for the state capture to complete, along
// with the process information gathered when it was received.
type pendingRecord struct {
	rec  sysebpf.EventRecord
	hint *pstypes.PS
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

// SetApproverPlan sets the in-kernel prefilter of the CLI filter. The plan
// must admit a superset of the events the filter matches.
func (p *Probe) SetApproverPlan(plan *rules.ApproverPlan) { p.filterPlan = plan }

// ApplyRuleSet recomputes the enabled event types and the in-kernel prefilter
// from the rule set. The kernel programs are attached once, so the rule set
// applied after the probe starts can't enable the event types they lack, and
// the rules that need them are warned about.
func (p *Probe) ApplyRuleSet(rs *rules.RuleSet) error {
	p.rulesPlan = rs.ApproverPlan()
	pass := new([event.MaxEvent]bool)
	for _, t := range event.AllTypes() {
		pass[t] = rs.ContainsEventType(t) || isLifecycleType(t)
	}
	p.passTypes.Store(pass)
	p.rs.Store(rs)

	if !p.started.Load() {
		return nil
	}
	var missing []event.Type
	for _, t := range rs.GetEventTypes() {
		if !slices.Contains(p.enabled, t) {
			missing = append(missing, t)
		}
	}
	if len(missing) > 0 {
		log.Warnf("the rules use the event types the event source wasn't "+
			"started with: %v. Restart Fibratus to capture them", missing)
	}
	return p.manager.SetApprovers(p.approverPlan())
}

// approverPlan returns the in-kernel prefilter. It is nil, which admits every
// event, if neither the CLI filter nor the rule set narrows down the events.
func (p *Probe) approverPlan() *rules.ApproverPlan {
	switch {
	case p.filterPlan == nil && p.rulesPlan == nil:
		return nil
	case p.filterPlan == nil:
		return p.rulesPlan
	case p.rulesPlan == nil:
		return p.filterPlan
	}
	return rules.Union(p.filterPlan, p.rulesPlan)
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

// Start loads the instrumentation, captures the state of the running processes
// and starts delivering events. On failure the probe is closed.
func (p *Probe) Start() error {
	if !p.started.CompareAndSwap(false, true) {
		return errors.New("probe: already started")
	}

	p.enabled = p.enabledTypes()
	if err := p.manager.Start(p.enabled); err != nil {
		return errors.Join(err, p.Close())
	}
	if plan := p.approverPlan(); plan != nil {
		if err := p.manager.SetApprovers(plan); err != nil {
			log.Warnf("unable to install approvers, events are filtered in userspace only: %v", err)
		}
	}

	p.startPipeline()

	p.sourceWG.Add(1)
	go func() {
		defer p.sourceWG.Done()
		defer func() {
			if r := recover(); r != nil {
				log.Fatalf("panic in eBPF processing goroutine: %v\n%s", r, debug.Stack())
			}
		}()
		log.Info("starting eBPF probe")
		p.manager.Process()
	}()

	if err := p.manager.Open(); err != nil {
		return errors.Join(err, p.Close())
	}
	if err := p.manager.CaptureState(); err != nil {
		return errors.Join(fmt.Errorf("capturing process state: %w", err), p.Close())
	}

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		t := time.NewTicker(statsInterval)
		defer t.Stop()
		for {
			select {
			case <-p.ctx.Done():
				return
			case <-t.C:
				p.sample()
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
		err := p.manager.Close()
		p.sourceWG.Wait()
		p.finishBaseline()
		p.sample()

		p.pipeline.Close()

		p.cancelFunc()
		p.wg.Wait()

		p.closeErr = errors.Join(err, p.manager.Stop())
	})
	return p.closeErr
}

// sample mirrors the cumulative kernel counters into expvars and keeps the
// clock offsets current.
func (p *Probe) sample() {
	p.decoder.SyncClocks()
	if stats, err := p.manager.Stats(); err == nil {
		ringbufDrops.Set(int64(stats.RingbufDrops))
		approverDrops.Set(int64(stats.ApproverRejects))
	}
}

// ProcessEvent is the entry point for every record delivered by the eBPF
// source. Depending on its type, the record feeds the process state, is held
// back until the state capture completes, is committed to the pipeline or is
// discarded. The record is not retained. It must not be called concurrently.
func (p *Probe) ProcessEvent(rec *sysebpf.EventRecord) error {
	var hint *pstypes.PS

	switch rec.Type {
	case sysebpf.RecordSnapshot:
		p.processSnapshot(rec)
		return nil
	case sysebpf.RecordStateCaptured:
		p.finishBaseline()
		return nil
	case sysebpf.RecordThreadExit:
	default:
		if rec.Type >= uint32(event.MaxEvent) {
			eventsUnknown.Add(1)
			return nil
		}
		t := event.Type(rec.Type)
		if !isLifecycleType(t) {
			// Reading procfs and shipping events to outputs generates events
			// of our own, which would feed back into the probe
			if event.DropCurrentProc && rec.ProcessID() == uint32(os.Getpid()) {
				eventsExcluded.Add(1)
				return nil
			}
			if p.isDropped(t) {
				eventsExcluded.Add(1)
				return nil
			}
		}
		// The new image is read right away because short-lived processes
		// don't linger. A failed execve leaves the old image in place.
		if t == event.Execve && rec.Retval >= 0 {
			info, err := p.readProc(rec.ProcessID(), rec.StartBootTime)
			if err != nil {
				enrichmentMiss.Add(1)
			} else {
				hint = info
			}
		}
	}

	if !p.baselined {
		if len(p.pending) < p.maxPending {
			p.pending = append(p.pending, pendingRecord{rec: *rec, hint: hint})
			pendingQueued.Add(1)
			return nil
		}
		// Going live early only costs enrichment for processes that are yet to
		// be captured, whereas dropping records would corrupt the state
		pendingOverflow.Add(1)
		log.Warn("too many events while capturing process state, going live early")
		p.finishBaseline()
	}

	return p.publish(rec, hint)
}

// publish turns the record into an event and commits it to the pipeline.
func (p *Probe) publish(rec *sysebpf.EventRecord, hint *pstypes.PS) error {
	evt := p.pipeline.Acquire(ebpfSource)
	if evt == nil {
		return pipeline.ErrClosed
	}
	if rec.Type == sysebpf.RecordThreadExit {
		// an event of unknown type carries state changes only
		evt.PID, evt.Tid = rec.ProcessID(), rec.TID
		evt.Timestamp = p.decoder.Timestamp(rec.TimestampNs)
	} else if err := evt.Parse(rec, p.decoder); err != nil {
		p.pipeline.Release(ebpfSource, evt)
		parseErrors.Add(1)
		return err
	}
	// the sink completes the process state from the hint
	evt.PS = hint
	p.pipeline.Publish(ebpfSource, evt)
	return nil
}

// processSnapshot adds a process that was already running to the state.
func (p *Probe) processSnapshot(rec *sysebpf.EventRecord) {
	pid := rec.ProcessID()
	if p.baselined {
		lateSnapshots.Add(1)
		// live events are authoritative from now on
		if _, ok := p.psnap.Find(pid); ok {
			return
		}
	}

	proc, err := p.readProc(pid, rec.StartBootTime)
	if err != nil {
		enrichmentMiss.Add(1)
		proc = &pstypes.PS{}
	}
	proc.PID = pid
	proc.Ppid = rec.PPID
	proc.Name = rec.Comm()
	proc.UID = rec.UID
	proc.GID = rec.GID
	proc.StartBootTime = rec.StartBootTime
	proc.StartTime = p.decoder.StartTime(rec.StartBootTime)
	proc.Threads = make(map[uint32]pstypes.Thread)

	if p.baselined {
		p.link(proc)
	}
	p.psnap.Put(proc)
	snapshotUpserts.Add(1)
	if !p.baselined {
		p.snapshots = append(p.snapshots, pid)
	}
}

// finishBaseline connects the captured processes to their parents and releases
// the records held back during the capture, preserving their order.
func (p *Probe) finishBaseline() {
	if p.baselined {
		return
	}
	p.baselined = true

	// parents may be captured after their children, so link in a second pass
	for _, pid := range p.snapshots {
		if proc := p.find(pid); proc != nil {
			p.link(proc)
		}
	}
	p.snapshots = nil

	pending := p.pending
	p.pending = nil
	for i := range pending {
		if err := p.publish(&pending[i].rec, pending[i].hint); err != nil {
			select {
			case p.errs <- err:
			default:
			}
			continue
		}
		replayApplied.Add(1)
	}

	log.Infof("process state captured: processes=%d replayed=%d", p.psnap.Size(), len(pending))
}

// Handle implements pipeline.Sink. It updates the process state and routes the
// event to the handlers and consumers.
func (p *Probe) Handle(evt *event.Event) {
	if evt.Type == event.Unknown {
		if err := p.psnap.RemoveThread(evt.PID, evt.Tid); err != nil {
			p.report(err)
		}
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

// handleEvent applies the event to the process state and attaches the state to
// the event. It reports false if the event must be discarded.
func (p *Probe) handleEvent(evt *event.Event) bool {
	hint := evt.PS
	evt.PS = nil

	ok := true
	succeeded := evt.Params.GetInt64ByName(params.Retval) >= 0

	switch {
	case evt.Type == event.Execve && succeeded:
		p.execProcess(evt, hint)
	case evt.Type == event.Clone && succeeded && evt.IsCreateProcess():
		p.forkProcess(evt)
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
// memory mappings don't survive the new image.
func (p *Probe) execProcess(evt *event.Event, hint *pstypes.PS) {
	proc := p.newProcess(evt)
	prev := p.find(evt.PID)
	if prev != nil && prev.StartBootTime != proc.StartBootTime {
		prev = nil
	}

	filename := evt.GetParamAsString(params.Exe)
	if hint != nil {
		proc.Exe, proc.Args, proc.Cwd = hint.Exe, hint.Args, hint.Cwd
	}
	if proc.Cwd == "" && prev != nil {
		proc.Cwd = prev.Cwd
	}
	if proc.Exe == "" {
		proc.Exe = filename
		if !filepath.IsAbs(filename) && proc.Cwd != "" {
			proc.Exe = filepath.Join(proc.Cwd, filename)
		}
	}
	if len(proc.Args) == 0 && filename != "" {
		proc.Args = []string{filename}
	}
	proc.Cmdline = strings.Join(proc.Args, " ")

	p.link(proc)
	if err := p.psnap.AddProcess(proc); err != nil {
		p.report(err)
	}

	evt.PS = proc
	evt.SetParam(params.Exe, params.Str(proc.Exe))
	evt.SetParam(params.Cmdline, params.Str(proc.Cmdline))
}

// forkProcess adds the child created by a successful clone. Until it executes
// something else, the child runs the image of its parent.
func (p *Probe) forkProcess(evt *event.Event) {
	proc := p.newProcess(evt)

	parent := p.find(proc.Ppid)
	if parent != nil {
		proc.Exe, proc.Cmdline, proc.Cwd = parent.Exe, parent.Cmdline, parent.Cwd
		proc.Args = slices.Clone(parent.Args)
		proc.Envs = parent.Envs
		parent.RLock()
		proc.Mmaps = slices.Clone(parent.Mmaps)
		parent.RUnlock()
	} else if info, err := p.readProc(proc.PID, proc.StartBootTime); err == nil {
		proc.Exe, proc.Args, proc.Cwd = info.Exe, info.Args, info.Cwd
		proc.Cmdline = strings.Join(proc.Args, " ")
	} else {
		enrichmentMiss.Add(1)
	}

	p.link(proc)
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
// process that is missing, because its creation was never observed, is
// reconstructed from procfs and the event.
func (p *Probe) findProcess(evt *event.Event) *pstypes.PS {
	start := evt.Params.GetUint64ByName(params.StartBootTime)
	if proc := p.find(evt.PID); proc != nil && sameInstance(proc, start) {
		return proc
	}
	if evt.PID == 0 {
		return nil
	}

	proc := p.newProcess(evt)
	if info, err := p.readProc(evt.PID, start); err == nil {
		proc.Exe, proc.Args, proc.Cwd = info.Exe, info.Args, info.Cwd
		proc.Cmdline = strings.Join(proc.Args, " ")
	} else {
		enrichmentMiss.Add(1)
	}
	p.link(proc)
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
		StartTime:     p.decoder.StartTime(start),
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

// readProc reads the executable, arguments and working directory of a process
// from procfs. A non-zero start time guards against the identifier having been
// reused by the time of the read.
func (p *Probe) readProc(pid uint32, startBootTime uint64) (*pstypes.PS, error) {
	dir := filepath.Join(p.procRoot, strconv.FormatUint(uint64(pid), 10))

	exe, err := os.Readlink(filepath.Join(dir, "exe"))
	if err != nil {
		return nil, err
	}
	args, err := readCmdline(filepath.Join(dir, "cmdline"))
	if err != nil {
		return nil, err
	}
	// the working directory is a nicety
	cwd, _ := os.Readlink(filepath.Join(dir, "cwd"))

	// checked last, so that it vouches for everything read before
	if startBootTime != 0 {
		ticks, err := readStartTicks(filepath.Join(dir, "stat"))
		if err != nil {
			return nil, err
		}
		want := startBootTime / nsPerClockTick
		if ticks+1 < want || ticks > want+1 {
			return nil, fmt.Errorf("process %d was replaced", pid)
		}
	}

	return &pstypes.PS{PID: pid, Exe: exe, Args: args, Cmdline: strings.Join(args, " "), Cwd: cwd}, nil
}

// readCmdline reads the NUL separated arguments of a process.
func readCmdline(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxCmdlineSize))
	if err != nil {
		return nil, err
	}
	b = bytes.TrimRight(b, "\x00")
	if len(b) == 0 {
		return nil, nil
	}
	return strings.Split(string(b), "\x00"), nil
}

// readStartTicks returns the start time field of /proc/<pid>/stat.
func readStartTicks(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	// the command name may contain spaces and parentheses, so fields are
	// counted from the last parenthesis, which closes it
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, fmt.Errorf("malformed %s", path)
	}
	fields := strings.Fields(string(b[i+1:]))
	const startTime = 22 - 3 // field 22, and the first one here is field 3
	if len(fields) <= startTime {
		return 0, fmt.Errorf("truncated %s", path)
	}
	return strconv.ParseUint(fields[startTime], 10, 64)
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

	p := &Probe{
		ctx:        ctx,
		cancelFunc: cancel,
		config:     config,
		psnap:      psnap,
		decoder:    event.NewParamDecoder(),
		errs:       make(chan error, 1000),
		procRoot:   procRoot,
		maxPending: maxPendingRecords,
	}
	p.supervisor = sup
	p.processKiller = NewProcessKiller(NewProcessKillerOS())
	p.manager = ebpf.NewManager(ebpf.RingBufferOptions{
		ErrChan:       p.errs,
		RecordHandler: p.ProcessEvent,
	})

	c := pipeline.DefaultConfig(1)
	c.Lag = pipelineLag
	c.Slack = pipelineSlack
	c.Sink = p
	c.Health = []health.Option{health.WithPressure(health.PressureConfig{Counters: p.consumerLoad})}
	c.OnPanic = func(evt *event.Event, v any) {
		log.Errorf("panic while handling event %s: %v\n%s", evt.Type, v, debug.Stack())
	}
	var err error
	p.pipeline, err = pipeline.New(c)
	if err != nil {
		p.cancelFunc()
		return nil, err
	}

	return p, nil
}
