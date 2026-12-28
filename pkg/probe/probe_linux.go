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
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/approver"
	"github.com/rabbitstack/fibratus/internal/ebpf/bytecode"
	"github.com/rabbitstack/fibratus/internal/ebpf/kernel"
	"github.com/rabbitstack/fibratus/internal/ebpf/probes"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/pipeline"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/rules"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/cpu"
	"golang.org/x/sys/unix"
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

	// statsInterval is how often the monitor samples the counters of the programs.
	statsInterval = time.Second
	// resyncInterval is the shortest time between two scans of the running
	// processes that repair the state after records were lost.
	resyncInterval = 30 * time.Second
	// mmapScanTimeout bounds the search for memory mappings. A process whose main thread
	// has exited is searched once per thread, each of which can have thousands of them.
	mmapScanTimeout = 3 * time.Second
)

// Probe is the Linux event producer. It consumes the records emitted by the
// eBPF programs, turns them into events, maintains the process state and routes
// the events to handlers and consumers. Its life cycle is:
//
//	Init   loads the programs into the kernel
//	Start  attaches the programs, captures the running processes, and starts the
//	       event stream
//	Close  detaches the programs and delivers what is still in flight
//
// The rule set can be applied at any time. Until then, the configuration determines
// which events are delivered.
//
// Two goroutines are involved in processing. The one of the event stream calls
// ProcessEvent, which decodes the records. Events then flow through the pipeline
// into Handle, which is never called concurrently and owns the process state.
type Probe struct {
	PlatformProbe

	psnap    ps.Snapshotter
	manager  *ebpf.Manager
	stream   *eventStream
	clock    *ebpf.Clock
	mapper   *ps.Mapper
	pipeline *pipeline.Pipeline

	// The source reads the fields above for every event, and the sink writes the ones
	// below. Without the padding they share a cache line.
	_     cpu.CacheLinePad
	stats Stats

	// enabledEventTypes marks the event types that are delivered to the handlers and
	// consumers.
	enabledEventTypes atomic.Pointer[[event.MaxEvent]bool]

	// filter is the one given on the command line, if any
	filter filter.Filter
	// enableMu makes sure that the last rule set wins if several are applied
	enableMu sync.Mutex
	// approvers are the ones in effect. There are none without a rule set.
	approvers atomic.Pointer[rules.Approvers]
	// dnsCgroup is the control group whose DNS lookups are observed. It is empty if
	// there are no DNS events.
	dnsCgroup string
	// tracksMmaps tells that the process state is meant to include the memory mappings, and
	// scannedMmaps that the last scan did.
	tracksMmaps, scannedMmaps atomic.Bool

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
	// resyncInterval is the constant of the same name, except in the tests
	resyncInterval time.Duration

	// The monitor compares the runs of the self-test with the ones it has seen before.
	selfTests   uint64
	hooksSilent bool
}

// Init loads the programs into the kernel. They don't observe anything until the
// probe is started.
func (p *Probe) Init() error {
	if err := verifyEnvironment(); err != nil {
		return err
	}
	if err := kernel.CheckRequirements(); err != nil {
		return err
	}
	if err := kernel.IdentifySensor(); err != nil {
		return err
	}
	if p.config.EventSource.EnableDNSEvents {
		p.dnsCgroup = findCgroup()
	}
	opts, err := probes.Options(p.dnsCgroup)
	if err != nil {
		return err
	}
	if err := p.manager.Init(bytes.NewReader(bytecode.Probe), opts); err != nil {
		return err
	}
	log.Infof("loaded eBPF programs on kernel %s", kernel.Host())

	if event.DropCurrentProc {
		// Shipping an event to an output involves syscalls, which would cause further events.
		err = probes.FilterPID(p.manager, kernel.SensorPID())
	}
	if err == nil {
		err = p.enableEvents()
	}
	if err != nil {
		return errors.Join(err, p.manager.Close())
	}
	return nil
}

// verifyEnvironment makes sure that the sensor may load the programs at all. Otherwise,
// the errors of the kernel look as if it lacked the features.
func verifyEnvironment() error {
	var errs []error
	if kernel.InUserNamespace() {
		errs = append(errs, errors.New("the sensor doesn't run in the initial user namespace"))
	}
	missing := missingCapabilities(1<<unix.CAP_BPF | 1<<unix.CAP_PERFMON)
	if missing != "" && missingCapabilities(1<<unix.CAP_SYS_ADMIN) != "" {
		errs = append(errs, fmt.Errorf("the sensor lacks the capabilities %s", missing))
	}
	lockdown, _ := os.ReadFile("/sys/kernel/security/lockdown")
	if bytes.Contains(lockdown, []byte("[confidentiality]")) {
		errs = append(errs, errors.New("the kernel lockdown keeps programs from reading the memory of the kernel"))
	}
	if len(errs) > 0 {
		return fmt.Errorf("eBPF programs can't be loaded: %w", errors.Join(errs...))
	}
	return nil
}

// missingCapabilities returns the names of the capabilities in the set that the sensor
// doesn't have. It is empty if there are none.
func missingCapabilities(required uint64) string {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var sets [2]unix.CapUserData
	if err := unix.Capget(&hdr, &sets[0]); err != nil {
		log.Warnf("unable to determine the capabilities of the sensor: %v", err)
		return ""
	}
	effective := uint64(sets[1].Effective)<<32 | uint64(sets[0].Effective)
	return params.Capabilities.String(required &^ effective)
}

// findCgroup returns the control group the programs that see packets attach to, or an
// empty path if there is none. The sensor works without it, but it can't observe lookups.
func findCgroup() string {
	if missing := missingCapabilities(1 << unix.CAP_NET_ADMIN); missing != "" {
		log.Warnf("DNS lookups aren't reported: the sensor lacks %s", missing)
		return ""
	}
	cgroup, err := kernel.TopCgroup()
	if err != nil {
		log.Warnf("DNS lookups aren't reported: %v", err)
		return ""
	}
	if !cgroup.IsRoot {
		log.Warnf("DNS lookups are only reported for the processes in the control group %s", cgroup.Path)
	}
	return cgroup.Path
}

// SetFilter keeps the events that the filter doesn't match from the consumers and from the
// handlers that are added afterwards. It must be called before the probe is started.
func (p *Probe) SetFilter(f filter.Filter) error {
	p.filter = f
	p.AddEventHandler(filter.NewEvalEventHandler(f))
	if err := p.enableEvents(); !errors.Is(err, ebpf.ErrNotInitialized) {
		return err
	}
	return nil
}

// ApplyRuleSet narrows the events down to the ones the rules can match. If the probe
// is running, the programs that the rules start or stop to need are attached and
// detached. Otherwise, the rule set takes effect when the probe starts. If it can't be
// applied, the previous one stays in place.
func (p *Probe) ApplyRuleSet(rs *rules.RuleSet) error {
	prev := p.rs.Swap(rs)
	if err := p.enableEvents(); err != nil && !errors.Is(err, ebpf.ErrNotInitialized) {
		p.rs.Store(prev)
		return errors.Join(err, p.enableEvents())
	}
	if missing := missingCapabilities(1 << unix.CAP_KILL); missing != "" && killsProcesses(rs) {
		log.Warnf("rules can't kill the processes of other users: the sensor lacks %s", missing)
	}
	return nil
}

// killsProcesses reports whether any of the rules has the kill action.
func killsProcesses(rs *rules.RuleSet) bool {
	return slices.ContainsFunc(rs.GetRules(), func(r *rules.Rule) bool {
		return slices.ContainsFunc(r.Action, func(a policy.ActionDefinition) bool { return a.Kill != nil })
	})
}

// enableEvents tells the kernel which events are wanted. It drops the other ones, except
// for those the process state depends on. They go no further than that.
func (p *Probe) enableEvents() error {
	p.enableMu.Lock()
	defer p.enableMu.Unlock()
	rs := p.rs.Load()
	approvers := rs.GetApprovers()
	types, missing := p.enabledTypes(rs)
	enabled := new([event.MaxEvent]bool)
	events := make(map[uint16][]approver.Approver, len(types))
	for _, t := range types {
		enabled[t] = true
		events[uint16(t)] = kernelApprovers(approvers, t)
	}
	p.enabledEventTypes.Store(enabled)
	tracksMmaps := p.wantsMmaps(rs)
	if tracksMmaps {
		events[uint16(event.Mapping)] = nil
	}
	if err := probes.Enable(p.manager, events); err != nil {
		return err
	}
	if p.tracksMmaps.Swap(tracksMmaps) != tracksMmaps {
		// it takes a scan to find the ones that already exist, or to get rid of them
		p.missed.Store(true)
	}
	p.approvers.Store(&approvers)
	if rs != nil {
		log.Infof("rule set applied. approvers: %s", approvers)
	}
	if len(missing) > 0 {
		log.Warnf("rules refer to events that aren't collected: %s", missing)
	}
	return nil
}

// wantsMmaps reports whether the process state has to include the memory mappings. That is
// the case if a rule or the filter refers to them. Nobody else gets to see them.
func (p *Probe) wantsMmaps(rs *rules.RuleSet) bool {
	if slices.Contains(rs.ListFields(), string(fields.PsMmaps)) {
		return true
	}
	return p.filter != nil && slices.ContainsFunc(p.filter.Program().GetFields(), func(f eval.Field) bool {
		return f.Name == fields.PsMmaps
	})
}

// enabledTypes returns the types of the events that are delivered to the handlers
// and consumers. With a rule set, these are the ones the rules refer to. Otherwise,
// the sensor forwards the events, and the configuration tells which to leave out.
// The missing types are the ones the rules refer to although they aren't collected.
func (p *Probe) enabledTypes(rs *rules.RuleSet) (enabled, missing []event.Type) {
	cfg := &p.config.EventSource
	for _, t := range event.AllTypes() {
		if t.OnlyState() {
			continue
		}
		var disabled bool
		switch t {
		case event.Openat, event.Unlink, event.Rename, event.Mkdir, event.Rmdir,
			event.Symlink, event.Chmod, event.Chown, event.Chroot, event.Mount, event.Dup,
			event.Pipe:
			disabled = !cfg.EnableFileIOEvents
		case event.Connect, event.Accept, event.Bind:
			disabled = !cfg.EnableNetEvents
		case event.DNSLookup:
			disabled = p.dnsCgroup == ""
		case event.Mmap, event.Munmap, event.Mprotect, event.MemfdCreate,
			event.ProcessVMRead, event.ProcessVMWrite:
			disabled = !cfg.EnableMemEvents
		}
		wanted := !cfg.HasDropType(t)
		if rs != nil {
			// the exit of a process ends the sequences it takes part in
			wanted = rs.ContainsEventType(t) || t == event.Exit
		}
		switch {
		case wanted && !disabled:
			enabled = append(enabled, t)
		case wanted && rs != nil:
			missing = append(missing, t)
		}
	}
	return enabled, missing
}

// Start attaches the programs, captures the state of the running processes and
// starts delivering events. The probe is closed if it fails.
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

	log.Info("starting event stream")
	if err := p.stream.Start(); err != nil {
		return err
	}

	p.wg.Add(1)
	go p.monitor()

	if p.supervisor == nil {
		return nil
	}
	return p.supervisor.Register(p.stream, health.Options{
		Timeout:   streamTimeout,
		DependsOn: []health.WatchdogID{health.Pipeline},
		Restart:   p.stream.restart,
	})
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
				log.Errorf("probe runtime error: %v", err)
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
		p.stream.MarkTerminated()

		// no more records are produced and the ring buffer is drained
		p.closeErr = p.manager.Close()

		p.pipeline.Close()

		p.cancelFunc()
		p.wg.Wait()
	})
	return p.closeErr
}

// monitor looks after the probe while it is running. It mirrors the counters of the
// programs, keeps the clock current, makes the programs report the DNS lookups that get
// no reply, tells when the hooks stop working, and repairs the process state after records
// were lost.
func (p *Probe) monitor() {
	defer p.wg.Done()
	t := time.NewTicker(statsInterval)
	defer t.Stop()

	var (
		repaired uint64 // the losses that the last scan made up for
		next     = time.Now().Add(p.resyncInterval)
	)
	for {
		select {
		case <-p.ctx.Done():
			return
		case now := <-t.C:
			p.clock.Sync()
			p.runProgram(probes.ExpireLookups)
			tested := p.runProgram(probes.SelfTest)
			stats, err := p.sampleStats()
			if errors.Is(err, ebpf.ErrNotInitialized) {
				return // the probe is closing
			}
			if err != nil {
				p.report(err)
				continue
			}
			if tested {
				p.verifyHooks(stats.SelfTests)
			}

			// a skipped run may have been about the process state too
			lost := stats.StateLost + stats.Skipped
			if lost == repaired && !p.missed.Load() || now.Before(next) {
				continue
			}
			next = now.Add(p.resyncInterval)
			// the processes that go missing during the scan need another one
			p.missed.Store(false)
			if err := p.resync(); err != nil {
				p.missed.Store(true)
				p.report(err)
				continue
			}
			repaired = lost
		}
	}
}

// runProgram runs the program once and reports whether it succeeded.
func (p *Probe) runProgram(id ebpf.ProbeIdentificationPair) bool {
	err := p.manager.RunProgram(id)
	if err != nil && !errors.Is(err, ebpf.ErrNotInitialized) {
		p.report(err)
	}
	return err == nil
}

// verifyHooks makes sure that the last self-test has run. The programs stay attached when
// the kernel stops running them, so nothing else tells that events are missing. The
// tracepoints aren't affected, so the process state only loses track of the mappings.
func (p *Probe) verifyHooks(selfTests uint64) {
	silent := selfTests == p.selfTests
	p.selfTests = selfTests
	if silent {
		p.stats.Stream.HooksSilent.Add(1)
	}
	if silent == p.hooksSilent {
		return
	}
	p.hooksSilent = silent
	if !silent {
		log.Info("the kernel runs the programs attached to its functions again")
		p.missed.Store(true)
		return
	}
	// this is the switch for all of them
	enabled, _ := os.ReadFile("/proc/sys/kernel/ftrace_enabled")
	log.Errorf("the kernel doesn't run the programs attached to its functions, so events are missing. "+
		"kernel.ftrace_enabled=%s", bytes.TrimSpace(enabled))
}

// sampleStats reads the counters of the programs and mirrors them.
func (p *Probe) sampleStats() (ebpf.Stats, error) {
	stats, err := p.manager.Stats()
	if err != nil {
		return stats, err
	}
	approvers, err := p.approverStats()
	if err != nil {
		return stats, err
	}
	p.stats.Stream.store(stats)
	p.stats.Approvers.Store(&approvers)
	return stats, nil
}

// scan captures the state of the running processes. It is safe to call while
// events are being processed.
func (p *Probe) scan() (*ps.Scan, error) {
	scan := ps.NewScan(p.mapper)
	scan.Start, scan.HasMmaps = p.clock.Now(), p.tracksMmaps.Load()
	if p.scannedMmaps.Swap(scan.HasMmaps) != scan.HasMmaps {
		// The processes created during the scan inherit what is known about their parents
		// so far. It takes another one to find out about them.
		p.missed.Store(true)
	}
	if err := p.manager.RunIterator(p.ctx, probes.TaskIterator, scan.Add); err != nil {
		return nil, err
	}
	if scan.HasMmaps {
		ctx, cancel := context.WithTimeout(p.ctx, mmapScanTimeout)
		defer cancel()
		if err := p.manager.RunIterator(ctx, probes.MmapIterator, scan.AddMmap); err != nil {
			p.report(fmt.Errorf("the memory mappings of some processes are unknown: %w", err))
		}
	}
	scan.End = p.clock.Now()
	scan.Complete = kernel.InInitialPIDNamespace()
	return scan, nil
}

// localPID returns the PID by which the sensor knows the running process, which is the
// one to use in syscalls. It differs from the one that the kernel reports if the sensor
// runs in a PID namespace of its own.
func (p *Probe) localPID(pid uint32, startBootTime uint64) (uint32, error) {
	if kernel.InInitialPIDNamespace() {
		return pid, nil
	}
	var local uint32
	err := p.manager.RunIterator(p.ctx, probes.TaskIterator, func(rec *ebpf.EventRecord) error {
		if rec.Header.PID == pid && rec.Task.StartBootTime == startBootTime {
			local = uint32(rec.Header.Ret)
		}
		return nil
	})
	if err == nil && local == 0 {
		err = errors.New("it has exited or runs outside of the PID namespace of the sensor")
	}
	return local, err
}

// resync scans the running processes to repair the state after records were
// lost. The result is merged by the sink, which owns the state.
func (p *Probe) resync() error {
	scan, err := p.scan()
	if err != nil {
		return fmt.Errorf("resynchronizing process state: %w", err)
	}
	p.repair.Store(scan)
	return nil
}

// ProcessEvent is the entry point for every record delivered by the eBPF
// source. The record is decoded and committed to the pipeline, but not retained.
// The method must not be called concurrently.
func (p *Probe) ProcessEvent(rec *ebpf.EventRecord) error {
	if !event.Type(rec.Header.Type).IsKnown() {
		p.stats.EventsUnknown.Add(1)
		return nil
	}

	evt := p.pipeline.Acquire(ebpfSource)
	if evt == nil {
		return pipeline.ErrClosed
	}
	if err := p.parse(evt, rec); err != nil {
		p.pipeline.Release(ebpfSource, evt)
		p.stats.EventsMalformed.Add(1)
		return err
	}
	p.pipeline.PublishAt(ebpfSource, evt, int64(rec.Header.Timestamp))
	return nil
}

// parse decodes the record into the event. The process state found in the
// record travels to the sink with the event, which merges it into the state of
// the process.
func (p *Probe) parse(evt *event.Event, rec *ebpf.EventRecord) (err error) {
	if err := p.stream.parse(evt, rec); err != nil {
		return err
	}
	switch {
	case rec.Header.TaskInfo != 0:
		evt.PS, err = p.mapper.Proc(rec)
	case evt.Type == event.DNSLookup:
		// A lookup is reported after the fact. It has to tell which program it was,
		// because the process may be running another one by then.
		evt.PS = p.mapper.PartialProc(evt)
		evt.PS.ExecID = rec.Task.ExecID
	}
	return err
}

// Handle implements pipeline.Sink. It updates the process state and routes the
// event to the handlers and consumers.
func (p *Probe) Handle(evt *event.Event) {
	// The scan reflects the state at the time it finished, so it is merged once
	// all earlier events have been handled.
	if scan := p.repair.Load(); scan != nil && p.clock.BootTime(evt.Timestamp) > scan.End {
		p.repair.Store(nil)
		added, updated, removed := p.psnap.Merge(scan)
		p.stats.ProcessResyncs.Add(1)
		log.Infof("process state resynchronized: added=%d updated=%d removed=%d", added, updated, removed)
	}

	if !p.handleEvent(evt) || !p.enabledEventTypes.Load()[evt.Type] {
		return
	}
	p.stats.EventsProcessed.Add(1)

	if p.config.EventSource.HasDropProcess(evt.PS) || evt.IsDropped(p.config.IsCaptureSet()) {
		p.stats.EventsExcluded.Add(1)
		return
	}
	setExecveParams(evt)

	if err := p.sendEventToHandlers(evt); err != nil {
		if !errors.Is(err, filter.ErrEventFilteredOut) {
			p.report(err)
		}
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

// handleEvent applies the event to the process state, and attaches the state of the
// process to the event. It reports false if the event is a duplicate.
func (p *Probe) handleEvent(evt *event.Event) bool {
	switch evt.Type {
	case event.Clone:
		if evt.PS != nil {
			p.psnap.Fork(evt.PS)
			return true
		}
		evt.PS = p.currentProcess(evt)
		if evt.IsCreateThread() {
			p.psnap.AddThread(evt.PS, evt.Tid, pstypes.Thread{Credentials: ps.CredentialsOf(evt)}, p.clock.BootTime(evt.Timestamp))
		}
	case event.Execve:
		if evt.PS != nil {
			p.psnap.Exec(evt.PS)
			return true
		}
		// the program couldn't be started, so the process still runs the former one
		evt.PS = p.currentProcess(evt)
	case event.Exit:
		proc, ok := p.psnap.Exit(ps.IdentityOf(evt))
		if !ok {
			return false
		}
		if proc == nil {
			proc = p.mapper.PartialProc(evt)
		}
		evt.PS = proc
	case event.ExitThread:
		evt.PS = p.currentProcess(evt)
		p.psnap.RemoveThread(evt.PS, evt.Tid, p.clock.BootTime(evt.Timestamp))
	case event.Setuid, event.Setgid, event.Setsid, event.Capset:
		// these are about what the thread was when it asked for the change
		proc := p.findProcess(evt)
		evt.PS = p.psnap.WithCredentials(proc, proc.ThreadCredentials(evt.Tid))
		p.refreshProcess(proc, evt)
		return true
	case event.Chdir:
		evt.PS = p.currentProcess(evt).Clone()
		evt.PS.SetCwd(evt.GetParamAsString(params.FilePath), p.clock.BootTime(evt.Timestamp))
		p.psnap.Put(evt.PS)
	case event.Mapping:
		evt.PS = p.psnap.SetMmap(p.currentProcess(evt), p.mapper.Mmap(evt), p.clock.BootTime(evt.Timestamp))
	case event.DNSLookup:
		// A lookup is reported after the fact, so it tells nothing about the present. The
		// process may have exited or changed its credentials in the meantime.
		if proc, ok := p.psnap.FindInstance(ps.IdentityOf(evt)); ok {
			evt.PS = proc
		}
	default:
		evt.PS = p.currentProcess(evt)
	}
	// the event is about the thread, which may act on behalf of another user
	evt.PS = p.psnap.WithCredentials(evt.PS, ps.CredentialsOf(evt))
	return true
}

// currentProcess returns the state of the process that generated the event, brought up to
// date with what the event tells about it.
func (p *Probe) currentProcess(evt *event.Event) *pstypes.PS {
	return p.refreshProcess(p.findProcess(evt), evt)
}

// findProcess returns the state of the process that generated the event. If the
// process is unknown, because an event was lost, the state is made up of what this one
// tells about it. The next scan completes the rest.
func (p *Probe) findProcess(evt *event.Event) *pstypes.PS {
	if proc, ok := p.psnap.FindInstance(ps.IdentityOf(evt)); ok {
		return proc
	}
	proc := p.mapper.PartialProc(evt)
	if p.psnap.Put(proc) {
		p.stats.ProcessesMissed.Add(1)
		p.missed.Store(true)
	}
	return proc
}

// refreshProcess brings the state up to date with what the event tells about the
// credentials, the process group and the session. Most changes aren't reported by an
// event of their own.
func (p *Probe) refreshProcess(proc *pstypes.PS, evt *event.Event) *pstypes.PS {
	creds := ps.CredentialsOf(evt)
	if evt.Tid != evt.PID {
		// every thread has credentials of its own, and the main one stands for the process
		proc.Threads.Update(evt.Tid, pstypes.Thread{Credentials: creds})
		creds = proc.Credentials
	}
	pgid, sid := evt.Params.GetUint32(params.PGIDIdx), evt.Params.GetUint32(params.SIDIdx)
	if proc.Credentials == creds && proc.PGID == pgid && proc.SessionID == sid {
		return proc
	}
	proc = proc.Clone()
	proc.SetCredentials(creds)
	proc.SetSession(pgid, sid)
	p.psnap.Put(proc)
	return proc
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
		ctx:            ctx,
		cancelFunc:     cancel,
		config:         config,
		psnap:          psnap,
		clock:          clock,
		mapper:         ps.NewMapper(clock),
		errs:           make(chan error, 1000),
		resyncInterval: resyncInterval,
	}
	p.enabledEventTypes.Store(new([event.MaxEvent]bool))
	p.supervisor = sup
	p.processKiller = NewProcessKiller(NewProcessKillerOS(p.localPID))
	p.stream = newEventStream(probes.EventsRingBuffer, p.ProcessEvent, clock, &p.stats.Stream, p.errs)
	p.manager = &ebpf.Manager{Probes: probes.All(), RingBuffers: []*ebpf.RingBuffer{p.stream.ring}}

	c := pipeline.DefaultConfig(1)
	c.Lag = pipelineLag
	c.Slack = pipelineSlack
	c.Clock = func() int64 { return int64(clock.Estimate()) }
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
	p.stats.ExpvarPublish()

	return p, nil
}
