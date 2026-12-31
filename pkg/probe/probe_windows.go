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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/hashicorp/golang-lru/v2/expirable"
	libetw "github.com/rabbitstack/fibratus/internal/etw"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/fs"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/pipeline"
	"github.com/rabbitstack/fibratus/pkg/ps"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/sys/etw"
	"github.com/rabbitstack/fibratus/pkg/util/cmdline"
	"github.com/rabbitstack/fibratus/pkg/util/device"
	"github.com/rabbitstack/fibratus/pkg/util/key"
	"github.com/rabbitstack/fibratus/pkg/util/ntstatus"
	"github.com/rabbitstack/fibratus/pkg/util/pair"
	"github.com/rabbitstack/fibratus/pkg/util/ports"
	"github.com/rabbitstack/fibratus/pkg/util/signature"
	"github.com/rabbitstack/fibratus/pkg/util/stringcache"
	"github.com/rabbitstack/fibratus/pkg/util/utf16"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	log "github.com/sirupsen/logrus"
)

// maxEnqueuedIORequests defines the maximum inflight I/O requests
const maxEnqueuedIORequests = 200

const (
	// sourceTimeout is how long a session with continuous flow may go
	// without a record before it is restarted.
	sourceTimeout = 3 * time.Minute
	// noEventsTimeout is how long a session with continuous flow may
	// go without a record before it is reported unhealthy.
	noEventsTimeout = time.Minute
	// eventDelay bounds the age of the newest event. An older one
	// means the processing is behind.
	eventDelay = 30 * time.Second

	// flushDeliveryJitter is how much longer than three flush intervals a
	// caught up session takes to deliver an event.
	flushDeliveryJitter = 100 * time.Millisecond
	// pipelineBacklog is how much longer than the lag a session that fell
	// behind may hold back the events of the other.
	pipelineBacklog = 1800 * time.Millisecond
	// pipelineSlack absorbs the timestamp skew between events the two
	// sessions deliver around the same time.
	pipelineSlack = 50 * time.Millisecond
)

// pipelineLag is the longest a caught up session takes to deliver an event.
// ETW holds events for about three flush intervals to sort them.
func pipelineLag(c config.EventSourceConfig) time.Duration {
	return 3*libetw.FlushTimer(c) + flushDeliveryJitter
}

// Probe is the Windows event source. It consumes the records of the NT Kernel
// Logger and the security telemetry ETW sessions, maintains the state required to
// reconstruct file, registry, and process activity, and delivers the resulting
// events, ordered by timestamp, to the registered handlers and consumers.
//
// Records enter the probe through ProcessEvent, which runs on the trace
// processing goroutines. Events published to the pipeline come back in Handle on
// a single goroutine, where the process state is built and events are dispatched.
type Probe struct {
	PlatformProbe

	// firewall carries out the isolate rule action
	firewall *NetworkFirewall

	kernelTrace *Trace[*libetw.KernelTrace]
	userTrace   *Trace[*libetw.UserTrace]

	filePathResolver map[uint64]FileInfo              // maps file object pointer to file info
	fcbPathResolver  *expirable.LRU[uint64, FileInfo] // maps FCB (File Control Block) pointer to file info
	fcbPathSnapshot  map[uint64]FileInfo              // maps FCB pointer to info of the files known before the trace starts
	mmapPathResolver *expirable.LRU[uint64, FileInfo] // maps FCB pointer to info of the mapped image files

	kcbPathResolver map[uint64]kcbPath // maps KCB (Key Control Block) pointer to registry path

	// deviceStore resolves device object names for I/O control events
	deviceStore *device.Store

	filePathStringCache *stringcache.StringCache
	kcbPathStringCache  *stringcache.StringCache

	// enqueuedIORequests stores pending I/O request packets
	enqueuedIORequests map[uint64]ioRequest
	// enqueuedDeleteOnClose stores pending delete-on-close requests
	enqueuedDeleteOnClose map[uint64]ioRequest

	// enqueuedRegSetValues keeps temporarily RegSetValue internal events by pid and base value name
	enqueuedRegSetValues *expirable.LRU[pair.Pair[uint32, string], *event.Event]

	psnap ps.Snapshotter

	wg         sync.WaitGroup
	ctx        context.Context
	cancelFunc context.CancelFunc

	errs chan error

	// enabledEventTypes marks the event types that pass when the rule engine runs.
	// The table is immutable and is replaced as a whole on every rule set reload,
	// so the trace callbacks read it with a single atomic load and never contend
	// on a lock.
	enabledEventTypes atomic.Pointer[[event.MaxEvent]bool]

	// approvers narrow down the events of the enabled types. They are
	// recomputed each time the rule set is applied.
	approvers                atomic.Pointer[approverSet]
	fileApproverProvider     FileApproverProvider
	registryApproverProvider RegistryApproverProvider
	processApproverProvider  ProcessApproverProvider

	pipeline *pipeline.Pipeline

	linker *CallstackLinker

	regionProber *va.RegionProber

	signatureStore *signature.Signatures
	fileMetaStore  *fs.FileMetadataStore
	devMapper      *fs.DevMapper

	// stats stores probe runtime statistics
	stats Stats
}

// ioRequest acts as a scratch area for the pending IRP request
// that is used as a signal to promote the file operation.
// The memory buffer backing the event record is valid until
// the callback returns. Any state that needs to outlive the
// buffer lifetime must copy it safely.
type ioRequest struct {
	rec    *etw.EventRecord // keeps the original event record
	buf    []byte           // keeps the data buffer alive
	stack  va.Callstack     // claimed call stack addresses
	status uint32           // system status code describing the outcome of the I/O request
}

// release returns the cloned record and its data buffer to the pools. A deferred
// call copies the request, so the buffer stays reachable until the caller returns.
func (r ioRequest) release() { r.rec.ReleasePool(r.buf) }

// Init configures the trace sessions. If the rule set is applied, the kernel
// event flags and user providers are derived from the events referenced by the
// rules. Otherwise, the event source configuration decides which providers are
// enabled. Init must be called after the rule set is applied, and before Start.
func (p *Probe) Init() error {
	var enableDNS bool
	var enableRegistry bool
	var enableAuditAPI bool
	var enableDeviceIO bool
	var enableWin32k bool

	if rs := p.rs.Load(); rs != nil {
		p.kernelTrace.Trace.SetKernelEventFlags(p.toKernelEventFlags(rs))
		enableDNS = rs.ContainsSubcategory(event.DNS)
		enableRegistry = rs.ContainsCategory(event.Registry)
		enableAuditAPI = rs.ContainsEventType(event.OpenProcess, event.OpenThread, event.SetThreadContext, event.CreateSymbolicLinkObject)
		enableDeviceIO = rs.ContainsEventType(event.CreateIoDevice, event.DeviceIoControl)
		enableWin32k = rs.ContainsCategory(event.Hook) || rs.ContainsCategory(event.Input)
	} else {
		enableDNS = p.config.EventSource.EnableDNSEvents
		enableRegistry = p.config.EventSource.EnableRegistryEvents
		enableAuditAPI = p.config.EventSource.EnableAuditAPIEvents
		enableDeviceIO = p.config.EventSource.EnableDeviceIOEvents
		enableWin32k = p.config.EventSource.EnableWin32kEvents
	}

	// Windows Kernel Process session permits enriching event state with
	// additional attributes and guaranteeing that any event published by
	// the security telemetry session doesn't miss its respective process
	// from the snapshotter
	p.userTrace.Trace.AddProvider(etw.WindowsKernelProcessGUID, libetw.WithKeywords(etw.ProcessKeyword|etw.ImageKeyword), libetw.WithCaptureState())

	// In a similar vein, Windows Kernel Registry provider publishes
	// the RegSetValue event with the full captured data for the
	// modified value. This data is used to attach various parameters
	// to the RegSetValue event published by the NT Kernel Logger
	if enableRegistry {
		p.userTrace.Trace.AddProvider(etw.WindowsKernelRegistryGUID, libetw.WithKeywords(etw.SetValueKeyword), libetw.WithEventFilterDescriptors(etw.EventFilterDescriptor{
			Ptr:  uintptr(unsafe.Pointer(&etw.CaptureRegistryValue)),
			Size: 4,
		}))
	}

	if enableDNS {
		p.userTrace.Trace.AddProvider(etw.DNSClientGUID)
	}

	if enableAuditAPI {
		p.userTrace.Trace.AddProvider(etw.KernelAuditAPICallsGUID, libetw.WithCallstack(p.config.EventSource.StackEnrichment))
	}

	if enableDeviceIO {
		p.userTrace.Trace.AddProvider(etw.AttackSurfaceMonitorGUID, libetw.WithKeywords(etw.AttackSurfaceKeyword), libetw.WithLevel(etw.TraceLevelVerbose), libetw.WithCallstack(p.config.EventSource.StackEnrichment))
	}

	if enableWin32k {
		p.userTrace.Trace.AddProvider(etw.Win32kGUID, libetw.WithKeywords(etw.Win32kAuditAPICallsKeyword), libetw.WithCallstack(p.config.EventSource.StackEnrichment))
	}

	return nil
}

// ApplyRuleSet recomputes the approvers and the enabled event types from the
// rule set. The approvers are stored first, so an event of a newly enabled
// type is never approved by the approvers of the previous rule set. The trace
// sessions are configured once, so the rule set applied after they start
// can't enable the providers they lack.
// State events, process, thread, and module lifecycle events, and the events
// feeding the enabled Yara scanner are never dropped.
func (p *Probe) ApplyRuleSet(rs *rules.RuleSet) error {
	approvers := rs.GetApprovers()
	p.approvers.Store(newApproverSet(approvers))
	enabled := new([event.MaxEvent]bool)

	for _, t := range event.AllTypes() {
		if t.OnlyState() || t.StateSnapshot() {
			enabled[t] = true
		}
		if t == event.CreateProcess || t == event.TerminateProcess || t == event.CreateThread ||
			t == event.LoadModule || t == event.UnloadModule || t == event.TerminateThread {
			enabled[t] = true
		}

		if p.config.Yara.Enabled {
			switch {
			case t == event.MapViewOfSection && !p.config.Yara.SkipMmaps:
				enabled[t] = true
			case t == event.VirtualAlloc && !p.config.Yara.SkipAllocs:
				enabled[t] = true
			case t == event.CreateFile && !p.config.Yara.SkipFiles:
				enabled[t] = true
			case t == event.RegSetValue && !p.config.Yara.SkipRegistry:
				enabled[t] = true
			}
		}

		if !enabled[t] {
			enabled[t] = rs.ContainsEventType(t)
		}
	}

	p.enabledEventTypes.Store(enabled)
	p.rs.Store(rs)
	log.Infof("rule set applied. approvers: %s", approvers)
	return nil
}

// toKernelEventFlags computes the NT Kernel Logger enable flags from the rule
// set and the Yara configuration. Process, module, and thread events are
// always enabled, as they are essential for building the process state.
func (p *Probe) toKernelEventFlags(rs *rules.RuleSet) etw.EventTraceFlags {
	eventFlags := etw.Process | etw.Module | etw.Thread

	if rs.ContainsCategory(event.Network) {
		eventFlags |= etw.NetTCPIP
	}
	if rs.ContainsCategory(event.File) || (p.config.Yara.Enabled && !p.config.Yara.SkipFiles) {
		eventFlags |= etw.DiskFileIO | etw.FileIO | etw.FileIOInit
	}
	if rs.ContainsEventType(event.MapViewOfSection, event.UnmapViewOfSection) || (p.config.Yara.Enabled && !p.config.Yara.SkipMmaps) {
		eventFlags |= etw.VaMap
	}
	if rs.ContainsEventType(event.VirtualAlloc, event.VirtualFree) || (p.config.Yara.Enabled && !p.config.Yara.SkipAllocs) {
		eventFlags |= etw.VirtualAlloc
	}
	if rs.ContainsCategory(event.Registry) || (p.config.Yara.Enabled && !p.config.Yara.SkipRegistry) {
		eventFlags |= etw.Registry
	}

	return eventFlags
}

// Start starts both trace sessions and spawns the goroutines that process the
// trace buffers, report runtime errors, run the pipeline, and feed the event
// consumers. It also registers up the supervisor health watchdogs for user and
// kernel traces.
func (p *Probe) Start() error {
	// the drainer and the consumers run before the traces so the first
	// events don't fill the pipeline while nothing delivers them
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		p.pipeline.Start()
	}()

	for _, pc := range p.consumers {
		pc.Start(p.ctx, &p.wg)
	}

	if err := p.userTrace.Run(&p.wg, p.errs); err != nil {
		return err
	}

	if err := p.kernelTrace.Run(&p.wg, p.errs); err != nil {
		return err
	}

	p.userTrace.statsLoop(p.ctx, &p.wg)
	p.kernelTrace.statsLoop(p.ctx, &p.wg)

	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		for {
			select {
			case <-p.ctx.Done():
				return
			case err := <-p.errs:
				if err != nil && !errors.Is(err, filter.ErrEventFilteredOut) && !errors.Is(err, pipeline.ErrClosed) {
					log.Errorf("probe runtime error: %v", err)
				}
			}
		}
	}()

	if p.supervisor == nil {
		return nil
	}

	flow := health.FlowConfig{NoEventsTimeout: noEventsTimeout, EventDelayTimeout: eventDelay}
	p.userTrace.flow, p.kernelTrace.flow = flow, flow

	err := p.supervisor.Register(p.userTrace, health.Options{
		Timeout:   sourceTimeout,
		DependsOn: []health.WatchdogID{health.Pipeline},
		Restart: func(ctx context.Context) error {
			return p.userTrace.restart(ctx, &p.wg, p.errs)
		},
	})
	if err != nil {
		return err
	}

	return p.supervisor.Register(p.kernelTrace, health.Options{
		Timeout:   sourceTimeout,
		DependsOn: []health.WatchdogID{health.Pipeline},
		Restart: func(ctx context.Context) error {
			return p.kernelTrace.restart(ctx, &p.wg, p.errs)
		},
	})
}

// Close flushes and stops the trace sessions, closes the pipeline, and waits for
// all probe goroutines to terminate.
func (p *Probe) Close() error {
	// a restart racing the shutdown sees the traces terminated and backs off
	p.userTrace.MarkTerminated()
	p.kernelTrace.MarkTerminated()

	if err := p.firewall.Close(); err != nil {
		log.Warnf("unable to lift the host isolation: %v", err)
	}

	// Flush and stop both traces. The first one fails if somebody else already
	// stopped it, which must not leave the other one running.
	err := errors.Join(p.userTrace.Shutdown(), p.kernelTrace.Shutdown())
	if errors.Is(err, errStillProcessing) {
		// waiting for the callback could take forever
		return err
	}

	p.pipeline.Close()

	p.cancelFunc()
	p.wg.Wait()

	return err
}

// ProcessEvent is the entry point for every ETW event record delivered by the
// producer. Depending on the event type, the record is either committed to the
// pipeline, parked until a related event arrives, used for state management
// or discarded.
func (p *Probe) ProcessEvent(rec *etw.EventRecord, pub TracePublisher) error {
	t := event.TypeFromEventRecord(rec)

	if event.IsCurrentProcDropped(rec) {
		return nil
	}

	if enabledEventTypes := p.enabledEventTypes.Load(); enabledEventTypes != nil {
		if !enabledEventTypes[t] {
			p.stats.EventsExcluded.Add(1)
			return nil
		}
	} else if p.config.EventSource.HasDropType(t) {
		p.stats.EventsExcluded.Add(1)
		return nil
	}

	switch t {
	case event.CreateFile, event.DeleteFile:
		p.initIORequest(rec)
		return nil
	case event.CloseFile:
		object := rec.ReadUint64(8)
		delete(p.filePathResolver, object)
		delete(p.enqueuedDeleteOnClose, object)
		return nil
	case event.FileRundown:
		p.stats.FileRundowns.Add(1)
		// the kernel documents this field as the file object, but it is the FCB pointer
		fcb := rec.ReadUint64(0)
		path := p.devMapper.Convert(rec.ConsumeUTF16String(8))
		p.fcbPathSnapshot[fcb] = FileInfo{Path: path, Type: fs.GetFileType(path, 0, 0)}
		return nil
	case event.MapViewSectionRundown:
		if !p.config.EventSource.TrackMmaps && !p.config.IsCaptureSet() {
			return nil
		}
	case event.StackWalk:
		// I/O requests are held aside until FileOpEnd, so their callstacks are parked
		// on the pending request instead of becoming a pipeline event per I/O event.
		if p.claimIORequestStack(rec) {
			return nil
		}
		return pub.Publish(rec)
	case event.RegKCBRundown, event.RegCreateKCB:
		if t == event.RegKCBRundown {
			p.stats.KCBRundowns.Add(1)
		}
		kcb := rec.ReadUint64(16)
		p.kcbPathResolver[kcb] = newKCBPath(rec.ConsumeUTF16String(24))
		return nil
	case event.RegDeleteKCB:
		kcb := rec.ReadUint64(16)
		delete(p.kcbPathResolver, kcb)
		return nil
	case event.RegCloseKey:
		// Closing a key changes no state and nothing consumes the event, so it isn't
		// worth a trip through the pipeline.
		return nil
	case event.Unknown:
		return nil
	}

	switch t {
	case event.FileOpEnd:
		return p.completeIORequest(rec, pub)
	case event.CleanupFile:
		return p.cleanupFile(rec, pub)
	case event.MapViewOfSection, event.UnmapViewOfSection, event.MapViewSectionRundown:
		return pub.Publish(rec, WithMutateFunc(func(evt *event.Event) { p.addFileInfoFromView(rec, evt) }))
	case event.SetFileInformation, event.FsControlFile, event.RenameFile, event.EnumDirectory, event.ReadFile, event.WriteFile:
		return pub.Publish(rec, WithMutateFunc(func(evt *event.Event) { p.addFileInfoFromFCB(rec, evt) }))
	case event.RegOpenKey, event.RegCreateKey, event.RegDeleteKey, event.RegQueryKey, event.RegQueryValue, event.RegSetValue, event.RegDeleteValue:
		path := p.resolveKCBPath(rec)
		if (t == event.RegOpenKey || t == event.RegQueryKey || t == event.RegQueryValue) && !p.isRegistryPathApproved(path) {
			return nil
		}
		return pub.Publish(rec, WithMutateFunc(func(evt *event.Event) { evt.SetParam(params.RegPath, params.Str(path)) }))
	case event.CreateIoDevice:
		p.addIODevice(rec)
	case event.DeviceIoControl:
		return pub.Publish(rec, WithMutateFunc(func(evt *event.Event) { p.resolveIODevice(rec, evt) }))
	case event.OpenProcess, event.OpenThread:
		pid := rec.ReadUint32(0)
		if !p.isExecutablePathApproved(pid, t == event.OpenThread && rec.Header.ProcessID != pid) {
			return nil
		}
	}

	return pub.Publish(rec)
}

// initIORequest clones the CreateFile/DeleteFile record and keeps it in
// the pending I/O requests map until the matching FileOpEnd event arrives.
func (p *Probe) initIORequest(rec *etw.EventRecord) {
	irp := rec.ReadUint64(0)
	if _, ok := p.enqueuedIORequests[irp]; ok {
		// the IRP was reused, so the end of the previous request was missed
		p.discardIORequest(irp)
	} else if len(p.enqueuedIORequests) >= maxEnqueuedIORequests {
		p.discardOldestIORequest()
	}
	clone, buf := rec.Clone()
	p.enqueuedIORequests[irp] = ioRequest{rec: clone, buf: buf}
}

// completeIORequest completes the pending CreateFile request identified
// by the IRP address and commits the resulting event to the pipeline.
func (p *Probe) completeIORequest(rec *etw.EventRecord, pub TracePublisher) error {
	var (
		disposition     uint32
		status          uint32
		isReparse       bool
		isRemount       bool
		isReparseGlobal bool
		reparseTag      uint32
	)

	// Dequeue the pending I/O packet
	irp := rec.ReadUint64(0)
	req, enqueued := p.enqueuedIORequests[irp]
	if !enqueued || req.rec.Header.Timestamp > rec.Header.Timestamp {
		return nil
	}
	delete(p.enqueuedIORequests, irp)
	if req.rec.Header.EventDescriptor.Opcode == event.DeleteFileID {
		return p.completeDeleteIORequest(req, rec, pub)
	}
	defer req.release()

	// Drive the state management of active files
	object := req.rec.ReadUint64(8)
	opts := req.rec.ReadUint32(20)

	pathUTF16 := req.rec.ConsumeRawUTF16String(32)
	path, ok := p.filePathStringCache.Lookup(pathUTF16)
	if !ok {
		n := utf16.Decode(pathUTF16)
		path = p.devMapper.Convert(n)
		p.filePathStringCache.Add(pathUTF16, path)
	}

	status = rec.ReadUint32(16)
	ioStatus := uint32(rec.ReadUint64(8))
	if windows.NTStatus(status) == windows.STATUS_REPARSE {
		// Inherit caller's create disposition
		disposition = opts >> 24
		switch ioStatus {
		case sys.IoReparse:
			isReparse = true
		case sys.IoRemount:
			isRemount = true
		case sys.IoReparseGlobal:
			isReparseGlobal = true
		default:
			reparseTag = ioStatus
		}
	} else {
		disposition = ioStatus
	}

	// File handle opened with FILE_DELETE_ON_CLOSE forces us
	// the park the identify of the owner and file path in the
	// delete-on-close pending map.
	if ntstatus.IsSuccess(status) && windows.NTStatus(status) != windows.STATUS_REPARSE {
		o := opts & 0xFFFFFF // mask create options
		if o&windows.FILE_DELETE_ON_CLOSE != 0 {
			clone, buf := req.rec.Clone()
			p.enqueuedDeleteOnClose[object] = ioRequest{rec: clone, buf: buf, stack: slices.Clone(req.stack), status: status}
		}
	}

	f := FileInfo{
		Path:            path,
		Type:            fs.GetFileType(path, opts&0xFFFFFF, status),
		IsReparse:       isReparse,
		IsRemount:       isRemount,
		IsReparseGlobal: isReparseGlobal,
		ReparseTag:      reparseTag,
	}
	// A failed open leaves no file object behind. No later event refers to it, and no
	// close event would remove its entry.
	if ntstatus.IsSuccess(status) {
		p.filePathResolver[object] = f
	} else {
		delete(p.filePathResolver, object)
	}

	// the approvers only narrow down the file opens
	if disposition == windows.FILE_OPEN && !p.isFileApproved(path) {
		if req.stack != nil {
			req.stack.ReleasePool()
		}
		return nil
	}

	return pub.Publish(req.rec, WithMutateFunc(func(evt *event.Event) {
		// Rewrite create disposition and set NT status/file type parameters
		evt.SetParam(params.FileOperation, params.U32(disposition))
		evt.SetParam(params.NTStatus, params.U32(status))
		evt.SetParam(params.FileType, params.U32(uint32(f.Type)))
		// The callstack arrived while the request was pending. The event now
		// owns the return addresses and skips the linker
		if req.stack != nil {
			evt.SetParam(params.Callstack, params.Addresses(req.stack))
		}
	}))
}

// discardOldestIORequest makes room in the pending map. Requests whose FileOpEnd
// record was lost would otherwise occupy it forever.
func (p *Probe) discardOldestIORequest() {
	var oldest uint64
	var timestamp uint64
	var found bool
	for irp, req := range p.enqueuedIORequests {
		if !found || req.rec.Header.Timestamp < timestamp {
			oldest, timestamp, found = irp, req.rec.Header.Timestamp, true
		}
	}
	if found {
		p.discardIORequest(oldest)
	}
}

// discardIORequest drops the pending request and releases its pooled resources.
func (p *Probe) discardIORequest(irp uint64) {
	req := p.enqueuedIORequests[irp]
	if req.stack != nil {
		req.stack.ReleasePool()
	}
	req.release()
	delete(p.enqueuedIORequests, irp)
}

// completeDeleteIORequest publishes the pending DeleteFile request with the
// status reported by the FileOpEnd record. The file path and type are resolved
// from the file object or the file key of the original request.
func (p *Probe) completeDeleteIORequest(req ioRequest, endop *etw.EventRecord, pub TracePublisher) error {
	status := endop.ReadUint32(16)
	defer req.release()

	return pub.Publish(req.rec, WithMutateFunc(func(evt *event.Event) {
		evt.SetParam(params.NTStatus, params.U32(status))
		if req.stack != nil {
			evt.SetParam(params.Callstack, params.Addresses(req.stack))
		}
		p.addFileInfoFromFCB(req.rec, evt)
	}))
}

// claimIORequestStack parks the callstack carried by a StackWalk record on the
// pending IO event request it belongs to. It reports whether such a request
// exists. The stack walk is matched on the time stamp and thread, since other
// threads can log an event within the same 100ns tick.
func (p *Probe) claimIORequestStack(rec *etw.EventRecord) bool {
	ts, tid := rec.ReadUint64(0), rec.ReadUint32(12)
	for irp, req := range p.enqueuedIORequests {
		if req.rec == nil || req.rec.Header.Timestamp != ts || req.rec.Header.ThreadID != tid {
			continue
		}
		// a repeated stack walk replaces the previous one
		req.stack = rec.ReadCallstackInto(16, va.GetCallstackFromPool())
		p.enqueuedIORequests[irp] = req
		return true
	}
	return false
}

func newDeleteFileParams(req ioRequest, cleanup *etw.EventRecord) event.Params {
	return event.ParamsOf(
		event.NewParam(params.FileIrpPtr, params.Address, params.U64(req.rec.ReadUint64(0))),
		event.NewParam(params.FileObject, params.Address, params.U64(req.rec.ReadUint64(8))),
		event.NewParam(params.FileKey, params.Address, params.U64(cleanup.ReadUint64(16))),
		event.NewParam(params.FileExtraInfo, params.Address, params.U64(windows.FILE_DELETE_ON_CLOSE)),
		event.NewParam(params.ThreadID, params.TID, params.U32(req.rec.ReadUint32(16))),
		event.NewParam(params.FilePath, params.DOSPath, params.Str(req.rec.ConsumeUTF16String(32))),
		event.NewParam(params.NTStatus, params.Status, params.U32(req.status)),
		event.NewParam(params.Callstack, params.Slice, params.Addresses(req.stack)),
	)
}

// cleanupFile handles the closing of the last handle to a file object. If the
// file was opened with the FILE_DELETE_ON_CLOSE option, the DeleteFile event is
// synthesized from the parked CreateFile request and published. CleanupFile
// itself is never published.
func (p *Probe) cleanupFile(rec *etw.EventRecord, pub TracePublisher) error {
	object := rec.ReadUint64(8)
	p.refreshFCB(rec.ReadUint64(16), object)
	if req, ok := p.enqueuedDeleteOnClose[object]; ok {
		pars := newDeleteFileParams(req, rec)
		defer req.release()
		delete(p.enqueuedDeleteOnClose, object)
		return pub.Publish(rec, WithInitFunc(func(e *event.Event) { e.Init(req.rec, event.DeleteFile, pars) }))
	}
	return nil
}

// addFileInfoFromView sets the file path and file type parameters on the section view
// events. The view only references the file by its FCB pointer. Views of the page file
// and the physical memory are left untouched.
func (p *Probe) addFileInfoFromView(rec *etw.EventRecord, evt *event.Event) {
	section := evt.GetParamAsUint32(params.FileViewSectionType)
	if section == va.SectionPagefile || section == va.SectionPhysical {
		return
	}
	fcb := rec.ReadUint64(8)
	fileinfo, found := p.findFileByFCB(fcb)
	if _, ok := p.fcbPathSnapshot[fcb]; !ok && evt.IsMapViewOfSection() && section != va.SectionData {
		// The loader maps the image before it closes the file. If the
		// file is unknown, the FCB is resolved when the handle is closed.
		p.mmapPathResolver.Add(fcb, fileinfo)
	}
	if !found {
		p.stats.FileObjectsUnresolved.Add(1)
		return
	}
	evt.SetParam(params.FilePath, params.Str(fileinfo.Path))
	evt.SetParam(params.FileType, params.U32(uint32(fileinfo.Type)))
}

// addFileInfoFromFCB sets the file path and file type parameters on events that
// only reference the file by its object or key pointers. For directory enumeration,
// the enumerated pattern is appended to the directory path.
func (p *Probe) addFileInfoFromFCB(rec *etw.EventRecord, evt *event.Event) {
	fileinfo, found := p.resolveFileInfo(rec)
	if !found {
		p.stats.FileObjectsUnresolved.Add(1)
		return
	}
	path := fileinfo.Path
	if evt.IsEnumDirectory() {
		path = filepath.Join(path, evt.GetParamAsString(params.FileName))
	}
	evt.SetParam(params.FilePath, params.Str(path))
	evt.SetParam(params.FileType, params.U32(uint32(fileinfo.Type)))
}

// resolveFileInfo tries the file object first as authoritative, always populated on Create.
// Then it falls back to the file key. It works for the files known before the trace starts,
// and even if the create operation was missed, as long as some later op event backfilled it.
func (p *Probe) resolveFileInfo(rec *etw.EventRecord) (FileInfo, bool) {
	var key uint64
	var object uint64

	switch rec.Header.EventDescriptor.Opcode {
	case event.ReadFileID, event.WriteFileID:
		object = rec.ReadUint64(16)
		key = rec.ReadUint64(24)
	default:
		object = rec.ReadUint64(8)
		key = rec.ReadUint64(16)
	}

	if file, found := p.filePathResolver[object]; found {
		// Backfill the FCB map opportunistically. File key never appears
		// on Create but only on op events, so this is the only place
		// it can be populated.
		p.setFileByFCB(key, file)
		return file, true
	}
	return p.findFileByFCB(key)
}

// findFileByFCB returns the file the given FCB pointer belongs to.
func (p *Probe) findFileByFCB(fcb uint64) (FileInfo, bool) {
	if fcb == 0 {
		return FileInfo{}, false
	}
	if file, found := p.fcbPathSnapshot[fcb]; found {
		return file, true
	}
	if file, found := p.fcbPathResolver.Get(fcb); found {
		return file, true
	}
	// the path is empty until the image file is closed
	file, found := p.mmapPathResolver.Get(fcb)
	return file, found && file.Path != ""
}

// setFileByFCB associates the FCB pointer with the file. The address of a freed FCB
// is reused, so the last known file always replaces the previous one.
func (p *Probe) setFileByFCB(fcb uint64, file FileInfo) {
	if fcb == 0 {
		return
	}
	if _, ok := p.fcbPathSnapshot[fcb]; ok {
		p.fcbPathSnapshot[fcb] = file
		return
	}
	p.fcbPathResolver.Add(fcb, file)
}

// refreshFCB updates the file of the known FCB when the file object is closed. A file
// that is only opened and mapped has no other event with both pointers.
func (p *Probe) refreshFCB(fcb, object uint64) {
	file, ok := p.filePathResolver[object]
	if !ok {
		return
	}
	if _, ok := p.fcbPathSnapshot[fcb]; ok || p.fcbPathResolver.Contains(fcb) {
		p.setFileByFCB(fcb, file)
	}
	if p.mmapPathResolver.Contains(fcb) {
		p.mmapPathResolver.Add(fcb, file)
	}
}

// resolveKCBPath obeys a straightforward algorithm to connect relative
// key names to their root keys. If the KCB is equal to zero we have a
// full key name and don't have to go further resolving the missing part.
// Otherwise, we have to lookup existing KCBs to try find the matching base
// key name and concatenate its relative path.
func (p *Probe) resolveKCBPath(rec *etw.EventRecord) string {
	kcb := rec.ReadUint64(16)
	pathUTF16 := rec.ConsumeRawUTF16String(24)
	if kcb == 0 {
		path, ok := p.kcbPathStringCache.Lookup(pathUTF16)
		if !ok {
			path = key.Format(utf16.Decode(pathUTF16))
			p.kcbPathStringCache.Add(pathUTF16, path)
		}
		return path
	}

	if base, exists := p.kcbPathResolver[kcb]; exists {
		if base.formatted {
			return utf16.DecodePrefixed(base.path, pathUTF16)
		}
		return key.Format(base.path + `\` + utf16.Decode(pathUTF16))
	}

	p.stats.KCBUnresolved.Add(1)
	return utf16.Decode(pathUTF16)
}

// kcbPath is the registry path of a KCB, which relative key names and value
// names are appended to. The path is formatted once when the KCB is created,
// unless the name can change the formatted root.
type kcbPath struct {
	path      string // the formatted path with a trailing separator, or the native path
	formatted bool
}

func newKCBPath(native string) kcbPath {
	if prefix, ok := key.FormatPrefix(native); ok {
		return kcbPath{path: prefix, formatted: true}
	}
	return kcbPath{path: native}
}

// addIODevice registers the name of the created device object. Unnamed device
// objects are never targeted by I/O control events, so they are skipped.
func (p *Probe) addIODevice(rec *etw.EventRecord) {
	deviceName, _ := rec.ReadCountedUTF16(8)
	if len(deviceName) > 0 {
		p.deviceStore.Add(deviceName)
	}
}

// resolveIODevice sets the name of the device object targeted by the I/O
// control request. The event identifies the device by the hash and the byte
// length of its tail name.
func (p *Probe) resolveIODevice(rec *etw.EventRecord, evt *event.Event) {
	hash := rec.ReadUint64(20)
	size := rec.ReadUint32(28)
	if dev, ok := p.deviceStore.Lookup(hash, size); ok {
		evt.SetParam(params.DeviceName, params.Str(dev))
		return
	}
	p.stats.IODevicesUnresolved.Add(1)
}

// linkCallstack hands the callstack carried by a StackWalk event over to the
// linker, which connects it with the event that triggered it. The stack walk
// itself is never dispatched. The linker owns the return addresses from now on,
// because the pipeline recycles the event once the handler returns.
func (p *Probe) linkCallstack(evt *event.Event) {
	if p.linker == nil {
		return
	}
	ts := evt.Params.GetUint64(0)
	pid := evt.Params.GetUint32(1)
	tid := evt.Params.GetUint32(2)
	addrs := evt.Params.GetAddresses(3)
	p.linker.Link(ts, pid, tid, addrs)
}

// handleEvent runs on the pipeline goroutine. It updates the probe and snapshotter
// state according to the event type, attaches the process state, and dispatches
// the event. Events awaiting the callstack are handed to the linker, which
// dispatches them later. State only events are not dispatched unless a capture is
// in progress.
func (p *Probe) handleEvent(evt *event.Event) error {
	var pid uint32
	var err error
	switch evt.Type {
	case event.CreateFile:
		p.handleCreateFile(evt)
	case event.DeleteFile, event.RenameFile:
		p.handleModifyFile(evt)
	case event.StackWalk:
		p.linkCallstack(evt)
		return nil
	case event.MapViewSectionRundown:
		p.addMmap(evt)
	case event.MapViewOfSection:
		p.addMmap(evt)
		p.resolveVAMapPID(evt)
	case event.UnmapViewOfSection:
		p.removeMmap(evt)
		p.resolveVAMapPID(evt)
	case event.CreateProcess, event.CreateProcessInternal, event.ProcessRundown, event.ProcessRundownInternal:
		err = p.addProcess(evt)
	case event.TerminateProcess:
		p.removeProcess(evt)
	case event.CreateThread, event.ThreadRundown:
		pid = evt.Params.GetPid()
		p.addThread(evt)
	case event.TerminateThread:
		pid = evt.Params.GetPid()
		p.removeThread(evt)
	case event.OpenProcess, event.OpenThread:
		pid = evt.Params.GetPid()
	case event.LoadModule, event.ModuleRundown, event.LoadModuleInternal:
		p.addModule(evt)
	case event.UnloadModule:
		p.removeModule(evt)
	case event.RegSetValue, event.RegSetValueInternal:
		err = p.handleRegSetValue(evt)
	case event.VirtualAlloc:
		p.handleVirtualAlloc(evt)
		pid = evt.Params.GetPid()
	case event.VirtualFree:
		pid = evt.Params.GetPid()
	case event.Accept, event.Connect, event.Send, event.Recv, event.Reconnect, event.Disconnect, event.Retransmit:
		p.resolvePortName(evt)
	}

	if p.linker != nil {
		// Run periodic callstack flush
		p.linker.doPeriodic(evt.Timestamp)
	}

	// State events can be bypassed in capture mode
	if evt.Type.OnlyState() && !p.config.IsCaptureSet() {
		return nil
	}

	// Associate process state with the event
	proc, exists := p.psnap.Find(evt.PID)
	if !exists {
		p.psnap.Put(proc)
	}
	if evt.PS == nil {
		evt.PS = proc
	}

	if p.config.EventSource.HasDropProcess(proc) {
		p.stats.EventsExcluded.Add(1)
		return nil
	}

	if pid != 0 && pid != sys.InvalidProcessID {
		// Resolve process name/executable from process id
		if proc := p.psnap.FindAndPut(pid); proc != nil {
			evt.SetParam(params.Exe, params.Str(proc.Exe))
			evt.SetParam(params.ProcessName, params.Str(proc.Name))
		}
	}

	if p.config.EventSource.StackEnrichment && evt.Type.WaitStack() && !evt.Params.Contains(params.Callstack) {
		if paired := p.linker.Put(evt); paired != nil {
			return p.dispatchEvent(paired)
		}
		// The linker dispatches it when its stack walk arrives
		// or without the callstack when the wait interval expires
		return nil
	}

	return errors.Join(p.dispatchEvent(evt), err)
}

// dispatchEvent sends the event to all handlers, in registration order, and then
// to the consumers interested in its type. The first handler error stops the
// dispatching.
func (p *Probe) dispatchEvent(evt *event.Event) error {
	if err := p.sendEventToHandlers(evt); err != nil {
		return err
	}
	if err := p.sendEventToConsumers(evt); err != nil {
		return err
	}
	return nil
}

// isDuplicateRundown reports whether the rundown event describes an entity that
// is already in the process snapshot. The snapshot is the single source of truth,
// so no separate bookkeeping is needed and entries disappear with their process.
func (p *Probe) isDuplicateRundown(evt *event.Event) bool {
	proc, ok := p.psnap.Contains(evt.Params.GetPid())
	if !ok {
		return false
	}
	switch evt.Type {
	case event.ProcessRundown:
		return proc.IsCreatedFromSystemLogger
	case event.ThreadRundown:
		tid := evt.Params.GetTid()
		return proc.FindThread(tid) != nil
	case event.ModuleRundown:
		addr := va.Address(evt.Params.GetUint64ByName(params.ModuleBase))
		return proc.FindModuleByAddr(addr) != nil
	}
	return false
}

// addProcess registers the process in the snapshotter. Unless the event only
// enriches the internal state, it is also decorated with the executable path,
// start time, and the user and token attributes of the process.
func (p *Probe) addProcess(evt *event.Event) error {
	if p.isDuplicateRundown(evt) {
		return nil
	}
	if evt.IsCreateProcessInternal() || evt.IsProcessRundownInternal() {
		return p.psnap.AddProcess(ps.DefaultMapper().Proc(evt))
	}

	proc := ps.DefaultMapper().Proc(evt)
	err := p.psnap.AddProcess(proc)

	cmndline := cmdline.New(evt.GetParamAsString(params.Cmdline)).
		// get rid of leading/trailing quotes in the executable path
		CleanExe().
		// expand all variations of the SystemRoot environment variable
		ExpandSystemRoot().
		// some system processes are reported without the path in the command line,
		// but we can expand the path from the SystemRoot environment variable
		CompleteSysProc(evt.GetParamAsString(params.ProcessName))

	exe := cmndline.Exeline()
	if exe == "" {
		exe = evt.GetParamAsString(params.ProcessName)
	}

	// set executable path parameter
	if proc.Exe != "" {
		evt.SetParam(params.Exe, params.Str(proc.Exe))
	} else {
		evt.SetParam(params.Exe, params.Str(exe))
	}

	// set process start time
	if !proc.StartTime.IsZero() {
		evt.SetParam(params.StartTime, params.Timestamp(proc.StartTime))
	} else {
		evt.SetParam(params.StartTime, params.Timestamp(evt.Time()))
	}

	if proc.Username != "" {
		evt.SetParam(params.Username, params.Str(proc.Username))
	}
	if proc.Domain != "" {
		evt.SetParam(params.Domain, params.Str(proc.Domain))
	}

	if proc.TokenIntegrityLevel != "" {
		evt.SetParam(params.ProcessTokenIsElevated, params.Boolean(proc.IsTokenElevated))
		evt.SetParam(params.ProcessTokenIntegrityLevel, params.Bin(sys.RidStringToSIDBytes(proc.TokenIntegrityLevel)))
	}
	if proc.TokenElevationType != "" {
		evt.SetParam(params.ProcessTokenElevationType, params.U32(params.StringToElevationType(proc.TokenElevationType)))
	}

	return err
}

// removeProcess removes the terminated process from the snapshotter.
func (p *Probe) removeProcess(evt *event.Event) {
	p.regionProber.Remove(evt.Params.GetPid())
	p.psnap.RemoveProcess(evt.Params.GetPid())
}

// addThread adds the thread to the state of its process.
func (p *Probe) addThread(evt *event.Event) {
	if !p.isDuplicateRundown(evt) {
		p.psnap.AddThread(ps.DefaultMapper().Thread(evt))
	}
}

// removeThread removes the terminated thread from the state of its process.
func (p *Probe) removeThread(evt *event.Event) {
	pid := evt.Params.GetPid()
	tid := evt.Params.GetTid()
	p.psnap.RemoveThread(pid, tid)
}

// resolveVAMapPID assigns the event to the process that maps or unmaps the view. The
// kernel logs it from the address space of the target process, so the event header
// has the pid of the target, but the thread of the caller. The process id parameter
// always identifies the target.
func (p *Probe) resolveVAMapPID(evt *event.Event) {
	// the kernel populates the new process before it has an id
	if evt.PID == 0 {
		return
	}
	if pid, ok := p.psnap.FindThreadOwner(evt.Tid); ok {
		evt.PID = pid
	}
}

// addModule adds the module to the process state. For events other than the
// internal module load, it also records or requests the verification of the
// module signature and queues the resolution of the module file metadata.
func (p *Probe) addModule(evt *event.Event) {
	if p.isDuplicateRundown(evt) {
		return
	}
	p.psnap.AddModule(ps.DefaultMapper().Module(evt))

	if evt.IsLoadModuleInternal() {
		return
	}

	typ := signature.Type(evt.GetParamAsUint32(params.ModuleSignatureType))
	lvl := signature.Level(evt.GetParamAsUint32(params.ModuleSignatureLevel))

	// Code Integrity successfully validated the file's trust chain.
	// The signature level WINDOWS and WINDOWS_TCB describes the trust
	// level assigned after verification.
	// A file can reach the WINDOWS signing level through either an
	// embedded PE Authenticode signature or a catalog signature
	// where the file hash lives in a trusted .cat file.
	// Trusted signatures are automatically pushed to the store. On
	// the contrary, signature verification is delegated to the async
	// workers
	key := evt.SignatureKey()
	if signature.IsTrusted(typ, lvl) {
		p.signatureStore.PutSignature(key, typ, lvl)
	} else {
		p.signatureStore.DoRequestAsync(key)
	}

	// request module file metadata by queueing async work
	p.fileMetaStore.DoRequestAsync(evt.GetParamAsString(params.ModulePath), evt.IsModuleRundown())
}

// removeModule removes the unloaded module from the process state. The process
// that generated the event is assumed if the process id parameter is zero.
func (p *Probe) removeModule(evt *event.Event) {
	pid := evt.Params.GetPid()
	addr := evt.Params.GetAddressByName(params.ModuleBase)
	if pid == 0 {
		pid = evt.PID
	}
	p.psnap.RemoveModule(pid, addr)
}

// addMmap adds the mapped view of section to the process state.
func (p *Probe) addMmap(evt *event.Event) {
	if evt.Type == event.MapViewSectionRundown {
		p.stats.MmapRundowns.Add(1)
	}
	// the kernel maps ntdll into the new process before the process has
	// an id. Such views would pile up in the state of the idle process
	if !p.config.EventSource.TrackMmaps || evt.Params.GetPid() == 0 {
		return
	}
	p.psnap.AddMmap(ps.DefaultMapper().Mmap(evt))
}

// removeMmap removes the unmapped view of section from the process state.
func (p *Probe) removeMmap(evt *event.Event) {
	if !p.config.EventSource.TrackMmaps {
		return
	}
	addr := evt.Params.GetAddress(0)
	p.psnap.RemoveMmap(evt.Params.GetPid(), addr)
}

// handleCreateFile invalidates the cached metadata and signature of files being
// overwritten, and requests the metadata of successfully created files.
func (p *Probe) handleCreateFile(evt *event.Event) {
	// Invalidate signature cache / file metadata
	if evt.IsOverwriteDisposition() {
		path := evt.GetParamAsString(params.FilePath)
		p.fileMetaStore.RemoveFile(path)
		p.signatureStore.RemoveSignature(path)
	}
	// Start async file metadata resolution
	if evt.IsCreateDisposition() && evt.IsSuccess() {
		p.fileMetaStore.DoRequestDeferred(evt.GetParamAsString(params.FilePath))
	}
}

// handleModifyFile invalidates the cached metadata and signature of deleted or
// renamed files.
func (p *Probe) handleModifyFile(evt *event.Event) {
	path := evt.GetParamAsString(params.FilePath)
	if path != "" {
		p.fileMetaStore.RemoveFile(path)
		p.signatureStore.RemoveSignature(path)
	}
}

// handleRegSetValue completes the RegSetValue event with the type and data of the
// written value. The internal event of the Kernel Registry provider carries the
// captured data and is held until the matching NT Kernel Logger event arrives. If
// there is no captured data, the value is read back through the registry API.
func (p *Probe) handleRegSetValue(evt *event.Event) error {
	if evt.IsRegSetValueInternal() {
		// Park the internal RegSetValue event until the public
		// RegSetValue event for the same pid/value shows up
		k := pair.New(evt.PID, evt.GetParamAsString(params.RegValue))
		p.enqueuedRegSetValues.Add(k, evt.Clone())
		return nil
	}

	// The path already ends with the name of the value. The name of a default
	// value is empty, and its path is the one of the key without a separator.
	path := evt.Params.GetStringByName(params.RegPath)
	if evt.Params.GetStringByName(params.RegValue) == "" {
		path = strings.TrimSuffix(path, `\`)
		evt.SetParam(params.RegPath, params.Str(path))
	}

	// Returns and removes the matching parked internal event
	// or fallbacks to registry API if there is nothing to grab.
	// Previously stored event is popped from the LRU cache.
	k := pair.New(evt.PID, evt.GetParamAsString(params.RegValue))
	if v, ok := p.enqueuedRegSetValues.Peek(k); ok {
		if v.Params.Contains(params.RegValueType) {
			evt.SetParam(params.RegValueType, v.Params.ValueByName(params.RegValueType))
		}
		if v.Params.Contains(params.RegData) {
			evt.SetParam(params.RegData, v.Params.ValueByName(params.RegData))
		}
		p.enqueuedRegSetValues.Remove(k)
		p.stats.RegistryDataCompletions.Add(1)
		return nil
	}

	// Try to read captured data from userspace
	p.stats.RegistryDataReads.Add(1)
	typ, val, err := key.ReadValue(path, evt.GetParamAsString(params.RegValue))
	if err != nil {
		// Sandboxed hives such as \Registry\WC have no root that the registry
		// API can address. That is unreadable by design, not broken, so emit
		// the event without the value the way a missing or access-denied value
		// is already handled below. Failed set value operations are also ignored
		if errors.Is(err, key.ErrInvalidRoot) || !evt.IsSuccess() {
			return nil
		}
		errno, ok := err.(windows.Errno)
		if ok && (errno.Is(os.ErrNotExist) || err == windows.ERROR_ACCESS_DENIED) {
			return nil
		}
		return fmt.Errorf("unable to read registry value %s : %v", path, err)
	}

	evt.SetParam(params.RegValueType, params.U32(typ))

	switch v := val.(type) {
	case string:
		evt.SetParam(params.RegData, params.Str(v))
	case []string:
		evt.SetParam(params.RegData, params.StrSlice(v))
	case []byte:
		evt.SetParam(params.RegData, params.Bin(v))
	case uint64:
		if typ == registry.DWORD {
			evt.SetParam(params.RegData, params.U32(uint32(v)))
		} else {
			evt.SetParam(params.RegData, params.U64(v))
		}
	}

	return nil
}

// handleVirtualAlloc queries the allocated memory region to set the page type and
// protection parameters.
func (p *Probe) handleVirtualAlloc(evt *event.Event) {
	// Retrieve info about the range of pages and enrich the event
	// with allocation protection options and the type of pages in
	// the allocated region. If the region is mapped, we try to find
	// the backing file name
	addr := evt.Params.GetUint64(0)
	region := p.regionProber.Query(evt.Params.GetPid(), addr)
	if region != nil {
		if region.IsMapped() {
			evt.SetParam(params.FilePath, params.Str(region.GetMappedFile()))
		}
		evt.Params.Set(4, params.U32(region.Type))
		evt.Params.Set(5, params.U32(region.Protect))
		evt.Params.Set(6, params.Str(region.ProtectMask()))
	}
}

// resolvePortName resolves the IANA service name for the particular port and transport protocol as
// per https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml.
func (*Probe) resolvePortName(evt *event.Event) {
	dport := evt.Params.GetUint16ByName(params.NetDport)
	sport := evt.Params.GetUint16ByName(params.NetSport)

	if evt.IsNetworkTCP() {
		if name, ok := ports.TCPPortNames[dport]; ok {
			evt.SetParam(params.NetDportName, params.Str(name))
		}
		if name, ok := ports.TCPPortNames[sport]; ok {
			evt.SetParam(params.NetSportName, params.Str(name))
		}
		return
	}

	if name, ok := ports.UDPPortNames[dport]; ok {
		evt.SetParam(params.NetDportName, params.Str(name))
	}
	if name, ok := ports.UDPPortNames[sport]; ok {
		evt.SetParam(params.NetSportName, params.Str(name))
	}
}

// Handle implements the pipeline sink. The pipeline recycles the event once
// Handle returns, so any event retained beyond that point must be cloned. Errors
// are reported through the error channel and dropped if the channel is full.
func (p *Probe) Handle(evt *event.Event) {
	p.stats.EventsProcessed.Add(1)
	if err := p.handleEvent(evt); err != nil {
		select {
		case p.errs <- err:
		default:
		}
	}
}

func (p *Probe) GetPipeline() *pipeline.Pipeline { return p.pipeline }

// New builds the new probe. The probe registers its watchdogs with the given
// supervisor on Start. The supervisor is optional.
func New(ctx context.Context, psnap ps.Snapshotter, config *config.Config, supervisor *health.Supervisor) (*Probe, error) {
	if psnap == nil {
		return nil, errors.New("probe: process snapshotter is required")
	}
	if config == nil {
		return nil, errors.New("probe: configuration is required")
	}

	ctx, cancel := context.WithCancel(ctx)

	p := &Probe{
		ctx:              ctx,
		cancelFunc:       cancel,
		psnap:            psnap,
		config:           config,
		errs:             make(chan error, 200),
		filePathResolver: make(map[uint64]FileInfo),
		fcbPathResolver:  expirable.NewLRU[uint64, FileInfo](3000, nil, time.Minute*10),
		fcbPathSnapshot:  make(map[uint64]FileInfo),
		// modules stay mapped for as long as their process runs, so they never expire.
		mmapPathResolver: expirable.NewLRU[uint64, FileInfo](8192, nil, 0),
		kcbPathResolver:  make(map[uint64]kcbPath),

		filePathStringCache: stringcache.New(),
		kcbPathStringCache:  stringcache.New(),

		enqueuedIORequests:    make(map[uint64]ioRequest, 100),
		enqueuedDeleteOnClose: make(map[uint64]ioRequest, 20),
		enqueuedRegSetValues:  expirable.NewLRU[pair.Pair[uint32, string], *event.Event](50, nil, time.Second*10),

		regionProber: va.NewRegionProber(),

		deviceStore: device.NewStore(),
		supervisor:  supervisor,

		signatureStore: signature.GetSignatures(),
		fileMetaStore:  fs.GetMetadataStore(),
		devMapper:      fs.GetDevMapper(),
	}
	p.processKiller = NewProcessKiller(NewProcessKillerOS(psnap))
	p.firewall = NewNetworkFirewall()

	pipeConfig := pipeline.DefaultConfig(2)
	pipeConfig.Lag = pipelineLag(config.EventSource)
	pipeConfig.MaxLag = pipeConfig.Lag + pipelineBacklog
	pipeConfig.Slack = pipelineSlack
	pipeConfig.Sink = p
	pipeConfig.Health = []health.Option{health.WithPressure(health.PressureConfig{Counters: p.consumerLoad})}
	pipeConfig.OnPanic = p.onSinkPanic

	var err error
	p.pipeline, err = pipeline.New(pipeConfig)
	if err != nil {
		return nil, err
	}

	p.userTrace = newTrace(libetw.NewUserTrace(config), pipeline.SourceUser, health.UserTrace, p)
	p.kernelTrace = newTrace(libetw.NewKernelTrace(config), pipeline.SourceKernel, health.KernelTrace, p)

	if config.EventSource.StackEnrichment {
		p.linker = NewCallstackLinker(p)
	}

	store := p.deviceStore
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		store.Run(p.ctx, func(err error) {
			if err != nil {
				p.stats.IODevicesLoadFailures.Add(1)
			}
			p.stats.IODevicesLoaded.Store(uint32(store.Len()))
		})
	}()

	p.stats.ExpvarPublish()
	p.pipeline.ExpvarPublish()

	return p, nil
}
