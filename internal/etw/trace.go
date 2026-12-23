//go:build windows

/*
 * Copyright 2021-2022 by Nedim Sabic Sabic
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

package etw

import (
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/rabbitstack/fibratus/pkg/config"
	errs "github.com/rabbitstack/fibratus/pkg/errors"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/sys/etw"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
)

// callbackNext is the return callback value which indicates that callback execution should progress
const callbackNext = uintptr(1)

// EventCallback is the function alias for ETW callback.
type EventCallback func(*etw.EventRecord) error

// Trace is the essential building block for controlling
// trace sessions and configuring event consumers. Such
// operations include starting, stopping, and flushing
// trace sessions, and opening the trace for processing
// and event consumption. Trace can be configured to
// operate a single ETW provider, or it can act as a
// container for multiple provider sessions.
type Trace interface {
	// Start registers and starts an event tracing session.
	// The session remains active until the session is stopped,
	// the machine is restarted, or an error occurs that would
	// interrupt the session.
	Start() error

	// Stop stops the event tracing session. From this point events
	// are not longer delivered to the session tracing buffers.
	Stop() error

	// Open opens an ETW trace processing handle for consuming events
	// from an ETW real-time trace. It specifies the callbacks the consumer
	// wants to use to receive the events or trace buffer statistics. The
	// first callback function that receives buffer-related
	// statistics for each buffer ETW flushes. ETW calls this callback after
	// it delivers all the events in the buffer. The second callback function
	// that ETW calls for each event in the buffer.
	Open() error

	// Close closes a trace processing session that was initiated
	// with the etw.OpenTrace function. This method should be called
	// after the respective session processing worker is started.
	Close() error

	// Process delivers events from the ETW trace processing sessions
	// to the consumer. This method attempts to deliver events in order
	// based on the event's timestamp - it tries to deliver events oldest
	// to newest. In certain cases, events might deliver events out of order.
	// The current thread is blocked upon calling this method, so be sure
	// to spawn a dedicated goroutine and use the provided error channel to
	// stream any errors. When the native ETW event loop offloads the event
	// record it is forwarded to the specified event callback function.
	Process(EventCallback, chan error)

	// Flush causes an event tracing session to immediately deliver
	// buffered events for the specified session. By default, an event
	// tracing session will deliver events when the buffer is full,
	// the session's flusher timer expires, or the session is closed.
	Flush() error

	// CaptureState forces the provider to publish state information
	// such as rundown events.
	CaptureState() error

	// IsStarted indicates if the trace is started successfully.
	IsStarted() bool
	// IsRunning determines if the current trace is running.
	IsRunning() bool
	// Name returns the name of this tracing session.
	Name() string
	// Handle returns the trace control handle.
	Handle() etw.TraceHandle

	// Stats returns the channel that receives the session statistics.
	Stats() <-chan Stats
}

// trace encaplusates the main building blocks and operations
// that all trace implementations rely on.
type trace struct {
	// guid is the globally unique identifier for the
	// provider for which the session is started. Only
	// relevant for global kernel providers.
	guid windows.GUID

	// name represents the unique tracing session name.
	name string

	// controlHandle is the session handle returned by the
	// etw.StartTrace function. This handle is
	// used for subsequent calls to other API
	// functions, but also to indicate if the
	// trace was started successfully. In this
	// case the trace handle is different from
	// zero.
	controlHandle etw.TraceHandle
	// traceHandle is the trace processing handle obtained
	// after the call to etw.OpenTrace function.
	// This handle is later handed over to the
	// trace processing function to consume events
	// from the real-time tracing session.
	traceHandle etw.TraceHandle

	// config represents global configuration store
	config *config.Config

	// errs receives event consumer errors
	errs chan error

	// callback is callback function invoked on each ETW event
	callback EventCallback

	// eventCallback and bufferCallback are the native callback
	// trampolines. The runtime never frees them and caps their
	// number, so they are created once and reused when the session
	// is reopened after a restart.
	eventCallback  uintptr
	bufferCallback uintptr

	// stats receives the latest statistics sample
	stats  chan Stats
	sample StatsSample

	statsQuit chan struct{}
	statsDone chan struct{}
}

func newTraceBase(name string, guid windows.GUID, config *config.Config) trace {
	return trace{name: name, guid: guid, config: config, stats: make(chan Stats, 1)}
}

func (t *trace) Name() string            { return t.name }
func (t *trace) Handle() etw.TraceHandle { return t.controlHandle }
func (t *trace) IsStarted() bool         { return t.controlHandle.IsValid() }
func (t *trace) IsRunning() bool         { return etw.ControlTrace(0, t.name, t.guid, etw.Query) == nil }

func (t *trace) Stop() error {
	t.stopStats()
	return etw.StopTrace(t.name, t.guid)
}

func (t *trace) Flush() error {
	return etw.FlushTrace(t.name, t.guid)
}

func (t *trace) Open() error {
	if t.eventCallback == 0 {
		t.eventCallback = windows.NewCallback(t.processEventCallback)
		t.bufferCallback = windows.NewCallback(t.bufferStatsCallback)
	}
	logfile := etw.NewEventTraceLogfile(t.name)
	logfile.SetEventCallback(t.eventCallback)
	logfile.SetBufferCallback(t.bufferCallback)
	logfile.SetModes(etw.ProcessTraceModeRealtime | etw.ProcessTraceModeEventRecord)

	t.traceHandle = etw.OpenTrace(logfile)
	if !t.traceHandle.IsValid() {
		return fmt.Errorf("unable to open %s trace: %v", t.name, windows.GetLastError())
	}
	return nil
}

func (t *trace) Process(callback EventCallback, errs chan error) {
	if callback == nil {
		panic("event callback must be provided")
	}
	if errs == nil {
		panic("error channel must be provided")
	}
	t.errs = errs
	t.callback = callback
	if t.config.EventSource.BoostWorkerPriority {
		defer boostWorkerPriority(t.name)()
	}
	// the reader of errs may be gone at shutdown, so never block the exit
	select {
	case t.errs <- etw.ProcessTrace(t.traceHandle):
	default:
	}
}

// boostWorkerPriority locks the goroutine to its thread and raises the thread
// priority above normal. ProcessTrace runs the event callbacks on the thread
// that calls it, so the thread competes better with the host's workloads and
// drains the session buffers before they fill. The returned function restores
// the priority and unlocks the thread.
func boostWorkerPriority(name string) func() {
	runtime.LockOSThread()
	thread := windows.CurrentThread()
	prev, err := sys.GetThreadPriority(thread)
	if err == nil {
		err = sys.SetThreadPriority(thread, sys.ThreadPriorityAboveNormal)
	}
	if err != nil {
		runtime.UnlockOSThread()
		log.Warnf("unable to raise the priority of the %s trace consumer thread: %v", name, err)
		return func() {}
	}
	return func() {
		if err := sys.SetThreadPriority(thread, prev); err != nil {
			// staying locked ends the thread with the goroutine, so the
			// scheduler never gets a thread with a raised priority back
			log.Warnf("unable to restore the priority of the %s trace consumer thread: %v", name, err)
			return
		}
		runtime.UnlockOSThread()
	}
}

func (t *trace) Close() error {
	return etw.CloseTrace(t.traceHandle)
}

// processEventCallback is the event callback function signature that is called each time
// a new event is available on the session buffer. It does the heavy lifting of parsing incoming
// ETW events from raw data buffers, building the state machine, and pushing events to the channel.
func (t *trace) processEventCallback(r *etw.EventRecord) uintptr {
	if err := t.callback(r); err != nil {
		select {
		case t.errs <- err:
		default:
		}
	}
	return callbackNext
}

// bufferStatsCallback is periodically triggered by ETW subsystem for the purpose of reporting
// buffer statistics, such as the number of processed buffers.
func (t *trace) bufferStatsCallback(logfile *etw.EventTraceLogfile) uintptr {
	return callbackNext
}

// KernelTrace is responsible for starting and processing
// events from the global NT Kernel Logger session.
type KernelTrace struct {
	trace
	// stackExtensions manages stack tracing enablement.
	// For each event present in the stack identifiers,
	// the StackWalk event is published by the provider.
	stackExtensions  *StackExtensions
	kernelEventFlags etw.EventTraceFlags
}

// UserTrace is responsible for starting a private tracing
// sessions with both kernel and user space providers. Every
// provider forming part of the tracing session needs to be
// enabled before events are consumed.
type UserTrace struct {
	trace
	// Providers is the list of providers to be run inside
	// the tracing session. For each provider, the GUID,
	// keywords and other parameters can be specified.
	Providers []ProviderInfo
}

type opts struct {
	keywords               uint64
	level                  uint8
	captureState           bool
	captureCallstack       bool
	eventFilterDescriptors []etw.EventFilterDescriptor
}

// Option represents the option for the trace.
type Option func(o *opts)

// WithKeywords sets the bitmask of keywords that determine
// the categories of events for the provider to emit.
func WithKeywords(keywords uint64) Option {
	return func(o *opts) {
		o.keywords = keywords
	}
}

// WithLevel sets the maximum level of events for the provider
// to emit. Providers default to the informational level.
func WithLevel(level uint8) Option {
	return func(o *opts) {
		o.level = level
	}
}

// WithCaptureState indicates that the provider should
// emit its state information.
func WithCaptureState() Option {
	return func(o *opts) {
		o.captureState = true
	}
}

func WithCallstack(capture bool) Option {
	return func(o *opts) {
		o.captureCallstack = capture
	}
}

// WithEventFilterDescriptors assigns filters to be passed
// to the provider's enable callback function.
func WithEventFilterDescriptors(descriptors ...etw.EventFilterDescriptor) Option {
	return func(o *opts) {
		o.eventFilterDescriptors = descriptors
	}
}

// NewKernelTrace creates a new NT Kernel Logger trace.
func NewKernelTrace(config *config.Config) *KernelTrace {
	t := &KernelTrace{trace: newTraceBase(etw.KernelLoggerSession, etw.KernelTraceControlGUID, config), stackExtensions: NewStackExtensions(config.EventSource)}

	t.stackExtensions.EnableProcessCallstack()
	t.stackExtensions.EnableRegistryCallstack()
	t.stackExtensions.EnableFileCallstack()
	t.stackExtensions.EnableMemoryCallstack()

	t.kernelEventFlags = enableKernelFlags(config.EventSource)

	return t
}

// NewTrace creates a new trace that can host various ETW provider sessions.
// The providers to be run inside the session can be given in the last argument
// or added by the AddProvider method.
func NewUserTrace(config *config.Config, providers ...ProviderInfo) *UserTrace {
	t := &UserTrace{trace: newTraceBase(etw.SecurityTelemetrySession, windows.GUID{}, config), Providers: make([]ProviderInfo, 0)}
	t.Providers = providers
	return t
}

// AddProvider adds a new provider to the multi trace session
// with optional parameters that influence the provider.
func (t *UserTrace) AddProvider(guid windows.GUID, options ...Option) {
	var opts opts

	for _, opt := range options {
		opt(&opts)
	}

	p := ProviderInfo{
		GUID:                   guid,
		Keywords:               opts.keywords,
		Level:                  opts.level,
		EnableStacks:           opts.captureCallstack,
		CaptureState:           opts.captureState,
		eventFilterDescriptors: opts.eventFilterDescriptors,
	}

	t.Providers = append(t.Providers, p)
}

// HasProviders determines if this trace contains providers.
func (t *UserTrace) HasProviders() bool { return len(t.Providers) > 0 }

// Start starts the session and its statistics sampler.
func (t *KernelTrace) Start() error {
	if err := t.start(); err != nil {
		return err
	}
	t.startStats()
	return nil
}

func (t *KernelTrace) start() error {
	props := initEventTraceProps(t.config.EventSource)

	props.Wnode.GUID = t.guid
	props.EnableFlags = t.kernelEventFlags

	log.Debugf("starting kernel trace with %q event flags", props.EnableFlags)

	var err error
	t.controlHandle, err = etw.StartTrace(
		t.name,
		props,
	)

	if err != nil {
		if errors.Is(err, errs.ErrTraceAlreadyRunning) {
			log.Debugf("%s trace is already running. Trying to restart...", t.Name())
			if err := t.Stop(); err != nil {
				return err
			}
			time.Sleep(time.Millisecond * 100)

			props = initEventTraceProps(t.config.EventSource)
			props.Wnode.GUID = t.guid
			props.EnableFlags = t.kernelEventFlags

			t.controlHandle, err = etw.StartTrace(
				t.name,
				props,
			)
		}
	}

	if err != nil {
		return err
	}
	if !t.controlHandle.IsValid() {
		return errs.ErrInvalidTrace
	}

	handle := t.controlHandle

	// when we call `TraceSetInformation` with event empty group mask reserved for the
	// flags that are bitvectored into `EventTraceProperties` structure's `EnableFlags` field,
	// it will trigger the arrival of rundown events including open file objects and
	// registry keys that are very valuable for us to construct the initial snapshot of
	// these system resources and let us build the state machine
	sysTraceFlags := make([]etw.EventTraceFlags, 8)
	if err := etw.SetTraceSystemFlags(handle, sysTraceFlags); err != nil {
		log.Warnf("unable to set empty system flags: %v", err)
		return nil
	}

	// enable stack enrichment
	if t.config.EventSource.StackEnrichment {
		if err := etw.EnableStackTracing(handle, t.stackExtensions.EventIds()); err != nil {
			return fmt.Errorf("fail to enable kernel callstack tracing: %v", err)
		}
	}

	// call again to enable all kernel events
	sysTraceFlags[0] = t.kernelEventFlags
	return etw.SetTraceSystemFlags(handle, sysTraceFlags)
}

func (t *KernelTrace) SetKernelEventFlags(flags etw.EventTraceFlags) {
	t.kernelEventFlags = flags
}

// KernelEventFlags returns the flags the session is started with.
func (t *KernelTrace) KernelEventFlags() etw.EventTraceFlags { return t.kernelEventFlags }

func (*KernelTrace) CaptureState() error { return nil }

// Start starts the session and its statistics sampler.
func (t *UserTrace) Start() error {
	if err := t.start(); err != nil {
		return err
	}
	t.startStats()
	return nil
}

// props builds the session properties. The providers also write to the sessions
// of other programs. When one of those runs out of buffers, ETW drops the event
// from every session of the provider that isn't independent.
func (t *UserTrace) props() etw.EventTraceProperties {
	props := initEventTraceProps(t.config.EventSource)
	props.LogFileMode |= etw.EventTraceIndependentSessionMode
	return props
}

func (t *UserTrace) start() error {
	props := t.props()

	log.Debug("starting user trace session")

	var err error
	t.controlHandle, err = etw.StartTrace(
		t.name,
		props,
	)

	if err != nil {
		if errors.Is(err, errs.ErrTraceAlreadyRunning) {
			log.Debugf("%s trace is already running. Trying to restart...", t.Name())
			if err := t.Stop(); err != nil {
				return err
			}
			time.Sleep(time.Millisecond * 100)

			props = t.props()
			t.controlHandle, err = etw.StartTrace(
				t.name,
				props,
			)
		}
	}

	if err != nil {
		return err
	}
	if !t.controlHandle.IsValid() {
		return errs.ErrInvalidTrace
	}

	// For each provider in multi trace, the call to etw.EnableTrace is
	// needed to configure how an ETW provider publishes events to the
	// trace session.
	// For instance, if stack enrichment is enabled, it is necessary to
	// instruct the provider to emit stack addresses in the extended
	// data item section when writing events to the session buffers
	for _, provider := range t.Providers {
		switch {
		case provider.EnableStacks || provider.HasEventFilterDescriptors() || provider.Level != 0:
			opts := etw.EnableTraceOpts{
				WithStacktrace:         provider.EnableStacks,
				Level:                  provider.Level,
				EventFilterDescriptors: provider.eventFilterDescriptors,
			}
			if err := etw.EnableTraceWithOpts(provider.GUID, t.controlHandle, provider.Keywords, opts); err != nil {
				return err
			}
		default:
			if err := etw.EnableTrace(provider.GUID, t.controlHandle, provider.Keywords); err != nil {
				return err
			}
		}
	}

	return nil
}

func (t *UserTrace) CaptureState() error {
	for _, provider := range t.Providers {
		if !provider.CaptureState {
			continue
		}
		if err := etw.CaptureProviderState(provider.GUID, t.controlHandle); err != nil {
			return fmt.Errorf("unable to capture %s provider state: %v", provider.GUID, err)
		}
	}
	return nil
}

// initEventTraceProps builds the trace properties descriptor which
// influences the behaviour of event publishing to the trace session
// buffers.
func initEventTraceProps(c config.EventSourceConfig) etw.EventTraceProperties {
	pool := sizeBufferPool(c, runtime.NumCPU())
	log.Debugf("trace buffer pool: %d KB buffers, %d min, %d max", pool.size, pool.min, pool.max)

	flush := FlushTimer(c)
	mode := uint32(etw.ProcessTraceModeRealtime)
	timer := uint32(flush / time.Second)
	// ETW documents the timer in whole seconds. Only a sub-second interval
	// relies on the undocumented millisecond flag, so a whole second interval
	// stays on the documented path.
	if flush%time.Second != 0 {
		mode |= etw.EventTraceUseMsFlushTimer
		timer = uint32(flush / time.Millisecond)
	}

	return etw.EventTraceProperties{
		Wnode: etw.WnodeHeader{
			Flags:         etw.WnodeTraceFlagGUID,
			ClientContext: 2, // System time: The system time provides a time stamp that tracks changes to the system's clock
		},
		BufferSize:     pool.size,
		LogFileMode:    mode,
		MinimumBuffers: pool.min,
		MaximumBuffers: pool.max,
		FlushTimer:     timer,
	}
}

// minFlushTimer is the shortest flush interval. Shorter intervals mostly
// deliver near empty buffers and cost more than they save in latency.
const minFlushTimer = 100 * time.Millisecond

// FlushTimer returns how often the sessions flush their buffers. The
// configured interval is raised to 100 ms and truncated to milliseconds.
func FlushTimer(c config.EventSourceConfig) time.Duration {
	return max(c.FlushTimer, minFlushTimer).Truncate(time.Millisecond)
}
