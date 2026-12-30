//go:build windows

/*
 * Copyright 2021-2026 by Nedim Sabic Sabic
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

package app

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/rabbitstack/fibratus/internal/evasion"
	"github.com/rabbitstack/fibratus/pkg/aggregator"
	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/api"
	"github.com/rabbitstack/fibratus/pkg/cap"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/filament"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/fs"
	"github.com/rabbitstack/fibratus/pkg/handle"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/ps"
	"github.com/rabbitstack/fibratus/pkg/ruleengine"
	"github.com/rabbitstack/fibratus/pkg/rulemodel"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/rabbitstack/fibratus/pkg/symbolize"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/multierror"
	"github.com/rabbitstack/fibratus/pkg/util/signature"
	"github.com/rabbitstack/fibratus/pkg/yara"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/debug"
	"golang.org/x/sys/windows/svc/eventlog"
)

// ServiceName is the name under which the sensor is registered in the service control manager.
const ServiceName = "fibratus"

type opts struct {
	installSignals    bool
	setDebugPrivilege bool
	isCaptureReplay   bool
	handleSnapshotFn  handle.SnapshotBuildCompleted
}

// WithDebugPrivilege injects the SeDebugPrivilege in the process access token.
func WithDebugPrivilege() Option {
	return func(o *opts) {
		o.setDebugPrivilege = true
	}
}

// WithCaptureReplay denotes the capture file is being replayed.
func WithCaptureReplay() Option {
	return func(o *opts) {
		o.isCaptureReplay = true
	}
}

// WithHandleSnapshotFn sets the handle snapshotter completion function.
func WithHandleSnapshotFn(fn handle.SnapshotBuildCompleted) Option {
	return func(o *opts) {
		o.handleSnapshotFn = fn
	}
}

// Sensor is the detection engine that runs as a Windows service or in the
// foreground. It owns the probe, symbolizer, rule engine, evasion and YARA scanners.
type Sensor struct {
	*App
	symbolizer *symbolize.Symbolizer
	engine     *ruleengine.RuleEngine
	scanner    *yara.Scanner
	hsnap      handle.Snapshotter
	evtlog     debug.Log
}

// NewSensor constructs a new sensor with the specified configuration and options.
// The rule engine is compiled eagerly so a faulty rule fails the startup.
func NewSensor(cfg *config.Config, options ...Option) (*Sensor, error) {
	if err := initSensorConfig(cfg); err != nil {
		return nil, err
	}
	o := newOpts(options)
	if cfg.DebugPrivilege && o.setDebugPrivilege {
		sys.SetDebugPrivilege()
	}
	sigs := o.sigs()

	hsnap := handle.NewSnapshotter(cfg, o.handleSnapshotFn)
	psnap := ps.NewSnapshotter(hsnap, cfg)

	signature.InitStore()
	fs.InitMetadataStore()

	// the fatal exit tears down the sensor built below
	var s *Sensor
	supervisor := newSupervisor(func() error { return s.Shutdown() })
	app, err := newApp(cfg, psnap, sigs, supervisor)
	if err != nil {
		return nil, err
	}

	if cfg.Rules.Enabled || cfg.Yara.Enabled {
		app.alerts = alertsender.NewClient()
	}

	var engine *ruleengine.RuleEngine
	if cfg.Rules.Enabled {
		engine = ruleengine.NewRuleEngine(
			cfg.Rules,
			app.probe,
			ruleengine.WithModel(rulemodel.New(rulemodel.WithProcessSnapshotter(psnap))),
			ruleengine.WithRuleSetOptions(rules.WithEnabledFields(cfg.EventSource.IsFieldEnabled)),
			ruleengine.WithAlertSender(app.alerts),
			ruleengine.WithSupervisor(supervisor))
		// the engine applies the rule set to the probe, so the trace
		// sessions are configured for the events the rules need
		if err := engine.Start(context.Background(), nil); err != nil {
			return nil, err
		}
	} else {
		log.Info("rule engine is disabled")
	}

	if err := app.probe.Init(); err != nil {
		return nil, err
	}

	s = &Sensor{App: app, engine: engine, hsnap: hsnap}

	return s, nil
}

// Run registers the event handlers and consumers, and starts the probe.
func (s *Sensor) Run() error {
	if err := s.init(); err != nil {
		return err
	}

	// the symbolizer has to precede the rule engine
	// for the callstack to be available to the rules
	if s.config.EventSource.StackEnrichment {
		s.symbolizer = symbolize.NewSymbolizer(symbolize.NewDebugHelpResolver(s.config), s.psnap, s.config)
		s.probe.AddEventHandler(s.symbolizer)
	}
	if s.config.Evasion.Enabled {
		s.probe.AddEventHandler(evasion.NewScanner(s.config.Evasion))
	}
	if s.engine != nil {
		s.probe.AddEventHandler(s.engine)
	}
	if s.config.Yara.Enabled {
		scanner, err := yara.NewScanner(s.psnap, s.alerts, s.probe, s.config.Yara)
		if err != nil {
			return err
		}
		if err := s.probe.AddEventConsumer(scanner); err != nil {
			return err
		}
		if err := s.supervisor.Register(scanner.Watchdog(), health.Options{}); err != nil {
			return err
		}
		s.scanner = scanner
	}
	// rule actions emit alerts through the alert senders
	if err := alertsender.LoadAll(s.config.Alertsenders); err != nil {
		return err
	}
	if s.alerts != nil {
		s.alerts.Start()
	}
	if s.scanner != nil {
		s.scanner.Start()
	}

	s.server.Start()

	// the static drive mappings still resolve the paths if the registration fails
	if err := fs.GetDevMapper().Watch(); err != nil {
		log.Warn(err)
	}

	if err := s.probe.Start(); err != nil {
		return err
	}
	s.startSupervisor(context.Background())

	return nil
}

// RunService runs the sensor under the control of the service control manager.
// It blocks until the service is stopped.
func (s *Sensor) RunService() error {
	evtlog, err := eventlog.Open(ServiceName)
	if err != nil {
		return err
	}
	defer func() { _ = evtlog.Close() }()
	s.evtlog = evtlog

	err = svc.Run(ServiceName, s)
	if err != nil {
		log.Error(err)
		_ = evtlog.Error(0xc0000008, err.Error())
	}
	return err
}

// Execute implements the svc.Handler interface.
func (s *Sensor) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}
	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	if err := s.Run(); err != nil {
		_ = s.evtlog.Error(0xc000000B, err.Error())
		_ = s.Shutdown()
		changes <- svc.Status{State: svc.Stopped}
		return false, 1
	}

loop:
	for {
		c := <-r
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
			time.Sleep(100 * time.Millisecond)
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			break loop
		}
	}

	changes <- svc.Status{State: svc.StopPending}
	_ = s.Shutdown()
	changes <- svc.Status{State: svc.Stopped}

	return true, 0
}

// Shutdown is responsible for tearing down everything gracefully.
func (s *Sensor) Shutdown() error {
	if s.engine != nil {
		s.engine.Stop()
	}
	if s.symbolizer != nil {
		s.symbolizer.Close()
	}
	errs := s.closeScanner()
	errs = append(errs, s.close()...)
	if err := fs.GetDevMapper().Unwatch(); err != nil {
		errs = append(errs, err)
	}
	if s.hsnap != nil {
		if err := s.hsnap.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := handle.CloseTimeout(); err != nil {
		errs = append(errs, err)
	}

	signature.GetSignatures().Close()
	fs.GetMetadataStore().Close()

	return multierror.Wrap(errs...)
}

// closeScanner ends the YARA scanner. The scans that are left are dropped.
func (s *Sensor) closeScanner() []error {
	if s.scanner == nil {
		return nil
	}
	if err := s.scanner.Close(); err != nil {
		return []error{err}
	}
	return nil
}

// CLI is the interactive application. It streams the event flow to the output
// sinks, runs filaments, and writes or reads the capture files.
type CLI struct {
	*App
	symbolizer *symbolize.Symbolizer
	hsnap      handle.Snapshotter
	filament   filament.Filament
	agg        *aggregator.BufferedAggregator
	writer     cap.Writer
	reader     cap.Reader
}

// NewCLI constructs a new CLI application with the specified configuration and
// options. The configuration is passed from individual command work functions.
func NewCLI(cfg *config.Config, options ...Option) (*CLI, error) {
	if err := initSensorConfig(cfg); err != nil {
		return nil, err
	}
	o := newOpts(options)
	if cfg.DebugPrivilege && o.setDebugPrivilege {
		sys.SetDebugPrivilege()
	}
	sigs := o.sigs()

	if o.isCaptureReplay {
		server, err := api.NewServer(cfg)
		if err != nil {
			return nil, err
		}
		reader, err := cap.NewReader(cfg.CapFile, cfg)
		if err != nil {
			return nil, err
		}
		return &CLI{
			App:    &App{config: cfg, server: server, signals: sigs},
			reader: reader,
		}, nil
	}

	hsnap := handle.NewSnapshotter(cfg, o.handleSnapshotFn)
	psnap := ps.NewSnapshotter(hsnap, cfg)

	signature.InitStore()
	fs.InitMetadataStore()

	app, err := newApp(cfg, psnap, sigs, nil)
	if err != nil {
		return nil, err
	}
	if err := app.probe.Init(); err != nil {
		return nil, err
	}

	return &CLI{App: app, hsnap: hsnap}, nil
}

// Run opens the event source to start consuming events. Depending on whether
// the filament is provided, this method will either spin up a filament or set up
// the aggregator to start forwarding events to the output sinks.
func (c *CLI) Run(args []string) error {
	if err := c.init(); err != nil {
		return err
	}

	// build the filter from the CLI argument. If we got
	// a valid expression the filter is attached to the
	// the eval event handler
	fltr, err := filter.NewFromCLI(args, filter.WithPSnapshotter(c.psnap))
	if err != nil {
		return err
	}

	// The filament runs the Python main thread in a new goroutine.
	// Otherwise, the aggregator grabs the events from the queue,
	// assembles them into batches and hands over to output sinks.
	if c.config.IsFilamentSet() {
		c.filament, err = filament.New(c.config.Filament.Name, c.psnap, c.hsnap, c.config)
		if err != nil {
			return err
		}
		if err := c.probe.AddEventConsumer(c.filament); err != nil {
			return err
		}

		go func() {
			if err := c.filament.Run(); err != nil {
				log.Errorf("filament failed: %v", err)
				c.stop()
			}
		}()
	} else {
		if c.config.EventSource.StackEnrichment {
			c.symbolizer = symbolize.NewSymbolizer(symbolize.NewDebugHelpResolver(c.config), c.psnap, c.config)
			c.probe.AddEventHandler(c.symbolizer)
		}
		if fltr != nil {
			c.probe.AddEventHandler(filter.NewEvalEventHandler(fltr))
		}
		c.agg, err = aggregator.NewBuffered(
			c.config.Aggregator,
			c.config.Output,
			c.config.Transformers,
		)
		if err != nil {
			return err
		}
		if err := c.probe.AddEventConsumer(c.agg); err != nil {
			return err
		}
	}

	c.server.Start()

	return c.probe.Start()
}

// WriteCapture writes the event stream to the capture file.
func (c *CLI) WriteCapture(args []string) error {
	if c.probe == nil {
		panic("probe is nil")
	}

	if err := c.init(); err != nil {
		return err
	}

	fltr, err := filter.NewFromCLI(args, filter.WithPSnapshotter(c.psnap))
	if err != nil {
		return err
	}
	c.writer, err = cap.NewWriter(c.config.CapFile, c.psnap, c.hsnap)
	if err != nil {
		return err
	}
	if fltr != nil {
		c.writer.SetFilter(fltr)
	}

	if err := c.probe.AddEventConsumer(c.writer); err != nil {
		return err
	}

	c.server.Start()

	return c.probe.Start()
}

// ReadCapture reconstructs the event stream from the capture file.
func (c *CLI) ReadCapture(ctx context.Context, args []string) error {
	if c.reader == nil {
		panic("reader is nil")
	}
	fltr, err := filter.NewFromCLI(args, filter.WithPSnapshotter(c.psnap))
	if err != nil {
		return err
	}
	c.hsnap, c.psnap, err = c.reader.RecoverSnapshotters()
	if err != nil {
		return err
	}

	if c.config.IsFilamentSet() {
		c.filament, err = filament.New(c.config.Filament.Name, c.psnap, c.hsnap, c.config)
		if err != nil {
			return err
		}
		if c.filament.Filter() != nil {
			// filament filter overrides CLI filter
			c.reader.SetFilter(c.filament.Filter())
		} else if fltr != nil {
			c.reader.SetFilter(fltr)
		}
		// returns the channel where events are read from the cap
		evts, errs := c.reader.Read(ctx)
		go func() {
			for {
				select {
				case evt := <-evts:
					if err := c.filament.HandleEvent(evt); err != nil {
						select {
						case errs <- err:
						default:
						}
					}
				case err := <-errs:
					log.Warnf("capture replay: %v", err)
				}
			}
		}()
		go func() {
			defer c.filament.Close()
			if err := c.filament.Run(); err != nil {
				log.Errorf("filament failed: %v", err)
				c.stop()
			}
		}()
	} else {
		if fltr != nil {
			c.reader.SetFilter(fltr)
		}

		c.agg, err = aggregator.NewBuffered(
			c.config.Aggregator,
			c.config.Output,
			c.config.Transformers,
		)
		if err != nil {
			return err
		}

		evts, errs := c.reader.Read(ctx)

		go func() {
			for {
				select {
				case evt := <-evts:
					if err := c.agg.HandleEvent(evt); err != nil {
						select {
						case errs <- err:
						default:
						}
					}
				case err := <-errs:
					log.Warnf("capture replay: %v", err)
				}
			}
		}()
	}
	c.server.Start()
	return nil
}

// Shutdown is responsible for tearing down everything gracefully.
func (c *CLI) Shutdown() error {
	if c.symbolizer != nil {
		c.symbolizer.Close()
	}
	errs := c.close()
	if c.hsnap != nil {
		if err := c.hsnap.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.filament != nil {
		if err := c.filament.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.writer != nil {
		if err := c.writer.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.reader != nil {
		if err := c.reader.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if c.agg != nil {
		if err := c.agg.Stop(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := handle.CloseTimeout(); err != nil {
		errs = append(errs, err)
	}

	signature.GetSignatures().Close()
	fs.GetMetadataStore().Close()

	return multierror.Wrap(errs...)
}

// singleInstance ensures there is a single instance of the Fibratus process
// running in the system. This is accomplished by creating a global event object.
// If such an object already exists, Fibratus process is already running.
func singleInstance() (io.Closer, error) {
	name, err := windows.UTF16PtrFromString("Global\\Fibratus")
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateEvent(nil, 0, 0, name)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		_ = windows.CloseHandle(h)
		return nil, ErrAlreadyRunning
	}
	if err != nil {
		return nil, err
	}
	return HandleCloser(h), nil
}

// HandleCloser disposes the global fibratus event object.
type HandleCloser windows.Handle

func (c HandleCloser) Close() error { return windows.CloseHandle(windows.Handle(c)) }
