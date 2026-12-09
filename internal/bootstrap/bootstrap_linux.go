//go:build linux

/*
 * Copyright 2021-2022 by Nedim Sabic Sabic
 * Copyright 2026 by Mostafa Moradian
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

package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"

	"github.com/rabbitstack/fibratus/pkg/aggregator"
	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/api"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/probe"
	"github.com/rabbitstack/fibratus/pkg/ps"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/rabbitstack/fibratus/pkg/util/multierror"
	"github.com/rabbitstack/fibratus/pkg/util/signals"
	"github.com/rabbitstack/fibratus/pkg/util/version"
	log "github.com/sirupsen/logrus"
)

// instanceSocket is an abstract UNIX domain socket name. Binding it acts as
// a kernel-wide mutex that is released automatically when the process
// terminates, so no filesystem cleanup is required.
const instanceSocket = "@fibratus"

// ErrAlreadyRunning signals a Fibratus process is already running.
var ErrAlreadyRunning = errors.New("an instance of Fibratus process is already running in the system")

// App centralizes the core building blocks responsible
// for event acquisition, rule engine initialization,
// and event routing to the output sinks.
type App struct {
	config   *config.Config
	probe    *probe.Probe
	engine   *rules.Engine
	psnap    ps.Snapshotter
	agg      *aggregator.BufferedAggregator
	signals  chan struct{}
	instance net.Listener
	server   *api.Server
}

// Option enables changing the behaviour of the bootstrap application.
type Option func(*opts)

type opts struct {
	installSignals bool
}

// WithSignals installs signal handlers.
func WithSignals() Option {
	return func(o *opts) {
		o.installSignals = true
	}
}

// NewApp constructs a new bootstrap application with the specified configuration
// and a list of options.
func NewApp(cfg *config.Config, options ...Option) (*App, error) {
	if err := InitConfigAndLogger(cfg); err != nil {
		return nil, err
	}
	var o opts
	var sigs chan struct{}
	for _, opt := range options {
		opt(&o)
	}
	if o.installSignals {
		sigs = signals.Install()
	}

	psnap := ps.NewSnapshotter()

	var engine *rules.Engine
	var rs *config.RulesCompileResult
	if cfg.Filters != nil && cfg.Filters.Rules.Enabled && !cfg.ForwardMode && !cfg.IsCaptureSet() && !cfg.IsFilamentSet() {
		engine = rules.NewEngine(psnap, cfg)
		var err error
		rs, err = engine.Compile()
		if err != nil {
			return nil, err
		}
		if rs != nil {
			log.Infof("rules compile summary: %s", rs)
		}
	} else {
		log.Info("rule engine is disabled")
	}

	server, err := api.NewServer(cfg)
	if err != nil {
		return nil, err
	}

	probe, err := probe.New(context.Background(), psnap, cfg)
	if err != nil {
		return nil, err
	}
	if err := probe.Init(rs); err != nil {
		return nil, err
	}

	return &App{
		config:  cfg,
		probe:   probe,
		engine:  engine,
		psnap:   psnap,
		signals: sigs,
		server:  server,
	}, nil
}

// Run configures the event handlers and consumers and starts the probe.
func (f *App) Run(args []string) error {
	if f.probe == nil {
		panic("probe is nil")
	}
	cfg := f.config

	if cfg.IsFilamentSet() {
		return fmt.Errorf("filaments are not supported on Linux")
	}

	if !f.isSingleInstance() {
		return ErrAlreadyRunning
	}

	log.Infof("bootstrapping with pid %d. Version: %s", os.Getpid(), version.Get())
	log.Infof("configuration options: %s", cfg.Print())

	// the filter given in the CLI argument is attached to the eval event handler
	fltr, err := filter.NewFromCLI(args, cfg)
	if err != nil {
		return err
	}
	if fltr != nil {
		f.probe.AddEventHandler(filter.NewEvalEventHandler(fltr))
	}
	if f.engine != nil {
		f.probe.AddEventHandler(f.engine)
	}
	f.probe.SetApproverPlan(approverPlan(f.engine, fltr))

	f.agg, err = aggregator.NewBuffered(
		cfg.Aggregator,
		cfg.Output,
		cfg.Transformers,
		cfg.Alertsenders,
	)
	if err != nil {
		return err
	}
	// Events are forwarded to the outputs whenever the rule engine isn't
	// evaluating them, which is the case in forward and capture modes too
	if f.engine == nil {
		if err := f.probe.AddEventConsumer(f.agg); err != nil {
			return err
		}
	}

	f.server.Start()

	return f.probe.Start()
}

// approverPlan combines the in-kernel prefilters of the rule engine and the
// CLI filter. It returns nil if neither is present, which admits everything.
func approverPlan(engine *rules.Engine, fltr filter.Filter) *filter.ApproverPlan {
	var plans []*filter.ApproverPlan
	if engine != nil {
		plans = append(plans, engine.ApproverPlan())
	}
	if fltr != nil {
		plans = append(plans, filter.PlanFromFilter(fltr))
	}
	if len(plans) == 0 {
		return nil
	}
	return filter.Union(plans...)
}

// Wait waits for the app to receive the termination signal.
func (f *App) Wait() {
	if f.signals != nil {
		<-f.signals
	}
}

// Shutdown is responsible for tearing down everything gracefully.
func (f *App) Shutdown() error {
	errs := make([]error, 0)
	// closing the probe flushes the remaining events to the consumers
	if f.probe != nil {
		if err := f.probe.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if f.psnap != nil {
		if err := f.psnap.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if f.agg != nil {
		if err := f.agg.Stop(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := f.server.Stop(context.Background()); err != nil {
		errs = append(errs, err)
	}
	if err := alertsender.ShutdownAll(); err != nil {
		errs = append(errs, err)
	}
	if f.instance != nil {
		_ = f.instance.Close()
	}
	return multierror.Wrap(errs...)
}

// isSingleInstance checks if there is already an instance of Fibratus
// running in the system.
func (f *App) isSingleInstance() bool {
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "unix", instanceSocket)
	if err != nil {
		return false
	}
	f.instance = l
	return true
}
