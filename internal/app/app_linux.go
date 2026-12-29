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

package app

import (
	"context"
	"fmt"
	"io"
	"net"

	"github.com/rabbitstack/fibratus/pkg/aggregator"
	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/filter"
	"github.com/rabbitstack/fibratus/pkg/ps"
	"github.com/rabbitstack/fibratus/pkg/ruleengine"
	"github.com/rabbitstack/fibratus/pkg/rulemodel"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/rabbitstack/fibratus/pkg/symbolize"
	"github.com/rabbitstack/fibratus/pkg/util/multierror"
	log "github.com/sirupsen/logrus"
)

// instanceSocket is an abstract UNIX domain socket name. Binding it acts as
// a kernel-wide mutex that is released automatically when the process
// terminates, so no filesystem cleanup is required.
const instanceSocket = "@fibratus"

type opts struct {
	installSignals bool
}

// Sensor is the detection engine that runs as a systemd service. It owns the
// probe and the rule engine.
type Sensor struct {
	*App
	engine *ruleengine.RuleEngine
	alerts *alertsender.Client
}

// NewSensor constructs a new sensor with the specified configuration and options.
// The rule engine is compiled eagerly so a faulty rule fails the startup.
func NewSensor(cfg *config.Config, options ...Option) (*Sensor, error) {
	if err := initSensorConfig(cfg); err != nil {
		return nil, err
	}
	sigs := newOpts(options).sigs()

	psnap := ps.NewSnapshotter()

	// the fatal exit tears down the sensor built below
	var s *Sensor
	supervisor := newSupervisor(func() error { return s.Shutdown() })
	app, err := newApp(cfg, psnap, sigs, supervisor)
	if err != nil {
		return nil, err
	}

	var (
		engine *ruleengine.RuleEngine
		alerts *alertsender.Client
	)
	if cfg.Rules.Enabled {
		alerts = alertsender.NewClient()
		alerts.Start()
		engine = ruleengine.NewRuleEngine(cfg.Rules, app.probe,
			ruleengine.WithModel(rulemodel.New(rulemodel.WithProcessSnapshotter(psnap))),
			ruleengine.WithRuleSetOptions(rules.WithEnabledFields(cfg.EventSource.IsFieldEnabled)),
			ruleengine.WithAlertSender(alerts),
			ruleengine.WithSupervisor(supervisor))
		// the engine applies the rule set to the probe, so the kernel
		// programs are attached for the events the rules need
		if err := engine.Start(context.Background(), nil); err != nil {
			return nil, err
		}
	} else {
		log.Info("rule engine is disabled")
	}

	if err := app.probe.Init(); err != nil {
		return nil, err
	}

	s = &Sensor{App: app, engine: engine, alerts: alerts}

	return s, nil
}

// Run registers the rule engine and starts the probe.
func (s *Sensor) Run() error {
	if err := s.init(); err != nil {
		return err
	}

	// the symbolizer has to precede the rule engine
	// for the callstack to be available to the rules
	if s.config.EventSource.StackEnrichment {
		s.probe.AddEventHandler(symbolize.NewSymbolizer())
	}
	if s.engine != nil {
		s.probe.AddEventHandler(s.engine)
	}

	// rule actions emit alerts through the alert senders
	if err := alertsender.LoadAll(s.config.Alertsenders); err != nil {
		return err
	}

	s.server.Start()

	if err := s.probe.Start(); err != nil {
		return err
	}
	s.startSupervisor(context.Background())

	return nil
}

// Shutdown is responsible for tearing down everything gracefully.
func (s *Sensor) Shutdown() error {
	errs := s.close()
	// the alerts of the matches flushed by the probe are delivered
	if s.alerts != nil {
		s.alerts.Close()
	}
	return multierror.Wrap(errs...)
}

// CLI is the interactive application. It streams the event flow to the output sinks.
type CLI struct {
	*App
	agg *aggregator.BufferedAggregator
}

// NewCLI constructs a new CLI application with the specified configuration and options.
func NewCLI(cfg *config.Config, options ...Option) (*CLI, error) {
	if err := initSensorConfig(cfg); err != nil {
		return nil, err
	}
	sigs := newOpts(options).sigs()

	psnap := ps.NewSnapshotter()
	app, err := newApp(cfg, psnap, sigs, nil)
	if err != nil {
		return nil, err
	}
	if err := app.probe.Init(); err != nil {
		return nil, err
	}

	return &CLI{App: app}, nil
}

// Run applies the filter given in the CLI argument and starts forwarding
// events to the output sinks.
func (c *CLI) Run(args []string) error {
	cfg := c.config

	if cfg.IsFilamentSet() {
		return fmt.Errorf("filaments are not supported on Linux")
	}

	if err := c.init(); err != nil {
		return err
	}

	fltr, err := filter.NewFromCLI(args, filter.WithPSnapshotter(c.psnap))
	if err != nil {
		return err
	}
	if cfg.EventSource.StackEnrichment {
		c.probe.AddEventHandler(symbolize.NewSymbolizer())
	}
	if fltr != nil {
		c.probe.AddEventHandler(filter.NewEvalEventHandler(fltr))
	}

	c.agg, err = aggregator.NewBuffered(
		cfg.Aggregator,
		cfg.Output,
		cfg.Transformers,
	)
	if err != nil {
		return err
	}
	if err := c.probe.AddEventConsumer(c.agg); err != nil {
		return err
	}

	c.server.Start()

	return c.probe.Start()
}

// Shutdown is responsible for tearing down everything gracefully.
func (c *CLI) Shutdown() error {
	errs := c.close()
	if c.agg != nil {
		if err := c.agg.Stop(); err != nil {
			errs = append(errs, err)
		}
	}
	return multierror.Wrap(errs...)
}

// singleInstance ensures there is a single instance of Fibratus running in
// the system by binding the abstract UNIX domain socket.
func singleInstance() (io.Closer, error) {
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "unix", instanceSocket)
	if err != nil {
		return nil, ErrAlreadyRunning
	}
	return l, nil
}
