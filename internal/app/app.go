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

// Package app wires the probe, handlers and consumers together. The Sensor
// is the detection engine that runs as a service. The CLI streams, captures
// and replays events interactively.
package app

import (
	"context"
	"errors"
	"io"
	"os"
	"sync"

	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/api"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/probe"
	"github.com/rabbitstack/fibratus/pkg/ps"
	"github.com/rabbitstack/fibratus/pkg/util/signals"
	"github.com/rabbitstack/fibratus/pkg/util/version"
	log "github.com/sirupsen/logrus"
)

// ErrAlreadyRunning signals a Fibratus process is already running in the system.
var ErrAlreadyRunning = errors.New("an instance of Fibratus process is already running in the system")

// App holds the components shared by the Sensor and the CLI.
type App struct {
	config   *config.Config
	probe    *probe.Probe
	psnap    ps.Snapshotter
	server   *api.Server
	instance io.Closer
	signals  chan struct{}

	supervisor *health.Supervisor
	healthOnce sync.Once
}

// Option enables changing the behaviour of the application.
type Option func(*opts)

// WithSignals installs signal handlers.
func WithSignals() Option {
	return func(o *opts) {
		o.installSignals = true
	}
}

func newOpts(options []Option) opts {
	var o opts
	for _, opt := range options {
		opt(&o)
	}
	return o
}

// sigs installs the signal handlers if requested.
func (o opts) sigs() chan struct{} {
	if o.installSignals {
		return signals.Install()
	}
	return nil
}

// newApp builds the API server and the probe. The caller provides the process
// snapshotter and the compiled rules, since both depend on the platform and the
// flavour of the application. The supervisor is optional.
func newApp(cfg *config.Config, psnap ps.Snapshotter, rs *config.RulesCompileResult, sigs chan struct{}, supervisor *health.Supervisor) (*App, error) {
	server, err := api.NewServer(cfg)
	if err != nil {
		return nil, err
	}
	p, err := probe.New(context.Background(), psnap, cfg, supervisor)
	if err != nil {
		return nil, err
	}
	if err := p.Init(rs); err != nil {
		return nil, err
	}
	if supervisor != nil {
		if err := supervisor.Register(p.GetPipeline(), health.Options{Timeout: probe.PipelineTimeout}); err != nil {
			return nil, err
		}
	}
	return &App{config: cfg, probe: p, psnap: psnap, server: server, signals: sigs, supervisor: supervisor}, nil
}

// init takes the single instance lock and logs the startup banner.
func (app *App) init() error {
	instance, err := singleInstance()
	if err != nil {
		return err
	}
	app.instance = instance

	log.Infof("bootstrapping with pid %d. Version: %s", os.Getpid(), version.Get())
	log.Infof("configuration options: %s", app.config.Print())

	return nil
}

// Wait waits for the app to receive the termination signal.
func (app *App) Wait() {
	if app.signals != nil {
		<-app.signals
	}
}

// stop raises the termination signal if the signal handlers are installed.
func (app *App) stop() {
	if app.signals != nil {
		app.signals <- struct{}{}
	}
}

// close releases the components shared by all applications. Closing the probe
// flushes the remaining events to the consumers.
func (app *App) close() []error {
	var errs []error

	app.stopSupervisor()

	if app.probe != nil {
		if err := app.probe.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if app.psnap != nil {
		if err := app.psnap.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if app.server != nil {
		if err := app.server.Stop(context.Background()); err != nil {
			errs = append(errs, err)
		}
	}
	if err := alertsender.ShutdownAll(); err != nil {
		errs = append(errs, err)
	}
	if app.instance != nil {
		if err := app.instance.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}
