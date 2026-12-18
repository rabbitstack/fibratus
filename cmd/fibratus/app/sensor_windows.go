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
	"github.com/rabbitstack/fibratus/internal/app"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/util/multierror"
	ver "github.com/rabbitstack/fibratus/pkg/util/version"
	"github.com/spf13/cobra"
	"golang.org/x/sys/windows/svc"
)

var sensorCmd = &cobra.Command{
	Use:    "sensor",
	Hidden: true,
	RunE:   runSensor,
}

var cfg = config.NewWithOpts(config.WithSensor())

func init() {
	cfg.MustViperize(sensorCmd)
}

func runSensor(_ *cobra.Command, _ []string) error {
	ver.Set(version)
	isService, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	opts := []app.Option{app.WithDebugPrivilege()}
	if !isService {
		opts = append(opts, app.WithSignals())
	}
	sensor, err := app.NewSensor(cfg, opts...)
	if err != nil {
		return err
	}
	if isService {
		return sensor.RunService()
	}
	if err := sensor.Run(); err != nil {
		return multierror.Wrap(err, sensor.Shutdown())
	}
	sensor.Wait()
	return sensor.Shutdown()
}
