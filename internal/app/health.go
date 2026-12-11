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

package app

import (
	"os"
	"sync"
	"time"

	"github.com/rabbitstack/fibratus/pkg/health"
	log "github.com/sirupsen/logrus"
)

// fatalShutdownTimeout bounds the graceful shutdown that precedes a fatal
// exit. A wedged pipeline never lets the probe close.
const fatalShutdownTimeout = 15 * time.Second

// fatalExitCode makes the exit a failure for the service manager, so the
// recovery actions on Windows and Restart=on-failure on systemd restart us.
const fatalExitCode = 1

// setFatalExit makes the probe exit the process once a component can't be
// recovered. shutdown is the graceful teardown of the application.
func (a *App) setFatalExit(shutdown func() error) {
	a.probe.SetFatalHandler(exitOnFatal(shutdown, os.Exit))
}

// exitOnFatal returns the probe fatal handler. It runs on the supervisor
// goroutine, so the shutdown runs aside. Otherwise closing the probe would
// wait for the supervisor that is waiting for the handler.
func exitOnFatal(shutdown func() error, exit func(int)) func(health.WatchdogID, string) {
	var once sync.Once
	return func(id health.WatchdogID, reason string) {
		once.Do(func() {
			log.Errorf("%s is unrecoverable, exiting for the service manager to restart: %s", id, reason)
			go func() {
				done := make(chan error, 1)
				go func() { done <- shutdown() }()
				select {
				case err := <-done:
					if err != nil {
						log.Warnf("shutdown before fatal exit: %v", err)
					}
				case <-time.After(fatalShutdownTimeout):
					log.Warnf("shutdown before fatal exit did not finish in %s", fatalShutdownTimeout)
				}
				exit(fatalExitCode)
			}()
		})
	}
}
