/*
 * Copyright 2021-present by Nedim Sabic Sabic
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

package ruleengine

import (
	"sync/atomic"
	"time"

	"github.com/rabbitstack/fibratus/pkg/health"
)

// reloadStuckAfter is how long a policy reload may run before the watchdog
// reports it. Loading the policies from the disk takes milliseconds, so a
// reload that runs this long is most likely blocked in a provider.
const reloadStuckAfter = 2 * time.Minute

// reasonReloadStuck is the health reason reported for a reload that doesn't finish.
const reasonReloadStuck health.HealthReason = "policy reload stuck"

// reloadWatchdog reports a policy reload that doesn't finish. The reload
// goroutine blocks on its channels when idle, so a stale heartbeat says nothing
// about it. The watchdog beats when a reload begins and ends instead.
// A stuck reload is only reported as degraded. The rules that are already
// loaded keep matching, so it isn't worth taking the sensor down.
type reloadWatchdog struct {
	health.Heartbeater
	reloading atomic.Bool
}

func (w *reloadWatchdog) begin() {
	w.reloading.Store(true)
	w.Heartbeat()
}

func (w *reloadWatchdog) end() {
	w.Heartbeat()
	w.reloading.Store(false)
}

// IsHealthy reports a reload that runs longer than the bound. The age is the
// time since the reload began, because that is when the last heartbeat was sent.
func (w *reloadWatchdog) IsHealthy(age int64) (health.HealthReason, bool) {
	if w.reloading.Load() && time.Duration(age) > reloadStuckAfter {
		return reasonReloadStuck.With("running for %s", time.Duration(age).Round(time.Second)), false
	}
	return health.ReasonNone, true
}

// IsTimeoutEnabled is false, since the idle engine doesn't beat.
func (w *reloadWatchdog) IsTimeoutEnabled() bool { return false }
