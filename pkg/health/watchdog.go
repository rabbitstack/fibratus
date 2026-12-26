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

// Package health is a small, dependency-free watchdog mechanism.
//
// A runnable (an event source, the pipeline, ...) is a Watchdog. It embeds a
// Heartbeater and calls Heartbeat once per processing loop. A Supervisor polls
// every registered Watchdog, tells slow from wedged, and restarts wedged ones
// while guarding against false positives (startup grace, confirmations,
// clock-discontinuity guard, backoff, restart budget, dependencies).
//
// All times are int64 nanoseconds. Ages are measured on the monotonic clock.
// Event timestamps are Unix nanoseconds.
package health

import "fmt"

// WatchdogID identifies a watchdog. Define your own above WatchdogUser.
type WatchdogID uint8

const (
	WatchdogUnknown WatchdogID = iota
	// Pipeline watches the drainer that delivers events to the probe sink.
	Pipeline
	// UserTrace watches the security telemetry ETW session.
	UserTrace
	// KernelTrace watches the NT Kernel Logger ETW session.
	KernelTrace
	// RulePolicy watches the policy reloads of the rule engine.
	RulePolicy
	// EventStream watches the reader of the records the eBPF programs emit.
	EventStream

	// WatchdogUser is the first ID available to callers.
	WatchdogUser WatchdogID = 64
)

func (id WatchdogID) String() string {
	switch id {
	case Pipeline:
		return "pipeline"
	case UserTrace:
		return "user-trace"
	case KernelTrace:
		return "kernel-trace"
	case RulePolicy:
		return "rule-policy"
	case EventStream:
		return "event-stream"
	case WatchdogUnknown:
		return "unknown"
	}
	return fmt.Sprintf("watchdog(%d)", uint8(id))
}

// HealthReason says why a watchdog is unhealthy. The empty value means healthy.
// Implementations may append detail with With.
type HealthReason string

const (
	ReasonNone          HealthReason = ""
	ReasonNoEvents      HealthReason = "no events"
	ReasonEventDelay    HealthReason = "event delay"
	ReasonSourceStopped HealthReason = "source stopped"
	ReasonPressure      HealthReason = "sustained pressure"
)

// With returns the reason with a detail appended: "no events: 42s on kernel".
func (r HealthReason) With(format string, args ...any) HealthReason {
	return HealthReason(string(r) + ": " + fmt.Sprintf(format, args...))
}

// Watchdog is what a Supervisor watches. Embedding Heartbeater provides a
// default for every method except WatchdogID (set through InitHeartbeat) and
// the embedding type overrides whichever it needs.
type Watchdog interface {
	// IsStarted reports whether the runnable has ever called Heartbeat.
	IsStarted() bool
	// IsTerminated reports whether the runnable is, or is about to be,
	// terminated on purpose. A terminated watchdog is no longer judged.
	IsTerminated() bool
	// WatchdogID returns the identifier of this watchdog.
	WatchdogID() WatchdogID
	// IsHealthy reports whether the runnable meets its own service level.
	// age is the nanoseconds elapsed since the previous heartbeat. It must be
	// cheap and never block. Unhealthy means degraded: it is surfaced, but only
	// a timeout (IsTimedout) leads to a restart.
	IsHealthy(age int64) (HealthReason, bool)
	// IsTimedout reports whether enough time has passed since lastHeartbeat for
	// the runnable to be considered wedged. timeout is the configured bound and
	// age the nanoseconds since lastHeartbeat (since start if it never beat).
	IsTimedout(lastHeartbeat, timeout, age int64) bool
	// IsTimeoutEnabled is false for runnables that legitimately go quiet and so
	// can never be declared timed out.
	IsTimeoutEnabled() bool
}

// HeartbeatSource gives the supervisor the stamp of the last heartbeat. It is
// satisfied by embedding Heartbeater.
type HeartbeatSource interface {
	LastHeartbeat() int64
}
