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

package health

import (
	"time"
)

// FlowConfig holds the two event-flow rules shared by watchdogs that consume
// an event stream (the probe, the pipeline).
type FlowConfig struct {
	// NoEventsTimeout: no heartbeat (hence no event) for longer than this is
	// unhealthy. This is what notices event sources that a threat actor stopped.
	// 0 disables the rule.
	NoEventsTimeout time.Duration
	// EventDelayTimeout: the newest event is older than this (now minus the
	// latest event timestamp) is unhealthy, the processing is behind. 0
	// disables the rule.
	EventDelayTimeout time.Duration
}

// Check applies both rules. age is the nanoseconds since the previous
// heartbeat, lastEvent the latest event timestamp (a MaxStamp, Unix ns, 0 if
// none yet) and now the current time.
//
// Because lastEvent only moves forward, now-lastEvent is the delay of the
// freshest event: a single old event delivered late is not delay, while a
// consumer that is really behind has no fresh event.
func (c FlowConfig) Check(age, lastEvent int64, now time.Time) (HealthReason, bool) {
	if c.NoEventsTimeout > 0 && age > int64(c.NoEventsTimeout) {
		return ReasonNoEvents.With("none for %s (limit %s)", time.Duration(age).Round(time.Millisecond), c.NoEventsTimeout), false
	}
	if c.EventDelayTimeout > 0 && lastEvent != 0 {
		if d := now.UnixNano() - lastEvent; d > int64(c.EventDelayTimeout) {
			return ReasonEventDelay.With("newest event is %s old (limit %s)", time.Duration(d).Round(time.Millisecond), c.EventDelayTimeout), false
		}
	}
	return ReasonNone, true
}
