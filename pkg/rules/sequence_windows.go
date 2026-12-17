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

package rules

import "github.com/rabbitstack/fibratus/pkg/event"

// exitPID returns the process whose exit ends the chains that hold the event.
// The thread created in another process and the spawned process belong to the
// process they target.
func exitPID(e *event.Event) uint32 {
	if e.IsCreateRemoteThread() || e.IsCreateProcess() {
		return e.Params.GetPid()
	}
	return e.PID
}

// outlivesExit tells if the chain outlives the exit of the process the event
// belongs to. The next step may join on the parent of the process spawned by the
// last event, so the chain has to outlive the process. Otherwise, the child
// spawned right before the exit couldn't complete the sequence. The maxspan
// deadline bounds the lifetime of the chain.
func (s *SequenceEvaluator) outlivesExit(c *SequenceChain, e *event.Event) bool {
	return e.IsCreateProcess() && e == c.events[len(c.events)-1] &&
		c.stage < len(s.steps) && s.steps[len(s.steps)-1-c.stage].step.LinksParent()
}
