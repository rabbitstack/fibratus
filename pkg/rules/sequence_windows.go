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

import (
	"slices"

	"github.com/rabbitstack/fibratus/pkg/event"
)

// expire drops the chains that contain the events of the process terminated by the event.
func (s *SequenceEvaluator) expire(evt *event.Event) {
	if !evt.IsTerminateProcess() {
		return
	}

	pid := evt.Params.GetPid()

	for _, stage := range s.lookups {
		for _, chain := range stage.chains {
			last := len(chain.events) - 1
			// the next step may join on the parent of the process spawned by the
			// last event, so the chain has to outlive the process. Otherwise, the
			// child spawned right before the exit couldn't complete the sequence.
			// The maxspan deadline bounds the lifetime of the chain.
			parentLinked := chain.stage < len(s.steps) &&
				s.steps[len(s.steps)-1-chain.stage].step.LinksParent()

			if slices.ContainsFunc(chain.events, func(e *event.Event) bool {
				switch {
				case e.IsCreateRemoteThread():
					// only the termination of the remote process drops the chain
					return e.Params.GetPid() == pid
				case e.IsCreateProcess():
					if parentLinked && e == chain.events[last] {
						return false
					}
					return e.Params.GetPid() == pid
				default:
					return e.PID == pid
				}
			}) {
				s.drop(chain)
			}
		}
	}
}
