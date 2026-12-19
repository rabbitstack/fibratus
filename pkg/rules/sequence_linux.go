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
package rules

import (
	"slices"

	"github.com/rabbitstack/fibratus/pkg/event"
)

// expire drops the chains that contain the events of the process that exits.
func (s *SequenceEvaluator) expire(evt *event.Event) {
	if !evt.IsTerminateProcess() {
		return
	}
	pid := evt.PID
	for _, stage := range s.lookups {
		for _, chain := range stage.chains {
			if slices.ContainsFunc(chain.events, func(e *event.Event) bool { return e.PID == pid }) {
				s.drop(chain)
			}
		}
	}
}
