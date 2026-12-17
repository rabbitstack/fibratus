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

import "github.com/rabbitstack/fibratus/pkg/event"

// exitPID returns the process whose exit ends the chains that hold the event.
func exitPID(e *event.Event) uint32 { return e.PID }

// outlivesExit tells if the chain outlives the exit of the process the event
// belongs to.
func (*SequenceEvaluator) outlivesExit(*SequenceChain, *event.Event) bool { return false }
