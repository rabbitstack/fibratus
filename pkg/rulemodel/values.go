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

package rulemodel

import (
	"github.com/rabbitstack/fibratus/pkg/event"
)

const timeFmt = "15:04:05"
const dateFmt = "2006-01-02"

// param returns the value of the named event parameter extracted by the getter,
// or the zero value if the event doesn't have the parameter.
func param[T any](e *event.Event, name string, get func(event.Params, string) T) T {
	if !e.Params.Contains(name) {
		var zero T
		return zero
	}
	return get(e.Params, name)
}
