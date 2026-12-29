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
	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/eval"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

var procAttrs eval.Attributes[*pstypes.PS]

// beginFrames does nothing, because the record has all there is to know about the frames.
func beginFrames(*eval.Context, []fields.Segment) (func(), bool) { return nil, true }

var frameAttrs = eval.Attributes[callstack.Frame]{
	fields.ProtectionSegment: attr(func(f callstack.Frame) any { return f.Protection }),
}
