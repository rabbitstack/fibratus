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

package eval

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMakeLinkID(t *testing.T) {
	var tests = []struct {
		values []any
		id     any
	}{
		{[]any{"C:\\Windows\\System32\\cmd.exe", uint64(123232454234232132)}, "433a5c57696e646f77735c53797374656d33325c636d642e65786544556ea343cfb501"},
		{[]any{uint64(123232454234232132), uint64(0xfff32343)}, "44556ea343cfb5014323f3ff00000000"},
		{[]any{"C:\\Windows\\System32\\cmd.exe"}, "C:\\Windows\\System32\\cmd.exe"},
		{[]any{uint64(123232454234232132)}, uint64(123232454234232132)},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("%v", tt.values), func(t *testing.T) {
			assert.Equal(t, tt.id, makeLinkID(tt.values))
		})
	}
}
