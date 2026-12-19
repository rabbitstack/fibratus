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

package stringcase

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLowerASCII(t *testing.T) {
	var tests = []struct {
		s     string
		ascii bool
	}{
		{`C:\Windows\System32\CMD.EXE`, true},
		{"already lower", true},
		{"", true},
		{"Ünïcödé", false},
		{"KELVIN \u212a", false},
	}
	for _, tt := range tests {
		t.Run(tt.s, func(t *testing.T) {
			var buf [64]byte
			lower, ok := LowerASCII(buf[:], tt.s)
			assert.Equal(t, tt.ascii, ok)
			assert.Equal(t, tt.ascii, IsASCII(tt.s))
			if ok {
				assert.Equal(t, strings.ToLower(tt.s), string(lower))
			}
		})
	}
}

func TestLowerASCIIDoesNotAllocate(t *testing.T) {
	set := map[string]struct{}{`c:\windows\system32\cmd.exe`: {}}
	allocs := testing.AllocsPerRun(100, func() {
		var buf [64]byte
		lower, _ := LowerASCII(buf[:], `C:\Windows\System32\CMD.EXE`)
		_ = set[string(lower)]
	})
	assert.Zero(t, allocs)
}
