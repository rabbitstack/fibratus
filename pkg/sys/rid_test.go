//go:build windows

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

package sys

import (
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestRidToString(t *testing.T) {
	var tests = []struct {
		sid  string
		want string
	}{
		{"S-1-16-0", "UNTRUSTED"},
		{"S-1-16-4096", "LOW"},
		{"S-1-16-8192", "MEDIUM"},
		{"S-1-16-8448", "MEDIUM+"},
		{"S-1-16-12288", "HIGH"},
		{"S-1-16-16384", "SYSTEM"},
		{"S-1-16-20480", "PROTECTED"},
		{"S-1-16-1", "UNKNOWN"},
		{"S-1-5-21-1-2-12288", "HIGH"}, // the last sub-authority counts
	}
	for _, tt := range tests {
		t.Run(tt.sid, func(t *testing.T) {
			sid, err := windows.StringToSid(tt.sid)
			require.NoError(t, err)
			assert.Equal(t, tt.want, RidToString(sid))
		})
	}

	assert.Equal(t, "UNKNOWN", RidToString(nil))
	noSubAuthorities := [8]byte{1}
	assert.Equal(t, "UNKNOWN", RidToString((*windows.SID)(unsafe.Pointer(&noSubAuthorities))))
}
