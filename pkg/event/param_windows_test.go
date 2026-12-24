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

package event

import (
	"slices"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGetSID(t *testing.T) {
	system := []byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}
	// the kernel puts the TOKEN_USER structure in front of the SID
	wbem := slices.Concat(make([]byte, 16), system)

	var tests = []struct {
		name string
		typ  params.Type
		buf  []byte
		want string
	}{
		{"SID", params.SID, system, "S-1-5-18"},
		{"SID followed by other data", params.SID, append(slices.Clone(system), 1, 2, 3), "S-1-5-18"},
		{"truncated SID", params.SID, system[:11], ""},
		{"SID without sub-authority", params.SID, system[:8], ""},
		{"SID header is too short", params.SID, system[:7], ""},
		{"invalid revision", params.SID, make([]byte, 12), ""},
		{"empty", params.SID, nil, ""},
		{"WBEM SID", params.WbemSID, wbem, "S-1-5-18"},
		{"truncated WBEM SID", params.WbemSID, wbem[:24], ""},
		{"WBEM SID without the SID", params.WbemSID, wbem[:16], ""},
		{"WBEM SID header is too short", params.WbemSID, wbem[:10], ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sid := ParamsOf(NewParam(params.UserSID, tt.typ, params.Bin(tt.buf))).GetSID()
			if tt.want == "" {
				assert.Nil(t, sid)
				return
			}
			require.NotNil(t, sid)
			assert.Equal(t, tt.want, sid.String())
		})
	}
}
