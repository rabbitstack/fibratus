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
	"testing"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInterpolateFields(t *testing.T) {
	taskmgr := &pstypes.PS{Name: "taskmgr.exe", Ppid: 345, SID: "LOCAL\\tor"}
	dump := &event.Event{
		Type: event.WriteFile,
		PID:  1023,
		PS:   taskmgr,
		Params: event.ParamsOf(
			event.NewParam(params.FilePath, params.String, params.Str("C:\\Users\\neo\\Temp\\lsass.dump")),
		),
	}

	tests := []struct {
		name         string
		original     string
		interpolated string
		evts         []*event.Event
	}{
		{
			"process fields and args",
			"Credential discovery via %ps.name (%evt.arg[cmdline]) and user %ps.sid",
			"Credential discovery via VaultCmd.exe (VaultCmd.exe /listcreds:Windows Credentials /all) and user LOCAL\\tor",
			[]*event.Event{{
				Type: event.CreateProcess,
				PID:  1023,
				PS:   &pstypes.PS{Name: "VaultCmd.exe", Ppid: 345, SID: "LOCAL\\tor"},
				Params: event.ParamsOf(
					event.NewParam(params.Cmdline, params.String, params.Str(`VaultCmd.exe /listcreds:Windows Credentials /all`)),
				),
			}},
		},
		{
			"missing process",
			"Credential discovery via %ps.name and pid %evt.pid",
			"Credential discovery via N/A and pid 1023",
			[]*event.Event{{Type: event.CreateProcess, PID: 1023}},
		},
		{
			"thread fields",
			"Suspicious thread start module %thread.start_address.module",
			"Suspicious thread start module C:\\Windows\\System32\\vault.dll",
			[]*event.Event{{
				Type: event.CreateThread,
				PID:  1023,
				Params: event.ParamsOf(
					event.NewParam(params.StartAddressModule, params.String, params.Str("C:\\Windows\\System32\\vault.dll")),
				),
			}},
		},
		{
			"indexed events",
			"Process <code>%1.ps.name</code> wrote the <code>%2.file.path</code> dump",
			"Process <code>taskmgr.exe</code> wrote the <code>C:\\Users\\neo\\Temp\\lsass.dump</code> dump",
			[]*event.Event{{Type: event.OpenProcess, PID: 1023, PS: taskmgr}, dump},
		},
		{
			"implicit first event",
			"Process <code>%ps.name</code> wrote the <code>%2.file.path</code> dump",
			"Process <code>taskmgr.exe</code> wrote the <code>C:\\Users\\neo\\Temp\\lsass.dump</code> dump",
			[]*event.Event{{Type: event.OpenProcess, PID: 1023, PS: taskmgr}, dump},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := NewProgram("interpolation", `evt.name = 'x'`, WithModel(newProgModel()), WithInterpolation(tt.original))
			require.NoError(t, err)
			assert.Equal(t, tt.interpolated, p.InterpolateFields(tt.evts))
		})
	}
}
