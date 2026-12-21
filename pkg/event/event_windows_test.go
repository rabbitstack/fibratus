/*
 * Copyright 2019-2020 by Nedim Sabic Sabic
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
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/fs"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEventSummary(t *testing.T) {
	evt := &Event{
		Type:      CreateFile,
		Tid:       2484,
		PID:       859,
		CPU:       1,
		Seq:       2,
		Timestamp: time.Now(),
		Host:      "archrabbit",
		Params: ParamsOf(
			NewParam(params.FileObject, params.Uint64, params.U64(uint64(12456738026482168384))),
			NewParam(params.FilePath, params.String, params.Str("C:\\Windows\\system32\\user32.dll")),
			NewParam(params.FileType, params.String, params.Str("file")),
			NewParam(params.FileOperation, params.Enum, params.U32(uint32(1)), params.WithEnum(fs.FileCreateDispositions)),
		),
		PS: &pstypes.PS{
			PID:  2436,
			Ppid: 6304,
			Parent: &pstypes.PS{
				PID:  2034,
				Name: "explorer.exe",
				Exe:  `C:\Windows\System32\explorer.exe`,
				Cwd:  `C:\Windows\System32`,
				SID:  "admin\\SYSTEM",
				Parent: &pstypes.PS{
					PID:  2345,
					Name: "winlogon.exe",
				},
			},
			Name:      "firefox.exe",
			Exe:       `C:\Program Files\Mozilla Firefox\firefox.exe`,
			Cmdline:   `C:\Program Files\Mozilla Firefox\firefox.exe -contentproc --channel="6304.3.1055809391\1014207667" -childID 1 -isForBrowser -prefsHandle 2584 -prefMapHandle 2580 -prefsLen 70 -prefMapSize 216993 -parentBuildID 20200107212822 -greomni "C:\Program Files\Mozilla Firefox\omni.ja" -appomni "C:\Program Files\Mozilla Firefox\browser\omni.ja" -appdir "C:\Program Files\Mozilla Firefox\browser" - 6304 "\\.\pipe\gecko-crash-server-pipe.6304" 2596 tab`,
			Cwd:       `C:\Program Files\Mozilla Firefox\`,
			SID:       "archrabbit\\SYSTEM",
			Args:      []string{"-contentproc", `--channel=6304.3.1055809391\1014207667`, "-childID", "1", "-isForBrowser", "-prefsHandle", "2584", "-prefMapHandle", "2580", "-prefsLen", "70", "-prefMapSize", "216993", "-parentBuildID"},
			SessionID: 4,
		},
	}

	require.Equal(t, "<code>firefox.exe</code> opened a file <code>C:\\Windows\\system32\\user32.dll</code>", evt.Summary())
	evt.PS = nil
	require.Equal(t, "process with <code>859</code> id opened a file <code>C:\\Windows\\system32\\user32.dll</code>", evt.Summary())
}

func TestPartialKey(t *testing.T) {
	var tests = []struct {
		evt *Event
		key uint64
	}{
		{
			&Event{Type: OpenProcess, PID: 1234, Params: ParamsOf(
				NewParam(params.ProcessID, params.PID, params.U32(uint32(1221))),
				NewParam(params.DesiredAccess, params.Uint32, params.U32(uint32(5))),
			)},
			0x99c,
		},
		{
			&Event{Type: OpenThread, PID: 11234, Params: ParamsOf(
				NewParam(params.ThreadID, params.TID, params.U32(uint32(8452))),
				NewParam(params.DesiredAccess, params.Uint32, params.U32(uint32(15))),
			)},
			0x4cf5,
		},
		{
			&Event{Type: CreateFile, PID: 4321, Params: ParamsOf(
				NewParam(params.FilePath, params.DOSPath, params.Str("C:\\Windows\\System32\\kernelbase.dll")),
			)},
			0x7ec254f31df879ec,
		},
		{
			&Event{Type: CreateFile, PID: 4321, Params: ParamsOf(
				NewParam(params.FilePath, params.DOSPath, params.Str("C:\\Windows\\System32\\kernel32.dll")),
			)},
			0xb6380d9159ccd174,
		},
	}

	for _, tt := range tests {
		t.Run(tt.evt.Type.String(), func(t *testing.T) {
			assert.Equal(t, tt.key, tt.evt.PartialKey())
		})
	}
}

// isPadding reports whether the schema entry stands for bytes to skip.
func isPadding(pi params.ParamInfo) bool { return pi.WireFormat == params.WireSkip }
