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
	"github.com/stretchr/testify/require"
)

func TestEventSummary(t *testing.T) {
	evt := &Event{
		Type:      CreateFile,
		Tid:       2484,
		PID:       859,
		CPU:       1,
		Num:       2,
		Timestamp: time.Now().UnixNano(),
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

func TestFsControlFileSummary(t *testing.T) {
	evt := &Event{
		Type:   FsControlFile,
		PS:     &pstypes.PS{Name: "cmd.exe"},
		Params: NewParams(FsControlFile),
	}
	evt.SetParam(params.FilePath, params.Str(`C:\Temp\link`))
	evt.SetParam(params.IoControlCode, params.U32(0x900a4))
	evt.SetParam(params.IoControlName, params.U32(0x900a4))
	require.Equal(t, `<code>cmd.exe</code> sent <code>SET_REPARSE_POINT</code> control code to <code>C:\Temp\link</code> file`, evt.Summary())

	evt.SetParam(params.IoControlCode, params.U32(0x93ffc))
	evt.SetParam(params.IoControlName, params.U32(0x93ffc))
	require.Equal(t, `<code>cmd.exe</code> sent <code>606204</code> control code to <code>C:\Temp\link</code> file`, evt.Summary())
}

func TestInputEventSummary(t *testing.T) {
	var tests = []struct {
		typ    Type
		params map[string]params.Value
		want   string
	}{
		{SetWinEventHook, map[string]params.Value{params.WinEventMin: params.U32(0x8005), params.WinEventMax: params.U32(0x8006)},
			"<code>keylogger.exe</code> installed window event hook for the <code>0x8005-0x8006</code> event range"},
		{RegisterRawInputDevices, map[string]params.Value{params.RawInputUsagePage: params.U32(1), params.RawInputUsage: params.U32(6)},
			"<code>keylogger.exe</code> changed raw input registration of the device with <code>1</code> usage page and <code>6</code> usage"},
		{SetWindowsHook, map[string]params.Value{params.HookType: params.U32(13)},
			"<code>keylogger.exe</code> installed <code>KEYBOARD_LL</code> hook procedure"},
		{GetAsyncKeyState, map[string]params.Value{params.KeyStateBackgroundCalls: params.U32(1000)},
			"<code>keylogger.exe</code> polled the key state <code>1000</code> times in the background"},
	}
	for _, tt := range tests {
		t.Run(tt.typ.String(), func(t *testing.T) {
			evt := &Event{Type: tt.typ, PS: &pstypes.PS{Name: "keylogger.exe"}, Params: NewParams(tt.typ)}
			for name, v := range tt.params {
				evt.SetParam(name, v)
			}
			require.Equal(t, tt.want, evt.Summary())
		})
	}
}

// isPadding reports whether the schema entry stands for bytes to skip.
func isPadding(pi params.ParamInfo) bool { return pi.WireFormat == params.WireSkip }
