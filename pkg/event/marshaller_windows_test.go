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
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	capver "github.com/rabbitstack/fibratus/pkg/cap/version"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"golang.org/x/sys/windows"

	"github.com/rabbitstack/fibratus/pkg/event/params"
	htypes "github.com/rabbitstack/fibratus/pkg/handle/types"
	pex "github.com/rabbitstack/fibratus/pkg/pe"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/util/hostname"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func init() {
	SerializeThreads = true
	SerializeModules = true
	SerializeHandles = true
	SerializePE = true
	SerializeEnvs = true
}

func TestUnmarshalCPU(t *testing.T) {
	evt := &Event{
		Type:      CreateFile,
		Tid:       2484,
		PID:       859,
		CPU:       300,
		Num:       2,
		Timestamp: time.Now().UnixNano(),
		Params:    ParamsOf(NewParam(params.FilePath, params.String, params.Str(`C:\Windows\notepad.exe`))),
	}
	b := evt.MarshalRaw()

	// the v3 section stores the CPU in a single byte that is
	// immediately followed by the host name length
	legacy := slices.Delete(slices.Clone(b), 19, 20)
	legacy[18] = 42

	var tests = []struct {
		name string
		buf  []byte
		ver  capver.Version
		cpu  uint16
	}{
		{"16-bit cpu", b, capver.EvtSecV4, 300},
		{"8-bit cpu from older section", legacy, capver.EvtSecV3, 42},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clone, err := NewFromCapture(tt.buf, tt.ver)
			require.NoError(t, err)
			assert.Equal(t, tt.cpu, clone.CPU)
			assert.Equal(t, `C:\Windows\notepad.exe`, clone.Params.GetStringByName(params.FilePath))
		})
	}
}

func TestMarshaller(t *testing.T) {
	now := time.Now()

	evt := &Event{
		Type:      CreateFile,
		Tid:       2484,
		PID:       859,
		CPU:       1,
		Num:       2,
		Timestamp: now.UnixNano(),
		Params: ParamsOf(
			NewParam(params.FileObject, params.Uint64, params.U64(uint64(12456738026482168384))),
			NewParam(params.FilePath, params.String, params.Str("\\Device\\HarddiskVolume2\\Windows\\system32\\user32.dll")),
			NewParam(params.FileType, params.String, params.Str("file")),
			NewParam(params.FileOperation, params.String, params.Str("open")),
		),
		Tags: map[string]string{"foo": "bar", "fooz": "barzz"},
	}

	b := evt.MarshalRaw()
	require.NotEmpty(t, b)

	clone, err := NewFromCapture(b, capver.EvtSecV4)
	require.NoError(t, err)

	assert.Equal(t, uint64(2), clone.Num)
	assert.Equal(t, uint32(859), clone.PID)
	assert.Equal(t, uint32(2484), clone.Tid)
	assert.Equal(t, CreateFile, clone.Type)
	assert.Equal(t, uint16(1), clone.CPU)
	assert.Equal(t, "CreateFile", clone.Name())
	assert.Equal(t, File, clone.Category())
	assert.Equal(t, "Creates or opens a new file, directory, I/O device, pipe, console", clone.Description())
	assert.Equal(t, now.UnixNano(), clone.Timestamp)

	assert.Equal(t, 4, clone.Params.Len())

	filename := clone.Params.GetStringByName(params.FilePath)
	assert.Equal(t, "\\Device\\HarddiskVolume2\\Windows\\system32\\user32.dll", filename)
	fileobject := clone.Params.GetUint64ByName(params.FileObject)
	assert.Equal(t, uint64(12456738026482168384), fileobject)

	assert.Len(t, clone.Tags, 2)

	assert.Equal(t, "bar", clone.Tags["foo"])
	assert.Equal(t, "barzz", clone.Tags["fooz"])
}

func TestMarshallerRawInputUsage(t *testing.T) {
	evt := &Event{Type: RegisterRawInputDevices, Timestamp: time.Now().UnixNano(), Params: NewParams(RegisterRawInputDevices)}
	evt.SetParam(params.RawInputUsagePage, params.Str("65280"))
	evt.SetParam(params.RawInputUsage, params.Str("6"))

	clone, err := NewFromCapture(evt.MarshalRaw(), capver.EvtSecV4)
	require.NoError(t, err)

	assert.Equal(t, "65280", clone.GetParamAsString(params.RawInputUsagePage))
	assert.Equal(t, "6", clone.GetParamAsString(params.RawInputUsage))
}

func TestMarshalJSONHeader(t *testing.T) {
	ts := time.Date(2026, 3, 4, 5, 6, 7, 123456700, time.Local)
	evt := &Event{Num: 7, Type: CreateFile, Timestamp: ts.UnixNano(), Tags: Tags{"env": "staging"}}

	var got struct {
		Num       uint64            `json:"num"`
		Host      string            `json:"host"`
		Timestamp string            `json:"timestamp"`
		Tags      map[string]string `json:"tags"`
	}
	require.NoError(t, json.Unmarshal(evt.MarshalJSON(), &got))
	assert.Equal(t, uint64(7), got.Num)
	assert.Equal(t, hostname.Get(), got.Host)
	assert.Equal(t, ts.Format(time.RFC3339Nano), got.Timestamp)
	assert.Equal(t, map[string]string{"env": "staging"}, got.Tags)
}

func TestEventMarshalJSON(t *testing.T) {
	evt := &Event{
		Type:      CreateFile,
		Tid:       2484,
		PID:       859,
		CPU:       1,
		Num:       2,
		Timestamp: time.Now().UnixNano(),
		Params: ParamsOf(
			NewParam(params.FileObject, params.Uint64, params.U64(uint64(12456738026482168384))),
			NewParam(params.FilePath, params.String, params.Str("\\Device\\HarddiskVolume2\\Windows\\system32\\user32.dll")),
			NewParam(params.FileType, params.String, params.Str("file")),
			NewParam(params.FileOperation, params.String, params.Str("open")),
			NewParam(params.BasePrio, params.Int8, params.I8(int8(2))),
			NewParam(params.PagePrio, params.Uint8, params.U8(uint8(2))),
			NewParam(params.NetDIPNames, params.Slice, params.StrSlice([]string{"dns.google.", "github.com."})),
		),
		Tags: map[string]string{"foo": "bar", "fooz": "baarz"},
		PS: &pstypes.PS{
			PID:  2436,
			Ppid: 6304,
			Parent: &pstypes.PS{
				Name: "explorer.exe",
				Exe:  `C:\Windows\System32\explorer.exe`,
				Cwd:  `C:\Windows\System32`,
				SID:  "admin\\SYSTEM",
			},
			Name:      "firefox.exe",
			Exe:       `C:\Program Files\Mozilla Firefox\firefox.exe`,
			Cmdline:   `C:\Program Files\Mozilla Firefox\firefox.exe -contentproc --channel="6304.3.1055809391\1014207667" -childID 1 -isForBrowser -prefsHandle 2584 -prefMapHandle 2580 -prefsLen 70 -prefMapSize 216993 -parentBuildID 20200107212822 -greomni "C:\Program Files\Mozilla Firefox\omni.ja" -appomni "C:\Program Files\Mozilla Firefox\browser\omni.ja" -appdir "C:\Program Files\Mozilla Firefox\browser" - 6304 "\\.\pipe\gecko-crash-server-pipe.6304" 2596 tab`,
			Cwd:       `C:\Program Files\Mozilla Firefox\`,
			SID:       "archrabbit\\SYSTEM",
			Args:      []string{"-contentproc", `--channel=6304.3.1055809391\1014207667`, "-childID", "1", "-isForBrowser", "-prefsHandle", "2584", "-prefMapHandle", "2580", "-prefsLen", "70", "-prefMapSize", "216993", "-parentBuildID"},
			SessionID: 4,
			Envs:      map[string]string{"ProgramData": "C:\\ProgramData", "COMPUTRENAME": "archrabbit"},
			Threads: map[uint32]pstypes.Thread{
				3453: {Tid: 3453, StartAddress: va.Address(140729524944768), IOPrio: 2, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
				3455: {Tid: 3455, StartAddress: va.Address(140729524944768), IOPrio: 3, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
			},
			Handles: []htypes.Handle{
				{Num: windows.Handle(0xffffd105e9baaf70),
					Name:   `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Tcpip\Parameters\Interfaces\{b677c565-6ca5-45d3-b618-736b4e09b036}`,
					Type:   "Key",
					Object: 777488883434455544,
					Pid:    uint32(1023),
				},
				{
					Num:  windows.Handle(0xffffd105e9adaf70),
					Name: `\RPC Control\OLEA61B27E13E028C4EA6C286932E80`,
					Type: "ALPC Port",
					Pid:  uint32(1023),
					MD: &htypes.AlpcPortInfo{
						Seqno:   1,
						Context: 0x0,
						Flags:   0x0,
					},
					Object: 457488883434455544,
				},
				{
					Num:  windows.Handle(0xeaffd105e9adaf30),
					Name: `C:\Users\bunny`,
					Type: "File",
					Pid:  uint32(1023),
					MD: &htypes.FileInfo{
						IsDirectory: true,
					},
					Object: 357488883434455544,
				},
			},
			PE: &pex.PE{
				NumberOfSections: 2,
				NumberOfSymbols:  10,
				EntryPoint:       "0x20110",
				ImageBase:        "0x140000000",
				LinkTime:         time.Now(),
				Sections: []pex.Sec{
					{Name: ".text", Size: 132608, Entropy: 6.368381, Md5: "db23dce3911a42e987041d98abd4f7cd"},
					{Name: ".rdata", Size: 35840, Entropy: 5.996976, Md5: "ffa5c960b421ca9887e54966588e97e8"},
				},
				Symbols:          []string{"SelectObject", "GetTextFaceW", "EnumFontsW", "TextOutW", "GetProcessHeap"},
				Imports:          []string{"GDI32.dll", "USER32.dll", "msvcrt.dll", "api-ms-win-core-libraryloader-l1-2-0.dl"},
				VersionResources: map[string]string{"CompanyName": "Microsoft Corporation", "FileDescription": "Notepad", "FileVersion": "10.0.18362.693"},
			},
		},
	}

	s := evt.MarshalJSON()
	var newEvt Event
	err := json.Unmarshal(s, &newEvt)
	require.NoError(t, err)

	assert.Equal(t, uint32(2484), newEvt.Tid)
	assert.Equal(t, uint32(859), newEvt.PID)
	assert.Equal(t, "archrabbit\\SYSTEM", newEvt.PS.SID)
	assert.Len(t, newEvt.PS.Envs, 2)
	assert.Len(t, newEvt.PS.Handles, 3)

	assert.NotNil(t, newEvt.PS.PE)
	assert.Equal(t, "explorer.exe", newEvt.PS.Parent.Name)
	assert.Equal(t, uint32(10), newEvt.PS.PE.NumberOfSymbols)
	assert.Equal(t, uint16(2), newEvt.PS.PE.NumberOfSections)
	assert.Len(t, newEvt.PS.PE.Sections, 2)
	assert.Len(t, newEvt.PS.PE.Symbols, 5)
	assert.Len(t, newEvt.PS.PE.Imports, 4)
	assert.Len(t, newEvt.PS.PE.VersionResources, 3)
}

func TestUnmarshalHugeHandles(t *testing.T) {
	b, err := os.ReadFile("_fixtures\\handles.json")
	require.NoError(t, err)
	handles := make([]htypes.Handle, 0)
	err = json.Unmarshal(b, &handles)
	require.NoError(t, err)

	evt := &Event{
		Type:      CreateProcess,
		Tid:       2484,
		PID:       859,
		CPU:       1,
		Num:       2,
		Timestamp: time.Now().UnixNano(),
		Params: ParamsOf(
			NewParam(params.FileObject, params.Uint64, params.U64(uint64(12456738026482168384))),
			NewParam(params.FilePath, params.String, params.Str("\\Device\\HarddiskVolume2\\Windows\\system32\\user32.dll")),
			NewParam(params.FileType, params.String, params.Str("file")),
			NewParam(params.FileOperation, params.String, params.Str("open")),
			NewParam(params.BasePrio, params.Int8, params.I8(int8(2))),
			NewParam(params.PagePrio, params.Uint8, params.U8(uint8(2))),
		),
		Tags: map[string]string{"foo": "bar", "fooz": "baarz"},
		PS: &pstypes.PS{
			PID:       2436,
			Ppid:      6304,
			Name:      "firefox.exe",
			Exe:       `C:\Program Files\Mozilla Firefox\firefox.exe`,
			Cmdline:   `C:\Program Files\Mozilla Firefox\firefox.exe -contentproc --channel="6304.3.1055809391\1014207667" -childID 1 -isForBrowser -prefsHandle 2584 -prefMapHandle 2580 -prefsLen 70 -prefMapSize 216993 -parentBuildID 20200107212822 -greomni "C:\Program Files\Mozilla Firefox\omni.ja" -appomni "C:\Program Files\Mozilla Firefox\browser\omni.ja" -appdir "C:\Program Files\Mozilla Firefox\browser" - 6304 "\\.\pipe\gecko-crash-server-pipe.6304" 2596 tab`,
			Cwd:       `C:\Program Files\Mozilla Firefox\`,
			SID:       "archrabbit\\SYSTEM",
			Args:      []string{"-contentproc", `--channel=6304.3.1055809391\1014207667`, "-childID", "1", "-isForBrowser", "-prefsHandle", "2584", "-prefMapHandle", "2580", "-prefsLen", "70", "-prefMapSize", "216993", "-parentBuildID"},
			SessionID: 4,
			Envs:      map[string]string{"ProgramData": "C:\\ProgramData", "COMPUTRENAME": "archrabbit"},
			Threads: map[uint32]pstypes.Thread{
				3453: {Tid: 3453, StartAddress: va.Address(140729524944768), IOPrio: 2, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
				3455: {Tid: 3455, StartAddress: va.Address(140729524944768), IOPrio: 3, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
			},
			Handles: handles,
			PE: &pex.PE{
				NumberOfSections: 7,
				NumberOfSymbols:  10,
				EntryPoint:       "0x20110",
				ImageBase:        "0x140000000",
				LinkTime:         time.Now(),
				Sections: []pex.Sec{
					{Name: ".text", Size: 132608, Entropy: 6.368381, Md5: "db23dce3911a42e987041d98abd4f7cd"},
					{Name: ".rdata", Size: 35840, Entropy: 5.996976, Md5: "ffa5c960b421ca9887e54966588e97e8"},
				},
				Symbols:          []string{"SelectObject", "GetTextFaceW", "EnumFontsW", "TextOutW", "GetProcessHeap"},
				Imports:          []string{"GDI32.dll", "USER32.dll", "msvcrt.dll", "api-ms-win-core-libraryloader-l1-2-0.dl"},
				VersionResources: map[string]string{"CompanyName": "Microsoft Corporation", "FileDescription": "Notepad", "FileVersion": "10.0.18362.693"},
			},
		},
	}

	s := evt.MarshalRaw()
	clone, err := NewFromCapture(s, capver.EvtSecV4)
	require.NoError(t, err)
	require.NotNil(t, clone)
}

func TestEventMarshalJSONMultiple(t *testing.T) {
	for i := 0; i < 10; i++ {
		seq := uint64(i + 1)
		evt := &Event{
			Type:      CreateFile,
			Tid:       2484,
			PID:       859,
			CPU:       1,
			Num:       seq,
			Timestamp: time.Now().UnixNano(),
			Params: ParamsOf(
				NewParam(params.FileObject, params.Uint64, params.U64(uint64(12456738026482168384))),
				NewParam(params.FilePath, params.String, params.Str("\\Device\\HarddiskVolume2\\Windows\\system32\\user32.dll")),
				NewParam(params.FileType, params.String, params.Str("file")),
				NewParam(params.FileOperation, params.String, params.Str("open")),
				NewParam(params.BasePrio, params.Int8, params.I8(int8(2))),
				NewParam(params.PagePrio, params.Uint8, params.U8(uint8(2))),
			),
			Tags: map[string]string{"foo": "bar", "fooz": "baarz"},
			PS: &pstypes.PS{
				PID:       2436,
				Ppid:      6304,
				Name:      "firefox.exe",
				Exe:       `C:\Program Files\Mozilla Firefox\firefox.exe`,
				Cmdline:   `C:\Program Files\Mozilla Firefox\firefox.exe -contentproc --channel="6304.3.1055809391\1014207667" -childID 1 -isForBrowser -prefsHandle 2584 -prefMapHandle 2580 -prefsLen 70 -prefMapSize 216993 -parentBuildID 20200107212822 -greomni "C:\Program Files\Mozilla Firefox\omni.ja" -appomni "C:\Program Files\Mozilla Firefox\browser\omni.ja" -appdir "C:\Program Files\Mozilla Firefox\browser" - 6304 "\\.\pipe\gecko-crash-server-pipe.6304" 2596 tab`,
				Cwd:       `C:\Program Files\Mozilla Firefox\`,
				SID:       "archrabbit\\SYSTEM",
				Args:      []string{"-contentproc", `--channel=6304.3.1055809391\1014207667`, "-childID", "1", "-isForBrowser", "-prefsHandle", "2584", "-prefMapHandle", "2580", "-prefsLen", "70", "-prefMapSize", "216993", "-parentBuildID"},
				SessionID: 4,
				Envs:      map[string]string{"ProgramData": "C:\\ProgramData", "COMPUTRENAME": "archrabbit"},
				Threads: map[uint32]pstypes.Thread{
					3453: {Tid: 3453, StartAddress: va.Address(140729524944768), IOPrio: 2, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
					3455: {Tid: 3455, StartAddress: va.Address(140729524944768), IOPrio: 3, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
				},
				Handles: []htypes.Handle{
					{Num: windows.Handle(0xffffd105e9baaf70),
						Name:   `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Tcpip\Parameters\Interfaces\{b677c565-6ca5-45d3-b618-736b4e09b036}`,
						Type:   "Key",
						Object: 777488883434455544,
						Pid:    uint32(1023),
					},
					{
						Num:  windows.Handle(0xffffd105e9adaf70),
						Name: `\RPC Control\OLEA61B27E13E028C4EA6C286932E80`,
						Type: "ALPC Port",
						Pid:  uint32(1023),
						MD: &htypes.AlpcPortInfo{
							Seqno:   1,
							Context: 0x0,
							Flags:   0x0,
						},
						Object: 457488883434455544,
					},
					{
						Num:  windows.Handle(0xeaffd105e9adaf30),
						Name: `C:\Users\bunny`,
						Type: "File",
						Pid:  uint32(1023),
						MD: &htypes.FileInfo{
							IsDirectory: true,
						},
						Object: 357488883434455544,
					},
				},
			},
		}
		s := evt.MarshalJSON()
		var newKevt Event
		err := json.Unmarshal(s, &newKevt)
		require.NoError(t, err)

		assert.Equal(t, uint32(2484), newKevt.Tid)
		assert.Equal(t, uint32(859), newKevt.PID)
		assert.Equal(t, seq, newKevt.Num)
		assert.Len(t, newKevt.PS.Handles, 3)
	}
}

func BenchmarkEventMarshalJSON(b *testing.B) {
	evt := &Event{
		Type:      CreateFile,
		Tid:       2484,
		PID:       859,
		CPU:       1,
		Num:       2,
		Timestamp: time.Now().UnixNano(),
		Params: ParamsOf(
			NewParam(params.FileObject, params.Uint64, params.U64(uint64(12456738026482168384))),
			NewParam(params.FilePath, params.String, params.Str("\\Device\\HarddiskVolume2\\Windows\\system32\\user32.dll")),
			NewParam(params.FileType, params.String, params.Str("file")),
			NewParam(params.FileOperation, params.String, params.Str("open")),
			NewParam(params.BasePrio, params.Int8, params.I8(int8(2))),
			NewParam(params.PagePrio, params.Uint8, params.U8(uint8(2))),
		),
		Tags: map[string]string{"foo": "bar", "fooz": "baarz"},
		PS: &pstypes.PS{
			PID:       2436,
			Ppid:      6304,
			Name:      "firefox.exe",
			Exe:       `C:\Program Files\Mozilla Firefox\firefox.exe`,
			Cmdline:   `C:\Program Files\Mozilla Firefox\firefox.exe -contentproc --channel="6304.3.1055809391\1014207667" -childID 1 -isForBrowser -prefsHandle 2584 -prefMapHandle 2580 -prefsLen 70 -prefMapSize 216993 -parentBuildID 20200107212822 -greomni "C:\Program Files\Mozilla Firefox\omni.ja" -appomni "C:\Program Files\Mozilla Firefox\browser\omni.ja" -appdir "C:\Program Files\Mozilla Firefox\browser" - 6304 "\\.\pipe\gecko-crash-server-pipe.6304" 2596 tab`,
			Cwd:       `C:\Program Files\Mozilla Firefox\`,
			SID:       "archrabbit\\SYSTEM",
			Args:      []string{"-contentproc", `--channel=6304.3.1055809391\1014207667`, "-childID", "1", "-isForBrowser", "-prefsHandle", "2584", "-prefMapHandle", "2580", "-prefsLen", "70", "-prefMapSize", "216993", "-parentBuildID"},
			SessionID: 4,
			Envs:      map[string]string{"ProgramData": "C:\\ProgramData", "COMPUTRENAME": "archrabbit"},
			Handles: []htypes.Handle{
				{Num: windows.Handle(0xffffd105e9baaf70),
					Name:   `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Tcpip\Parameters\Interfaces\{b677c565-6ca5-45d3-b618-736b4e09b036}`,
					Type:   "Key",
					Object: 777488883434455544,
					Pid:    uint32(1023),
				},
				{
					Num:  windows.Handle(0xffffd105e9adaf70),
					Name: `\RPC Control\OLEA61B27E13E028C4EA6C286932E80`,
					Type: "ALPC Port",
					Pid:  uint32(1023),
					MD: &htypes.AlpcPortInfo{
						Seqno:   1,
						Context: 0x0,
						Flags:   0x0,
					},
					Object: 457488883434455544,
				},
				{
					Num:  windows.Handle(0xeaffd105e9adaf30),
					Name: `C:\Users\bunny`,
					Type: "File",
					Pid:  uint32(1023),
					MD: &htypes.FileInfo{
						IsDirectory: true,
					},
					Object: 357488883434455544,
				},
			},
			PE: &pex.PE{
				NumberOfSections: 2,
				NumberOfSymbols:  10,
				EntryPoint:       "0x20110",
				ImageBase:        "0x140000000",
				LinkTime:         time.Now(),
				Sections: []pex.Sec{
					{Name: ".text", Size: 132608, Entropy: 6.368381, Md5: "db23dce3911a42e987041d98abd4f7cd"},
					{Name: ".rdata", Size: 35840, Entropy: 5.996976, Md5: "ffa5c960b421ca9887e54966588e97e8"},
				},
				Symbols:          []string{"SelectObject", "GetTextFaceW", "EnumFontsW", "TextOutW", "GetProcessHeap"},
				Imports:          []string{"GDI32.dll", "USER32.dll", "msvcrt.dll", "api-ms-win-core-libraryloader-l1-2-0.dl"},
				VersionResources: map[string]string{"CompanyName": "Microsoft Corporation", "FileDescription": "Notepad", "FileVersion": "10.0.18362.693"},
			},
		},
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		evt.MarshalJSON()
	}
}

func BenchmarkEventMarshalJSONStdlib(b *testing.B) {
	evt := &Event{
		Type:      CreateFile,
		Tid:       2484,
		PID:       859,
		CPU:       1,
		Num:       2,
		Timestamp: time.Now().UnixNano(),
		Params: ParamsOf(
			NewParam(params.FileObject, params.Uint64, params.U64(uint64(12456738026482168384))),
			NewParam(params.FilePath, params.String, params.Str("\\Device\\HarddiskVolume2\\Windows\\system32\\user32.dll")),
			NewParam(params.FileType, params.String, params.Str("file")),
			NewParam(params.FileOperation, params.String, params.Str("open")),
			NewParam(params.BasePrio, params.Int8, params.I8(int8(2))),
			NewParam(params.PagePrio, params.Uint8, params.U8(uint8(2))),
		),
		Tags: map[string]string{"foo": "bar", "fooz": "baarz"},
		PS: &pstypes.PS{
			PID:       2436,
			Ppid:      6304,
			Name:      "firefox.exe",
			Exe:       `C:\Program Files\Mozilla Firefox\firefox.exe`,
			Cmdline:   `C:\Program Files\Mozilla Firefox\firefox.exe -contentproc --channel="6304.3.1055809391\1014207667" -childID 1 -isForBrowser -prefsHandle 2584 -prefMapHandle 2580 -prefsLen 70 -prefMapSize 216993 -parentBuildID 20200107212822 -greomni "C:\Program Files\Mozilla Firefox\omni.ja" -appomni "C:\Program Files\Mozilla Firefox\browser\omni.ja" -appdir "C:\Program Files\Mozilla Firefox\browser" - 6304 "\\.\pipe\gecko-crash-server-pipe.6304" 2596 tab`,
			Cwd:       `C:\Program Files\Mozilla Firefox\`,
			SID:       "archrabbit\\SYSTEM",
			Args:      []string{"-contentproc", `--channel=6304.3.1055809391\1014207667`, "-childID", "1", "-isForBrowser", "-prefsHandle", "2584", "-prefMapHandle", "2580", "-prefsLen", "70", "-prefMapSize", "216993", "-parentBuildID"},
			SessionID: 4,
			Envs:      map[string]string{"ProgramData": "C:\\ProgramData", "COMPUTRENAME": "archrabbit"},
			Handles: []htypes.Handle{
				{Num: windows.Handle(0xffffd105e9baaf70),
					Name:   `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Tcpip\Parameters\Interfaces\{b677c565-6ca5-45d3-b618-736b4e09b036}`,
					Type:   "Key",
					Object: 777488883434455544,
					Pid:    uint32(1023),
				},
				{
					Num:  windows.Handle(0xffffd105e9adaf70),
					Name: `\RPC Control\OLEA61B27E13E028C4EA6C286932E80`,
					Type: "ALPC Port",
					Pid:  uint32(1023),
					MD: &htypes.AlpcPortInfo{
						Seqno:   1,
						Context: 0x0,
						Flags:   0x0,
					},
					Object: 457488883434455544,
				},
				{
					Num:  windows.Handle(0xeaffd105e9adaf30),
					Name: `C:\Users\bunny`,
					Type: "File",
					Pid:  uint32(1023),
					MD: &htypes.FileInfo{
						IsDirectory: true,
					},
					Object: 357488883434455544,
				},
			},
			PE: &pex.PE{
				NumberOfSections: 2,
				NumberOfSymbols:  10,
				EntryPoint:       "0x20110",
				ImageBase:        "0x140000000",
				LinkTime:         time.Now(),
				Sections: []pex.Sec{
					{Name: ".text", Size: 132608, Entropy: 6.368381, Md5: "db23dce3911a42e987041d98abd4f7cd"},
					{Name: ".rdata", Size: 35840, Entropy: 5.996976, Md5: "ffa5c960b421ca9887e54966588e97e8"},
				},
				Symbols:          []string{"SelectObject", "GetTextFaceW", "EnumFontsW", "TextOutW", "GetProcessHeap"},
				Imports:          []string{"GDI32.dll", "USER32.dll", "msvcrt.dll", "api-ms-win-core-libraryloader-l1-2-0.dl"},
				VersionResources: map[string]string{"CompanyName": "Microsoft Corporation", "FileDescription": "Notepad", "FileVersion": "10.0.18362.693"},
			},
		},
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := json.Marshal(evt); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMarshal(b *testing.B) {
	evt := &Event{
		Type:      CreateFile,
		Tid:       2484,
		PID:       859,
		CPU:       1,
		Num:       2,
		Timestamp: time.Now().UnixNano(),
		Params: ParamsOf(
			NewParam(params.FileObject, params.Uint64, params.U64(uint64(12456738026482168384))),
			NewParam(params.FilePath, params.String, params.Str("\\Device\\HarddiskVolume2\\Windows\\system32\\user32.dll")),
			NewParam(params.FileType, params.String, params.Str("file")),
			NewParam(params.FileOperation, params.String, params.Str("open")),
		),
		Tags: map[string]string{"foo": "bar", "fooz": "barz"},
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if buf := evt.MarshalRaw(); len(buf) == 0 {
			b.Fatal("empty buffer")
		}
	}
}

func BenchmarkUnmarshal(b *testing.B) {
	evt := &Event{
		Type:      CreateFile,
		Tid:       2484,
		PID:       859,
		CPU:       1,
		Num:       2,
		Timestamp: time.Now().UnixNano(),
		Params: ParamsOf(
			NewParam(params.FileObject, params.Uint64, params.U64(uint64(12456738026482168384))),
			NewParam(params.FilePath, params.String, params.Str("\\Device\\HarddiskVolume2\\Windows\\system32\\user32.dll")),
			NewParam(params.FileType, params.String, params.Str("file")),
			NewParam(params.FileOperation, params.String, params.Str("open")),
		),
		Tags: map[string]string{"foo": "bar", "fooz": "barz"},
	}
	buf := evt.MarshalRaw()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		evt, err := NewFromCapture(buf, capver.EvtSecV4)
		if err != nil {
			b.Fatal(err)
		}
		if evt.Name() == "" {
			b.Fatal("invalid unmarshal byte slice")
		}
	}
}
