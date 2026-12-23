//go:build windows

/*
 * Copyright 2021-2022 by Nedim Sabic Sabic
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

package mail

import (
	"strings"
	"testing"
	"time"

	"github.com/antchfx/htmlquery"
	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	htypes "github.com/rabbitstack/fibratus/pkg/handle/types"
	pex "github.com/rabbitstack/fibratus/pkg/pe"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestRenderHTMLTemplate(t *testing.T) {
	ts := time.Date(2026, 3, 4, 17, 6, 7, 0, time.Local)
	out, err := renderHTMLTemplate(alertsender.Alert{
		Title:       "Suspicious access to Windows Vault files",
		Text:        "`cmd.exe` attempted to access Windows Vault files which was considered as a suspicious activity",
		Severity:    alertsender.Critical,
		Description: "Identifies attempts from adversaries to acquire credentials from Vault files",
		Labels: map[string]string{
			"tactic.name":       "Credential Access",
			"tactic.ref":        "https://attack.mitre.org/tactics/TA0006/",
			"technique.name":    "Credentials from Password Stores",
			"technique.ref":     "https://attack.mitre.org/techniques/T1555/",
			"subtechnique.name": "Windows Credential Manager",
			"subtechnique.ref":  "https://attack.mitre.org/techniques/T1555/004/",
		},
		Events: []*event.Event{
			{
				Type:      event.CreateFile,
				Tid:       2484,
				PID:       859,
				CPU:       1,
				Num:       2,
				Timestamp: ts.UnixNano(),
				Params: event.ParamsOf(
					event.NewParam(params.FileObject, params.Uint64, params.U64(uint64(12456738026482168384))),
					event.NewParam(params.FilePath, params.String, params.Str("C:\\Windows\\system32\\user32.dll")),
					event.NewParam(params.FileType, params.String, params.Str("file")),
					event.NewParam(params.FileOperation, params.Enum, params.U32(uint32(1))),
				),
				Tags: map[string]string{"foo": "bar", "fooz": "barzz"},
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
					Envs:      map[string]string{"ProgramData": "C:\\ProgramData", "COMPUTRENAME": "archrabbit", "Path": "C:\\Program Files (x86)\\Common Files\\Oracle\\Java\\javapath;C:\\WINDOWS\\system32;C:\\WINDOWS;C:\\WINDOWS\\System32\\Wbem;C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\;C:\\Program Files\\Git\\cmd;C:\\msys64\\mingw64\\bin;C:\\WINDOWS\\System32\\OpenSSH\\;C:\\Program Files (x86)\\Windows Kits\\10\\Windows Performance Toolkit\\;C:\\Program Files\\nodejs\\;C:\\rubyinstaller-2.5.7-1-x64\\bin;C:\\Program Files (x86)\\WiX Toolset v3.11\\bin;C:\\Program Files (x86)\\Windows Kits\\10\\App Certification Kit;C:\\Program Files (x86)\\Graphviz2.38\\bin;C:\\Program Files (x86)\\NSIS\\Bin;C:\\Program Files\\Jdk11\\bin;C:\\Python310;C:\\msys64\\usr\\bin;C:\\Program Files\\dotnet\\;C:\\Program Files\\Go\\bin;C:\\Program Files\\Fibratus\\Bin;C:\\Program Files\\AutoFirma\\AutoFirma;C:\\Users\\nedo\\AppData\\Local\\Programs\\Python\\Launcher\\;C:\\Scripts\\;C:\\;C:\\Users\\nedo\\AppData\\Local\\Programs\\Microsoft VS Code\\bin;C:\\Users\\nedo\\AppData\\Local\\Microsoft\\WindowsApps;C:\\Users\\nedo\\AppData\\Roaming\\npm;C:\\Users\\nedo\\AppData\\Local\\Programs\\oh-my-posh\\bin;C:\\Users\\nedo\\go\\bin"},
					Threads: map[uint32]pstypes.Thread{
						3453: {Tid: 3453, StartAddress: va.Address(140729524944768), IOPrio: 2, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
						3455: {Tid: 3455, StartAddress: va.Address(140729524944768), IOPrio: 3, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
					},
					Modules: []pstypes.Module{
						{Name: "C:\\Windows\\System32\\kernel32.dll", Size: 1233405456},
						{Name: "C:\\Windows\\System32\\ntdll.dll", Size: 133405456},
						{Name: "C:\\Windows\\System32\\shell32.dll", Size: 33405456},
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
			},
			{
				Type:      event.CreateProcess,
				Tid:       2184,
				PID:       1022,
				CPU:       2,
				Num:       3,
				Timestamp: ts.UnixNano(),
				Params: event.ParamsOf(
					event.NewParam(params.Cmdline, params.String, params.Str("C:\\Windows\\system32\\svchost.exe -k RPCSS")),
					event.NewParam(params.Exe, params.String, params.Str("C:\\Windows\\system32\\svchost.exe")),
					event.NewParam(params.UserSID, params.String, params.Str("admin\\SYSTEM")),
				),
				Tags: map[string]string{"foo": "bar", "fooz": "barzz"},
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
					Envs:      map[string]string{"ProgramData": "C:\\ProgramData", "COMPUTRENAME": "archrabbit"},
					Threads: map[uint32]pstypes.Thread{
						3453: {Tid: 3453, StartAddress: va.Address(140729524944768), IOPrio: 2, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
						3455: {Tid: 3455, StartAddress: va.Address(140729524944768), IOPrio: 3, PagePrio: 5, KstackBase: va.Address(18446677035730165760), KstackLimit: va.Address(18446677035730137088), UstackLimit: va.Address(86376448), UstackBase: va.Address(86372352)},
					},
					Modules: []pstypes.Module{
						{Name: "C:\\Windows\\System32\\kernel32.dll", Size: 1233405456},
						{Name: "C:\\Windows\\System32\\ntdll.dll", Size: 133405456},
						{Name: "C:\\Windows\\System32\\shell32.dll", Size: 33405456},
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
			},
		},
	})

	require.NoError(t, err)
	doc, err := htmlquery.Parse(strings.NewReader(out))
	require.NoError(t, err)

	alertTitle := htmlquery.FindOne(doc, "//h1")

	require.NotNil(t, alertTitle)
	assert.Equal(t, "Suspicious access to Windows Vault files", htmlquery.InnerText(alertTitle))
	assert.Contains(t, out, "05:06:07 PM", "the event time must be rendered")
}

func TestRenderHTMLTemplateMarkup(t *testing.T) {
	const link = `<a href="http://attacker.test">Sign in</a><img src="http://attacker.test/p.png">`

	var tests = []struct {
		name string
		text string
		want string // the text in the rendered mail
	}{
		{"inline html", "`cmd.exe` spawned " + link, "cmd.exe spawned " + link},
		{"html block", "<script>alert(1)</script>\n" + link, "<script>alert(1)</script> " + link},
		{"html in code span", "`" + link + "`", link},
		{"link", "run [Sign in](http://attacker.test)", "run [Sign in](http://attacker.test)"},
		{"image", "run ![](http://attacker.test/p.png)", "run ![](http://attacker.test/p.png)"},
		{"reference link", "run [Sign in][1]\n\n[1]: http://attacker.test", "run [Sign in][1] [1]: http://attacker.test"},
		{"autolink", "run <http://attacker.test>", "run <http://attacker.test>"},
		{"bare url", "run http://attacker.test and www.attacker.test", "run http://attacker.test and www.attacker.test"},
		{"formatting", "**cmd.exe** wrote _a.dmp_\n\n- one", "cmd.exe wrote a.dmp one"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			out, err := renderHTMLTemplate(alertsender.NewAlert("Suspicious script", tt.text, nil, alertsender.High))
			require.NoError(t, err)
			requireNoMarkup(t, out)
			doc, err := htmlquery.Parse(strings.NewReader(out))
			require.NoError(t, err)
			assert.Contains(t, strings.Join(strings.Fields(htmlquery.InnerText(doc)), " "), tt.want)
		})
	}

	t.Run("event", func(t *testing.T) {
		alert := alertsender.NewAlertWithEvents("Suspicious script "+link, "", nil, alertsender.High, []*event.Event{
			{
				Type: event.RegSetValue,
				Params: event.ParamsOf(
					event.NewParam(params.RegPath, params.String, params.Str(`HKCU\Run\path `+link)),
					event.NewParam(params.RegData, params.String, params.Str("data "+link)),
				),
				PS: &pstypes.PS{
					Name:    "name " + link,
					Exe:     "exe " + link,
					Cmdline: "cmdline " + link,
					Cwd:     "cwd " + link,
					Parent:  &pstypes.PS{Name: "parent " + link, Parent: &pstypes.PS{Name: "ancestor " + link}},
				},
			},
		})
		alert.Description = "description " + link
		out, err := renderHTMLTemplate(alert)
		require.NoError(t, err)
		requireNoMarkup(t, out)
		doc, err := htmlquery.Parse(strings.NewReader(out))
		require.NoError(t, err)
		text := htmlquery.InnerText(doc)
		for _, s := range []string{"script ", "path ", "data ", "name ", "exe ", "cmdline ", "cwd ", "parent ", "ancestor ", "description "} {
			assert.Contains(t, text, s+link)
		}
		// the summary still highlights the values
		assert.Contains(t, out, codeTag+"name &lt;a href")
	})
}

// requireNoMarkup ensures the elements the attacker picks aren't live in the mail.
func requireNoMarkup(t *testing.T, out string) {
	t.Helper()
	doc, err := htmlquery.Parse(strings.NewReader(out))
	require.NoError(t, err)
	for _, expr := range []string{"//a", "//img", "//script"} {
		require.Nil(t, htmlquery.FindOne(doc, expr), "%s in the mail", expr)
	}
}
