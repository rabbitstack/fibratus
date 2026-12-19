//go:build windows
// +build windows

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

package fs

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

var drives = []string{
	"A",
	"B",
	"C",
	"D",
	"E",
	"F",
	"G",
	"H",
	"I",
	"J",
	"K",
	"L",
	"M",
	"N",
	"O",
	"P",
	"Q",
	"R",
	"S",
	"T",
	"U",
	"V",
	"W",
	"X",
	"Y",
	"Z"}

func TestConvertDosDevice(t *testing.T) {
	m := GetDevMapper()
	files := make([]string, 0, len(drives))

	for _, drive := range drives {
		files = append(files, fmt.Sprintf("%s:\\Windows\\system32\\kernel32.dll", drive))
	}

	var filename string
	for i := 0; i < len(drives); i++ {
		filename = m.Convert(fmt.Sprintf("\\Device\\HarddiskVolume%d\\Windows\\system32\\kernel32.dll", i))
		if !strings.HasPrefix(filename, "\\Device") {
			break
		}
	}
	assert.Contains(t, files, filename)

	// a fresh mapper, so the conversions above aren't served from its cache
	m = newDevMapper()
	m.addDevice("\\Device\\HarddiskVolume1", "C:")
	m.addDevice("\\Device\\HarddiskVolume5", "\\Device\\HarddiskVolume5")
	m.sysroot = "C:\\Windows"

	var tests = []struct {
		inputFilename    string
		expectedFilename string
	}{
		{"\\Device\\HarddiskVolume1\\Windows\\system32\\kernel32.dll", "C:\\Windows\\system32\\kernel32.dll"},
		{"\\Device\\HarddiskVolume5\\Windows\\system32\\kernel32.dll", "\\Device\\HarddiskVolume5\\Windows\\system32\\kernel32.dll"},
		{"\\Device\\vmsmb\\VSMB-{dcc079ae-60ba-4d07-847c-3493609c0870}\\os\\Windows\\System32\\ntdll.dll", "C:\\Windows\\System32\\ntdll.dll"},
		{"\\SystemRoot\\system32\\drivers\\wd\\WdNisDrv.sys", "C:\\Windows\\system32\\drivers\\wd\\WdNisDrv.sys"},
		{"\\SYSTEMROOT\\system32\\drivers\\wd\\WdNisDrv.sys", "C:\\Windows\\system32\\drivers\\wd\\WdNisDrv.sys"},
		{"\\Device\\Mup", "\\Device\\Mup"},
	}

	for _, tt := range tests {
		t.Run(tt.inputFilename, func(t *testing.T) {
			assert.Equal(t, tt.expectedFilename, m.Convert(tt.inputFilename))
		})
	}
}

func TestConvertMatchesWholeDevice(t *testing.T) {
	m := newDevMapper()
	m.devs = nil
	m.addDevice(`\Device\HarddiskVolume1`, "C:")
	m.addDevice(`\Device\HarddiskVolume12`, "D:")
	m.addDevice(`\Device\HarddiskVolume3`, "E:")
	m.addDevice(`\Device\HarddiskVolume3`, "F:")
	m.addDevice(`\Device\LanmanRedirector\;Z:000000000003e7f9\server\share`, "Z:")

	var tests = []struct {
		path string
		want string
	}{
		{`\Device\HarddiskVolume1\Windows\notepad.exe`, `C:\Windows\notepad.exe`},
		{`\Device\HarddiskVolume12\Windows\notepad.exe`, `D:\Windows\notepad.exe`},
		{`\Device\HarddiskVolume3\Windows\notepad.exe`, `F:\Windows\notepad.exe`},
		{`\Device\HarddiskVolume1`, "C:"},
		{`\Device\HarddiskVolume2\Windows\notepad.exe`, `\Device\HarddiskVolume2\Windows\notepad.exe`},
		{`\Device\LanmanRedirector\;Z:000000000003e7f9\server\share\a.txt`, `\Device\LanmanRedirector\;Z:000000000003e7f9\server\share\a.txt`},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, m.Convert(tt.path), tt.path)
	}
	assert.Len(t, m.devs, 3)
}

func TestConvertCachesConversions(t *testing.T) {
	m := newDevMapper()
	m.addDevice("\\Device\\HarddiskVolume1", "C:")
	m.sysroot = "C:\\Windows"

	for _, path := range []string{"\\Device\\HarddiskVolume1\\Windows\\System32\\ntdll.dll", "\\SystemRoot\\System32\\ntdll.dll"} {
		assert.Equal(t, "C:\\Windows\\System32\\ntdll.dll", m.Convert(path))
		assert.Zero(t, testing.AllocsPerRun(100, func() { m.Convert(path) }))
	}
}

func TestConvertCacheCollision(t *testing.T) {
	m := newDevMapper()
	m.addDevice("\\Device\\HarddiskVolume1", "C:")
	// more distinct paths than slots evict each other, but never mix up
	for i := range convCacheSize * 2 {
		path := fmt.Sprintf("\\Device\\HarddiskVolume1\\dir\\%d.dll", i)
		assert.Equal(t, fmt.Sprintf("C:\\dir\\%d.dll", i), m.Convert(path))
	}
	for i := range convCacheSize * 2 {
		path := fmt.Sprintf("\\Device\\HarddiskVolume1\\dir\\%d.dll", i)
		assert.Equal(t, fmt.Sprintf("C:\\dir\\%d.dll", i), m.Convert(path))
	}
}

func BenchmarkConvert(b *testing.B) {
	m := newDevMapper()
	m.addDevice("\\Device\\HarddiskVolume1", "C:")
	path := "\\Device\\HarddiskVolume1\\Windows\\System32\\kernelbase.dll"

	b.ReportAllocs()
	for b.Loop() {
		m.Convert(path)
	}
}
