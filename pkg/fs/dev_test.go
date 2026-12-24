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
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
	m = newTestDevMapper(
		dosDevice{"\\Device\\HarddiskVolume1", "C:"},
		dosDevice{"\\Device\\HarddiskVolume5", "\\Device\\HarddiskVolume5"},
	)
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
	m := newTestDevMapper(
		dosDevice{`\Device\HarddiskVolume1`, "C:"},
		dosDevice{`\Device\HarddiskVolume12`, "D:"},
		dosDevice{`\Device\HarddiskVolume3`, "E:"},
		dosDevice{`\Device\HarddiskVolume3`, "F:"},
		dosDevice{`\Device\LanmanRedirector\;Z:000000000003e7f9\server\share`, "Z:"},
	)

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
	assert.Len(t, m.devs.Load().devs, 3)
}

func TestConvertCachesConversions(t *testing.T) {
	m := newTestDevMapper(dosDevice{"\\Device\\HarddiskVolume1", "C:"})
	m.sysroot = "C:\\Windows"

	for _, path := range []string{"\\Device\\HarddiskVolume1\\Windows\\System32\\ntdll.dll", "\\SystemRoot\\System32\\ntdll.dll"} {
		assert.Equal(t, "C:\\Windows\\System32\\ntdll.dll", m.Convert(path))
		assert.Zero(t, testing.AllocsPerRun(100, func() { m.Convert(path) }))
	}
}

func TestConvertCacheCollision(t *testing.T) {
	m := newTestDevMapper(dosDevice{"\\Device\\HarddiskVolume1", "C:"})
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

func TestConvertDoesNotKeepOutlierPaths(t *testing.T) {
	const device = "\\Device\\HarddiskVolume1"

	tests := []struct {
		name string
		len  int
		kept bool
	}{
		{"longest kept path", maxConvPathLen, true},
		{"path over the limit", maxConvPathLen + 1, false},
		{"longest possible path", 32767, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := newTestDevMapper(dosDevice{device, "C:"})
			file := "\\" + strings.Repeat("p", tt.len-len(device)-1)

			for range 2 {
				assert.Equal(t, "C:"+file, m.Convert(device+file))
			}
			kept := slices.ContainsFunc(m.conv[:], func(s convSlot) bool { return s.dev != "" || s.dos != "" })
			assert.Equal(t, tt.kept, kept)
		})
	}
}

func TestDevMapperUpdate(t *testing.T) {
	sys := dosDevice{`\Device\HarddiskVolume1`, "C:"}
	usb := dosDevice{`\Device\HarddiskVolume9`, "E:"}
	path := `\Device\HarddiskVolume9\docs\report.docx`

	m := newTestDevMapper(sys)
	now := time.Now()
	require.Equal(t, path, m.Convert(path))

	// the plugged device resolves right away
	assert.Zero(t, m.update([]dosDevice{sys, usb}, now))
	assert.Equal(t, `E:\docs\report.docx`, m.Convert(path))

	// the removed device keeps resolving for late events
	expiry := m.update([]dosDevice{sys}, now)
	assert.Equal(t, now.Add(removalGrace), expiry)
	assert.Equal(t, `E:\docs\report.docx`, m.Convert(path))
	assert.Equal(t, expiry, m.update([]dosDevice{sys}, now.Add(removalGrace/2)))
	assert.Equal(t, `E:\docs\report.docx`, m.Convert(path))

	// and is dropped after the grace period
	assert.Zero(t, m.update([]dosDevice{sys}, expiry))
	assert.Equal(t, path, m.Convert(path))
	assert.Equal(t, []dosDevice{sys}, m.devs.Load().devs)
	assert.Empty(t, m.removed)

	// a device that returns within the grace period is no longer removed
	m.update([]dosDevice{sys, usb}, now)
	m.update([]dosDevice{sys}, now)
	assert.Zero(t, m.update([]dosDevice{sys, usb}, now))
	assert.Empty(t, m.removed)
}

func TestDevMapperUpdateInvalidatesConversions(t *testing.T) {
	sys := dosDevice{`\Device\HarddiskVolume1`, "C:"}
	path := `\Device\HarddiskVolume9\docs\report.docx`

	m := newTestDevMapper(sys, dosDevice{`\Device\HarddiskVolume9`, "E:"})
	require.Equal(t, `E:\docs\report.docx`, m.Convert(path))

	// the volume name is reused by a device mounted under another letter
	gen := m.devs.Load().gen
	m.update([]dosDevice{sys, {`\Device\HarddiskVolume9`, "F:"}}, time.Now())
	assert.Equal(t, gen+1, m.devs.Load().gen)
	assert.Equal(t, `F:\docs\report.docx`, m.Convert(path))

	// an unchanged scan keeps the cached conversions
	m.update([]dosDevice{sys, {`\Device\HarddiskVolume9`, "F:"}}, time.Now())
	assert.Equal(t, gen+1, m.devs.Load().gen)
}

func TestDevMapperWatch(t *testing.T) {
	m := newDevMapper()
	fake := dosDevice{`\Device\HarddiskVolume999`, "Q:"}
	scanned := m.devs.Load().devs

	// the first scan retains the stale device behind the scanned ones
	m.devs.Store(&devTable{devs: append([]dosDevice{fake}, scanned...)})
	require.NoError(t, m.Watch())
	require.NoError(t, m.Watch())
	require.Eventually(t, func() bool { return m.devs.Load().gen == 1 }, 5*time.Second, 10*time.Millisecond)

	// the volume notification triggers the rescan
	m.devs.Store(&devTable{gen: 100, devs: append([]dosDevice{fake}, scanned...)})
	onVolumeChange(0, 0, 0, 0, 0)
	require.Eventually(t, func() bool { return m.devs.Load().gen == 101 }, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, `Q:\a.txt`, m.Convert(`\Device\HarddiskVolume999\a.txt`))

	require.NoError(t, m.Unwatch())
	require.NoError(t, m.Unwatch())
}

// newTestDevMapper returns the mapper with the given devices in place of the scanned ones.
func newTestDevMapper(devs ...dosDevice) *DevMapper {
	m := newDevMapper()
	var table []dosDevice
	for _, d := range devs {
		table = appendDevice(table, d.name, d.drive)
	}
	m.devs.Store(&devTable{devs: table})
	return m
}

func BenchmarkConvert(b *testing.B) {
	m := newTestDevMapper(dosDevice{"\\Device\\HarddiskVolume1", "C:"})
	path := "\\Device\\HarddiskVolume1\\Windows\\System32\\kernelbase.dll"

	b.ReportAllocs()
	for b.Loop() {
		m.Convert(path)
	}
}
