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
	"strings"
	"sync"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/event/params"
	htypes "github.com/rabbitstack/fibratus/pkg/handle/types"
	pex "github.com/rabbitstack/fibratus/pkg/pe"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestTemplateUnknownField(t *testing.T) {
	template := "{{ .Num }} {{NUllField1}} {{.Type}}"
	_, err := NewFormatter(template)
	require.Error(t, err, "NUllField1 is not a known field name. Maybe you meant one of the following fields: .CPU .Category .Cmd .Cwd .Description .Exe .Handles .Host .Params .Tags .Pid .Ppid .Process .Num .Sid .Tid .Timestamp .Type")
}

func TestTemplateEmptyField(t *testing.T) {
	template := "{{ .Num }} {{}} {{.Type}}"
	_, err := NewFormatter(template)
	require.Error(t, err, "empty field found at position 2")

	template1 := "{{ .Num }} {{.CPU}} -  ({{.Type}}) -- pid: {{}} {{ .Params.Pid }} ({{.Params}}) {{ .Tags }}"
	_, err = NewFormatter(template1)
	require.Error(t, err, "empty field found at position 4")
}

func TestTemplateSyntaxError(t *testing.T) {
	template := "{{ .Num }} {{.CPU}} {.Type}}"
	_, err := NewFormatter(template)
	require.Error(t, err, "template syntax error near field #3: {{ .Num }} {{.CPU}} {.Type}}")
}

func TestFormat(t *testing.T) {
	template := "{{ .Num }} {{.CPU}} -  ({{.Type}}) -- pid: {{ .Params.Pid }} ({{.Params}}) {{ .Tags }}"
	f, err := NewFormatter(template)
	require.NoError(t, err)
	pars := ParamsOf(
		NewParam(params.ProcessID, params.PID, params.U32(uint32(876))),
	)
	s := f.Format(&Event{CPU: uint16(4), Type: CreateProcess, Num: uint64(1999), Params: pars, Tags: map[string]string{"key1": "value1"}})
	assert.Equal(t, "1999 4 -  (CreateProcess) -- pid: 876 (pid➜ 876) key1: value1", string(s))
}

func TestFormatPS(t *testing.T) {
	template := "{{ .Num }} {{ .Process }} ({{ .Cwd }}) {{ .Ppid }} ({{ .Sid }})"
	f, err := NewFormatter(template)
	require.NoError(t, err)
	pars := ParamsOf(
		NewParam(params.ProcessID, params.PID, params.U32(uint32(876))),
	)
	s := f.Format(&Event{
		CPU:    uint16(4),
		Num:    uint64(1999),
		Params: pars,
		PS: &pstypes.PS{
			Name: "cmd.exe",
			Cwd:  "C:/Windows/System32",
			SID:  "nedo/archrabbit",
			Ppid: 2324,
			Handles: htypes.Handles{
				{Name: "C:/Windows/notepad.exe", Type: "File"},
				{Name: "HKEY_LOCAL_MACHINE/Software", Type: "Key"},
			},
		},
	})
	assert.Equal(t, "1999 cmd.exe (C:/Windows/System32) 2324 (nedo/archrabbit)", string(s))
}

// The outputs render the event on their own goroutines, while the state of its
// process is still being updated.
func TestRenderProcessConcurrentAccess(t *testing.T) {
	parent := &pstypes.PS{PID: 1, Name: "explorer.exe", Exe: `C:\Windows\explorer.exe`}
	child := &pstypes.PS{PID: 2, Name: "cmd.exe", Exe: "cmd.exe", Parent: parent}
	evt := &Event{Type: CreateFile, PS: child}

	f, err := NewFormatter("{{ .Exe }} {{ .Pexe }} {{ .Pname }} {{ .Pcmd }} {{ .PE }}")
	require.NoError(t, err)
	cf := NewColorFormatter(f)
	cf.enabled = true

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 200 {
			assert.NotEmpty(t, f.Format(evt))
			assert.NotEmpty(t, cf.Format(evt))
			assert.True(t, json.Valid(evt.MarshalJSON()))
		}
	})
	wg.Go(func() {
		for i := range 200 {
			addr := va.Address(i + 1)
			child.AddModule(pstypes.Module{Name: `C:\` + strings.Repeat("d", i) + `\cmd.exe`, BaseAddress: addr})
			child.RemoveModule(addr)
			child.AddHandle(htypes.Handle{Num: windows.Handle(i), Name: "handle", Type: "File"})
			child.RemoveHandle(windows.Handle(i))
			child.SetParent(nil)
			child.SetParent(parent)
			child.Lock()
			child.PE = &pex.PE{
				Sections:         []pex.Sec{{Name: ".text"}},
				Symbols:          []string{"SelectObject"},
				Imports:          []string{"GDI32.dll"},
				VersionResources: map[string]string{"FileDescription": "Notepad"},
			}
			child.Unlock()
		}
	})
	wg.Wait()
}

func TestNormalizeTemplate(t *testing.T) {
	assert.Equal(t, "{{.Num}}   {{.CPU}}", normalizeTemplate("{{ .Num }}   {{   .CPU   }}"))
}

func TestIsTemplateBalanced(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantOK  bool
		wantPos int
	}{
		{
			name:    "balanced templates",
			input:   "{{ .Num }} {{.CPU}}",
			wantOK:  true,
			wantPos: -1,
		},
		{
			name:    "balanced templates with other delimiters",
			input:   "{{ .Num }} ({{.CPU}}) [] {{.Type}}",
			wantOK:  true,
			wantPos: -1,
		},
		{
			name:    "single opening brace",
			input:   "{{ .Num }} {.CPU}} {{.Type}}",
			wantOK:  false,
			wantPos: 2,
		},
		{
			name:    "single template",
			input:   "{.Num}",
			wantOK:  false,
			wantPos: 1,
		},
		{
			name:    "unmatched closing braces",
			input:   "{{ .Num }} .CPU }}",
			wantOK:  false,
			wantPos: 2,
		},
		{
			name:    "triple opening brace",
			input:   "{{{ .Num }} {{.CPU}} {{} {{ .Params }} { .Params.pid}}",
			wantOK:  false,
			wantPos: 1,
		},
		{
			name:    "empty template",
			input:   "{{ .Num }} {{.CPU}} {{} {{ .Params }} { .Params.pid}}",
			wantOK:  false,
			wantPos: 3,
		},
		{
			name:    "empty template with other delimiters",
			input:   "({{ .Num }}) {{.CPU}} {{}} {{ .Params }} { .Params.pid}}",
			wantOK:  false,
			wantPos: 5,
		},
		{
			name:    "malformed closing delimiter",
			input:   "{{ .Num } {{.CPU}} {.Type}}",
			wantOK:  false,
			wantPos: 1,
		},
		{
			name:    "unmatched closing brace",
			input:   "{{ .Num }} {{.CPU}} {.Type}}",
			wantOK:  false,
			wantPos: 3,
		},
		{
			name:    "malformed template in complex input",
			input:   "{{ .Num }} {{.CPU}} -  ({{.Type}}) -- pid: {{]} {{ .Params.Pid }} ({{.Params}}) {{ .Tags }}",
			wantOK:  false,
			wantPos: 4,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ok, pos := isTemplateBalanced(tt.input)

			require.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantPos, pos)
		})
	}
}

func TestFormatterRejectsRenamedFields(t *testing.T) {
	for _, field := range []string{".Seq", ".Meta"} {
		_, err := NewFormatter("{{ " + field + " }}")
		require.ErrorContains(t, err, field+" is not a known field name")
	}
}
