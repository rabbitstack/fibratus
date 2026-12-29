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
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInterpolateFields(t *testing.T) {
	m := newFakeModel()
	m.evaluators[fields.PsName] = &StringEvaluator{Field: fields.PsName, Get: func(ctx *Context) string {
		if ctx.Evt.PS == nil {
			return ""
		}
		return ctx.Evt.PS.Name
	}}
	m.evaluators[fields.FilePath] = &StringEvaluator{Field: fields.FilePath, Get: func(ctx *Context) string {
		return ctx.Evt.GetParamAsString(params.FilePath)
	}}
	m.evaluators[fields.FilePathStem] = &StringEvaluator{Field: fields.FilePathStem, Get: func(ctx *Context) string {
		path := ctx.Evt.GetParamAsString(params.FilePath)
		return strings.TrimSuffix(path, filepath.Ext(path))
	}}
	m.evaluators[fields.NetDIP] = &IPEvaluator{Field: fields.NetDIP, Get: func(ctx *Context) net.IP {
		return ctx.Evt.Params.GetIPByName(params.NetDIP)
	}}

	taskmgr := &pstypes.PS{Name: "taskmgr.exe", Ppid: 345}
	dump := &event.Event{
		PID: 1023,
		PS:  taskmgr,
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
			"Credential discovery via %ps.name (%evt.arg[cmdline]) and pid %evt.pid",
			"Credential discovery via VaultCmd.exe (VaultCmd.exe /listcreds:Windows Credentials /all) and pid 1023",
			[]*event.Event{{
				PID: 1023,
				PS:  &pstypes.PS{Name: "VaultCmd.exe", Ppid: 345},
				Params: event.ParamsOf(
					event.NewParam(params.Cmdline, params.String, params.Str(`VaultCmd.exe /listcreds:Windows Credentials /all`)),
				),
			}},
		},
		{
			"missing process",
			"Credential discovery via %ps.name and pid %evt.pid",
			"Credential discovery via N/A and pid 1023",
			[]*event.Event{{PID: 1023}},
		},
		{
			"indexed events",
			"Process <code>%1.ps.name</code> wrote the <code>%2.file.path</code> dump",
			"Process <code>taskmgr.exe</code> wrote the <code>C:\\Users\\neo\\Temp\\lsass.dump</code> dump",
			[]*event.Event{{PID: 1023, PS: taskmgr}, dump},
		},
		{
			"implicit first event",
			"Process <code>%ps.name</code> wrote the <code>%2.file.path</code> dump",
			"Process <code>taskmgr.exe</code> wrote the <code>C:\\Users\\neo\\Temp\\lsass.dump</code> dump",
			[]*event.Event{{PID: 1023, PS: taskmgr}, dump},
		},
		{
			"name of a field that begins like another one",
			"%file.path was called %file.path.stem, and %1.file.path is %1.file.path.stem.",
			"C:\\Users\\neo\\Temp\\lsass.dump was called C:\\Users\\neo\\Temp\\lsass, " +
				"and C:\\Users\\neo\\Temp\\lsass.dump is C:\\Users\\neo\\Temp\\lsass.",
			[]*event.Event{dump},
		},
		{
			"value that looks like a field",
			"%ps.name wrote %file.path",
			"%file.path wrote C:\\Users\\neo\\Temp\\lsass.dump",
			[]*event.Event{{PS: &pstypes.PS{Name: "%file.path"}, Params: dump.Params}},
		},
		{
			"missing address",
			"Connection to %net.dip",
			"Connection to N/A",
			[]*event.Event{{PID: 1023}},
		},
		{
			"missing event",
			"%ps.name wrote %2.file.path",
			"taskmgr.exe wrote %2.file.path",
			[]*event.Event{{PS: taskmgr}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := NewProgram("interpolation", `evt.name = 'x'`, WithModel(m), WithInterpolation(tt.original))
			require.NoError(t, err)
			assert.Equal(t, tt.interpolated, p.InterpolateFields(tt.evts))
		})
	}
}

func TestGetOutputFields(t *testing.T) {
	names := func(opts ...Option) (names []fields.Field) {
		p, err := NewProgram("output", `evt.name = 'x'`, append(opts, WithModel(newFakeModel()))...)
		require.NoError(t, err)
		for _, f := range p.GetOutputFields() {
			names = append(names, f.Name)
		}
		return names
	}
	assert.Empty(t, names())
	assert.ElementsMatch(t, []fields.Field{fields.PsName, fields.FilePath}, names(WithInterpolation("%ps.name wrote %2.file.path and %1.ps.name.")))
}

func FuzzModifiers(f *testing.F) {
	f.Add("%1.ps.name (%evt.arg[cmdline]) wrote %2.file.path.stem.")
	f.Add("%ps.name%ps.name is at 100%.")
	f.Fuzz(func(t *testing.T, text string) {
		var end int
		for _, m := range modifiers(text) {
			require.GreaterOrEqual(t, m.start, end, "the modifiers overlap")
			end = m.end
			assert.True(t, strings.HasPrefix(text[m.start:m.end], "%"+m.ordinal))
			assert.True(t, strings.HasSuffix(text[m.start:m.end], m.field))
		}
	})
}
