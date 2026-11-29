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

package rulemodel

import (
	"github.com/rabbitstack/fibratus/pkg/eval"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func syntheticEvents() map[string]*event.Event {
	ps := &pstypes.PS{
		PID:     1023,
		Ppid:    345,
		Name:    "cmd.exe",
		Cmdline: `cmd.exe /c whoami`,
		SID:     `LOCAL\tor`,
		Parent:  &pstypes.PS{PID: 345, Name: "explorer.exe"},
	}
	withPS := func(typ event.Type) *event.Event {
		return &event.Event{Type: typ, PID: 1023, Tid: 2048, Host: "kitty", PS: ps}
	}
	return map[string]*event.Event{
		"empty":        {},
		"createproc":   withPS(event.CreateProcess),
		"createthread": withPS(event.CreateThread),
		"createfile":   withPS(event.CreateFile),
		"regsetvalue":  withPS(event.RegSetValue),
		"connect":      withPS(event.Connect),
		"querydns":     withPS(event.QueryDNS),
		"virtualalloc": withPS(event.VirtualAlloc),
		"loadmodule":   withPS(event.LoadModule),
		"no ps":        {Type: event.CreateFile, PID: 1023, Params: event.ParamsOf(event.NewParam(params.FilePath, params.String, params.Str(`C:\a.dll`)))},
	}
}

func TestBoundExtractionMatchesTrialExtraction(t *testing.T) {
	var flds []eval.Field
	for _, fi := range fields.Get() {
		f := eval.Field{Name: fi.Field, Value: string(fi.Field)}
		// fields with an argument need a valid one
		if fi.Argument != nil {
			switch fi.Field {
			case fields.EvtArg:
				f.Arg = "cmdline"
			case fields.PsAncestor:
				f.Arg = "1"
			default:
				if !fi.Argument.Optional {
					continue
				}
			}
		}
		flds = append(flds, f)
	}
	require.Greater(t, len(flds), 100)

	// the extractor is configured for all the fields, as the broadest rule would
	x := eval.NewExtractor(New(), flds)

	assertEvaluatorInvariants(t, x, flds, syntheticEvents())
}

func TestPEFieldsAreBoundToTheirEvaluators(t *testing.T) {
	prog, err := eval.NewProgram("pe", `ps.pe.imphash = 'x' and ps.signature.trusted = true and ps.name = 'cmd.exe'`, eval.WithModel(New()))
	require.NoError(t, err)

	x := eval.NewExtractor(New(), prog.GetFields())
	require.Len(t, x.Fields(), 3)
	for _, f := range x.Fields() {
		assert.NotNil(t, x.Evaluator(f), f.String())
	}
}

// TestBoundPEFieldConfiguresPEOptions checks that the PE directories to
// parse are learned from a PE field referenced only through a bound variable.
func TestBoundPEFieldConfiguresPEOptions(t *testing.T) {
	prog, err := eval.NewProgram("bound.pe", `sequence
	|evt.name = 'CreateProcess'| as e1
	|evt.name = 'CreateFile' and ps.sid = $e1.ps.pe.imphash|`, eval.WithModel(New()))
	require.NoError(t, err)

	require.Len(t, prog.GetBoundFields(), 1)
	assert.Equal(t, "ps.pe.imphash", prog.GetBoundFields()[0].String())

	var configured eval.Fields
	for _, f := range prog.GetBoundFields() {
		configured.Add(f.Name, f.Value, f.Arg)
	}
	opts := New().Prepare(configured, nil).(*env).peOpts
	assert.NotEqual(t, uint32(0), opts&uint32(PEImphash), "the imphash is needed")

	// the field is configured, but not extracted from the evaluated event
	for _, f := range prog.GetFields() {
		assert.NotEqual(t, "ps.pe.imphash", f.String())
	}
}
