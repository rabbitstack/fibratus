//go:build linux

/*
 * Copyright 2026 by Mostafa Moradian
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

	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

func TestParamBasics(t *testing.T) {
	p := NewParam(params.ProcessID, params.PID, params.U32(42))
	assert.Equal(t, "42", p.String())

	pars := Params{}
	pars.Append(params.ProcessName, params.String, params.Str("bash"))
	assert.Equal(t, "bash", pars.GetStringByName(params.ProcessName))
}

func TestEventPredicates(t *testing.T) {
	type is struct{ createProcess, createThread, mapFile, terminateProcess bool }
	flags := func(v uint64) Param { return NewParam(params.CloneFlags, params.Uint64, params.U64(v)) }
	fd := NewParam(params.FD, params.Int64, params.I64(3))

	tests := map[string]struct {
		typ  Type
		ret  int64
		pars Params
		want is
	}{
		"fork":              {Clone, 10, Params{flags(uint64(unix.SIGCHLD))}, is{createProcess: true}},
		"failed fork":       {Clone, -int64(unix.EAGAIN), Params{flags(uint64(unix.SIGCHLD))}, is{}},
		"thread":            {Clone, 10, Params{flags(unix.CLONE_THREAD | unix.CLONE_VM)}, is{createThread: true}},
		"failed thread":     {Clone, -int64(unix.EAGAIN), Params{flags(unix.CLONE_THREAD)}, is{}},
		"file mapping":      {Mmap, 0x7f0000000000, Params{fd}, is{mapFile: true}},
		"failed mapping":    {Mmap, -int64(unix.EACCES), Params{fd}, is{}},
		"anonymous mapping": {Mmap, 0x7f0000000000, nil, is{}},
		"exit":              {Exit, 256, nil, is{terminateProcess: true}},
		"thread exit":       {ExitThread, 0, nil, is{}},
		"execution":         {Execve, 0, nil, is{}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			e := &Event{Type: tt.typ, Params: append(tt.pars, NewParam(params.Retval, params.Int64, params.I64(tt.ret)))}
			assert.Equal(t, tt.want, is{e.IsCreateProcess(), e.IsCreateThread(), e.IsMapFile(), e.IsTerminateProcess()})
		})
	}
}

func TestCopyPlatformFields(t *testing.T) {
	e := &Event{platformFields: platformFields{BootTime: 859, ExecID: 3, StateOnly: true}}

	c := e.Clone()
	assert.Equal(t, uint64(859), c.BootTime)
	assert.Equal(t, uint64(3), c.ExecID)
	assert.True(t, c.StateOnly)

	c.Reset()
	assert.Zero(t, c.platformFields)
}

// isPadding reports whether the schema entry stands for bytes to skip. There
// are none on Linux.
func isPadding(params.ParamInfo) bool { return false }
