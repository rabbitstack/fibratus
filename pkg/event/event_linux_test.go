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

func TestEventTypeHelpers(t *testing.T) {
	e := &Event{Type: Execve, PID: 1}
	assert.False(t, e.IsCreateProcess())
	assert.Equal(t, Process, e.Category())
	assert.Equal(t, Execve, e.Type)

	processClone := &Event{Type: Clone, Params: Params{}}
	processClone.Params.Append(params.CloneFlags, params.Uint64, params.U64(uint64(0)))
	assert.True(t, processClone.IsCreateProcess())
	assert.False(t, processClone.IsCreateThread())

	threadClone := &Event{Type: Clone, Params: Params{}}
	threadClone.Params.Append(params.CloneFlags, params.Uint64, params.U64(unix.CLONE_THREAD))
	assert.False(t, threadClone.IsCreateProcess())
	assert.True(t, threadClone.IsCreateThread())
}

// isPadding reports whether the schema entry stands for bytes to skip. There
// are none on Linux.
func isPadding(params.ParamInfo) bool { return false }
