/*
 * Copyright 2021-present by Nedim Sabic Sabic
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

	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCopyEvent() *Event {
	return &Event{
		Seq:       10,
		Timestamp: time.Unix(1700000000, 0),
		PID:       859,
		Tid:       2484,
		Evasions:  1,
		Type:      1,
		CPU:       3,
		Host:      "archrabbit",
		PS:        &pstypes.PS{PID: 859},
		Params: ParamsOf(
			NewParam("path", params.Path, params.Str(`C:\Windows\notepad.exe`)),
			NewParam("data", params.Binary, params.Bin([]byte{1, 2, 3})),
		),
		Metadata:  Metadata{"tag": "a"},
		Callstack: callstack.Callstack{{Symbol: "CreateProcessW"}},
	}
}

func TestCopyTo(t *testing.T) {
	e := newCopyEvent()
	// the destination is a recycled event with leftovers of another one
	c := &Event{
		Params:   ParamsOf(NewParam("a", params.Path, params.Str("x")), NewParam("b", params.Path, params.Str("y")), NewParam("c", params.Path, params.Str("z"))),
		Metadata: Metadata{"stale": "b"},
	}
	c.Reset()
	c.Metadata["stale"] = "b"
	backing := &c.Params[:1][0]

	e.CopyTo(c)

	assert.Equal(t, e.Seq, c.Seq)
	assert.Equal(t, e.Timestamp, c.Timestamp)
	assert.Equal(t, e.PID, c.PID)
	assert.Equal(t, e.Tid, c.Tid)
	assert.Equal(t, e.Evasions, c.Evasions)
	assert.Equal(t, e.Type, c.Type)
	assert.Equal(t, e.CPU, c.CPU)
	assert.Equal(t, e.Host, c.Host)
	assert.Same(t, e.PS, c.PS)
	require.Len(t, c.Params, 2)
	assert.Equal(t, `C:\Windows\notepad.exe`, c.Params[0].Value.Str())
	assert.Equal(t, []byte{1, 2, 3}, c.Params[1].Value.Bytes())
	assert.Equal(t, e.Params[1].Type(), c.Params[1].Type())
	assert.Equal(t, e.Callstack, c.Callstack)
	assert.Equal(t, Metadata{"tag": "a"}, c.Metadata)
	assert.Same(t, backing, &c.Params[0], "the params storage must be reused")

	// the copy is deep, so the source can be recycled
	e.Params[1].Value.Bytes()[0] = 9
	e.Callstack[0].Symbol = "?"
	e.Metadata["tag"] = "b"
	assert.Equal(t, []byte{1, 2, 3}, c.Params[1].Value.Bytes())
	assert.Equal(t, "CreateProcessW", c.Callstack[0].Symbol)
	assert.Equal(t, "a", c.Metadata["tag"])
}

func TestCloneEmptyEvent(t *testing.T) {
	c := (&Event{PID: 4}).Clone()
	assert.Equal(t, uint32(4), c.PID)
	assert.Nil(t, c.Params)
	assert.Nil(t, c.Callstack)
	assert.Nil(t, c.Metadata)
}

func TestCopyToReusedEventDoesNotAllocate(t *testing.T) {
	e := newCopyEvent()
	e.Params = e.Params[:1] // no binary param to clone
	e.Metadata = nil
	e.Callstack = nil
	c := e.Clone()
	c.Reset()

	require.Zero(t, testing.AllocsPerRun(100, func() {
		e.CopyTo(c)
		c.Reset()
	}))
}
