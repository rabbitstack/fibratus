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
	"unsafe"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newCopyEvent() *Event {
	return &Event{
		Num:       10,
		Timestamp: time.Unix(1700000000, 0).UnixNano(),
		PID:       859,
		Tid:       2484,
		Flags:     1 << 40,
		Type:      1,
		CPU:       3,
		StateOnly: true,
		PS:        &pstypes.PS{PID: 859},
		Params: ParamsOf(
			NewParam("path", params.Path, params.Str(`C:\Windows\notepad.exe`)),
			NewParam("data", params.Binary, params.Bin([]byte{1, 2, 3})),
		),
		Tags:      Tags{"tag": "a"},
		Callstack: callstack.Callstack{{Symbol: "CreateProcessW"}},
	}
}

func TestEventLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("the layout targets 64-bit platforms")
	}
	var e Event
	// the fields read on every event share the first cache line
	assert.EqualValues(t, 64, unsafe.Offsetof(e.PS))
	// a larger event ends up in the next allocator size class
	assert.LessOrEqual(t, unsafe.Sizeof(e), uintptr(112))
}

func TestEventTime(t *testing.T) {
	ts := time.Date(2026, 3, 4, 5, 6, 7, 123456700, time.UTC)
	e := &Event{Timestamp: ts.UnixNano()}
	assert.True(t, ts.Equal(e.Time()))
	assert.Equal(t, time.Local, e.Time().Location())
}

func TestTagsString(t *testing.T) {
	assert.Empty(t, Tags(nil).String())
	assert.Equal(t, "env: staging", Tags{"env": "staging"}.String())
}

func TestCopyTo(t *testing.T) {
	e := newCopyEvent()
	// the destination is a recycled event with leftovers of another one
	c := &Event{
		Params: ParamsOf(NewParam("a", params.Path, params.Str("x")), NewParam("b", params.Path, params.Str("y")), NewParam("c", params.Path, params.Str("z"))),
		Tags:   Tags{"stale": "b"},
	}
	c.StateOnly = true
	c.Reset()
	assert.False(t, c.StateOnly)
	c.Tags["stale"] = "b"
	backing := &c.Params[:1][0]

	e.CopyTo(c)

	assert.Equal(t, e.Num, c.Num)
	assert.Equal(t, e.Timestamp, c.Timestamp)
	assert.Equal(t, e.PID, c.PID)
	assert.Equal(t, e.Tid, c.Tid)
	assert.Equal(t, e.Flags, c.Flags)
	assert.Equal(t, e.Type, c.Type)
	assert.Equal(t, e.CPU, c.CPU)
	assert.Equal(t, e.StateOnly, c.StateOnly)
	assert.Same(t, e.PS, c.PS)
	require.Len(t, c.Params, 2)
	assert.Equal(t, `C:\Windows\notepad.exe`, c.Params[0].Value.Str())
	assert.Equal(t, []byte{1, 2, 3}, c.Params[1].Value.Bytes())
	assert.Equal(t, e.Params[1].Type(), c.Params[1].Type())
	assert.Equal(t, e.Callstack, c.Callstack)
	assert.Equal(t, Tags{"tag": "a"}, c.Tags)
	assert.Same(t, backing, &c.Params[0], "the params storage must be reused")

	// the copy is deep, so the source can be recycled
	e.Params[1].Value.Bytes()[0] = 9
	e.Callstack[0].Symbol = "?"
	e.Tags["tag"] = "b"
	assert.Equal(t, []byte{1, 2, 3}, c.Params[1].Value.Bytes())
	assert.Equal(t, "CreateProcessW", c.Callstack[0].Symbol)
	assert.Equal(t, "a", c.Tags["tag"])
}

func TestCloneEmptyEvent(t *testing.T) {
	c := (&Event{PID: 4}).Clone()
	assert.Equal(t, uint32(4), c.PID)
	assert.Nil(t, c.Params)
	assert.Nil(t, c.Callstack)
	assert.Nil(t, c.Tags)
}

func TestCopyToReusedEventDoesNotAllocate(t *testing.T) {
	e := newCopyEvent()
	e.Params = e.Params[:1] // no binary param to clone
	e.Tags = nil
	e.Callstack = nil
	c := e.Clone()
	c.Reset()

	require.Zero(t, testing.AllocsPerRun(100, func() {
		e.CopyTo(c)
		c.Reset()
	}))
}

func TestEventString(t *testing.T) {
	e := &Event{Num: 7, Type: 1, Tags: Tags{"env": "staging"}}
	for _, ps := range []*pstypes.PS{nil, {PID: 859}} {
		e.PS = ps
		assert.Contains(t, e.String(), "Num: 7\n")
		assert.Contains(t, e.String(), "Tags: env: staging\n")
		assert.Contains(t, e.StringShort(), "Num: 7\n")
	}
}
