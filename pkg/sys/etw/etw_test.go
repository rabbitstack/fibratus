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

package etw

import (
	"errors"
	"strings"
	"testing"
	"unsafe"

	errs "github.com/rabbitstack/fibratus/pkg/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// The layout must match EVENT_TRACE_PROPERTIES on 64-bit Windows.
func TestEventTracePropertiesLayout(t *testing.T) {
	var p EventTraceProperties
	assert.Equal(t, uintptr(48), unsafe.Sizeof(WnodeHeader{}))
	assert.Equal(t, uintptr(120), unsafe.Sizeof(p))
	assert.Equal(t, uintptr(48), unsafe.Offsetof(p.BufferSize))
	assert.Equal(t, uintptr(104), unsafe.Offsetof(p.LoggerThreadID))
	assert.Equal(t, uintptr(112), unsafe.Offsetof(p.LogFileNameOffset))
	assert.Equal(t, uintptr(116), unsafe.Offsetof(p.LoggerNameOffset))
}

func TestNewTraceProperties(t *testing.T) {
	p := newTraceProperties(EventTraceProperties{BufferSize: 64, MinimumBuffers: 8})

	assert.Equal(t, uint32(120+2*2*maxSessionNameSize), p.Wnode.BufferSize)
	assert.Equal(t, uint32(120), p.LoggerNameOffset)
	assert.Equal(t, uint32(120+2*maxSessionNameSize), p.LogFileNameOffset)
	assert.Equal(t, uint32(64), p.BufferSize)
	assert.Equal(t, uint32(8), p.MinimumBuffers)
}

func TestValidateSessionName(t *testing.T) {
	var tests = []struct {
		name  string
		valid bool
	}{
		{"Fibratus", true},
		{strings.Repeat("a", maxSessionNameSize-1), true},
		{strings.Repeat("a", maxSessionNameSize), false},
		{"Fibra\x00tus", false},
	}

	for _, tt := range tests {
		t.Run(tt.name[:min(len(tt.name), 16)], func(t *testing.T) {
			err := validateSessionName(tt.name)
			if tt.valid {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestStartTraceNameTooLong(t *testing.T) {
	_, err := StartTrace(strings.Repeat("a", maxSessionNameSize), EventTraceProperties{})
	require.Error(t, err)
	require.Error(t, ControlTrace(0, strings.Repeat("a", maxSessionNameSize), windows.GUID{}, Query))
}

// ETW writes the session name at the offset the properties block names,
// so reading it back proves the block is laid out and sized right.
func TestStartTraceRoundTrip(t *testing.T) {
	const name = "fibratus-trace-properties-test"
	props := EventTraceProperties{
		Wnode:          WnodeHeader{Flags: WnodeTraceFlagGUID, ClientContext: 2},
		BufferSize:     64,
		MinimumBuffers: 4,
		MaximumBuffers: 16,
		LogFileMode:    ProcessTraceModeRealtime,
		FlushTimer:     1,
	}

	_ = StopTrace(name, windows.GUID{})
	h, err := StartTrace(name, props)
	if errors.Is(err, errs.ErrTraceAccessDenied) {
		t.Skip("starting a trace session requires administrator privileges")
	}
	require.NoError(t, err)
	require.True(t, h.IsValid())
	defer func() { require.NoError(t, StopTrace(name, windows.GUID{})) }()

	p, err := controlTraceProps(0, name, windows.GUID{}, Query)
	require.NoError(t, err)
	assert.Equal(t, name, windows.UTF16ToString(p.loggerName[:]))
	assert.Empty(t, windows.UTF16ToString(p.logFileName[:]))
	assert.Equal(t, uint32(64), p.BufferSize)
	assert.Equal(t, uint32(ProcessTraceModeRealtime), p.LogFileMode&ProcessTraceModeRealtime)
}
