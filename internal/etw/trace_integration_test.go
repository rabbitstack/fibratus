//go:build windows && integration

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

package etw

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/sys/etw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// TestUserTraceSharesProviderWithFullSession writes a burst of events to the user
// trace and to a session of another program that is too small for them.
func TestUserTraceSharesProviderWithFullSession(t *testing.T) {
	const events = 5000

	guid, err := windows.GenerateGUID()
	require.NoError(t, err)

	const other = "Fibratus Test Full Session"
	handle, err := etw.StartTrace(other, etw.EventTraceProperties{
		Wnode:       etw.WnodeHeader{Flags: etw.WnodeTraceFlagGUID},
		BufferSize:  4,
		LogFileMode: etw.ProcessTraceModeRealtime,
	})
	require.NoError(t, err)
	defer func() { assert.NoError(t, etw.StopTrace(other, windows.GUID{})) }()
	require.NoError(t, etw.EnableTrace(guid, handle, 0))

	// all events fit in the preallocated buffers, so the trace loses none on its own
	cfg := &config.Config{EventSource: config.EventSourceConfig{BufferSize: 1024, MinBuffers: 32}}
	trace := NewUserTrace(cfg, ProviderInfo{GUID: guid})
	trace.name = "Fibratus Test User Session" // the default name would stop a running sensor
	require.NoError(t, trace.Start())
	defer func() { assert.NoError(t, trace.Stop()) }()
	require.NoError(t, trace.Open())

	var received atomic.Int64
	go trace.Process(func(r *etw.EventRecord) error {
		if r.Header.ProviderID == guid {
			received.Add(1)
		}
		return nil
	}, make(chan error, 1))

	// a provider that registers after the sessions have enabled it writes to them right away
	advapi32 := windows.NewLazySystemDLL("advapi32.dll")
	var provider uint64
	errno, _, _ := advapi32.NewProc("EventRegister").Call(uintptr(unsafe.Pointer(&guid)), 0, 0, uintptr(unsafe.Pointer(&provider)))
	require.Zero(t, errno)
	defer advapi32.NewProc("EventUnregister").Call(uintptr(provider)) //nolint:errcheck

	write := advapi32.NewProc("EventWriteString")
	msg := windows.StringToUTF16Ptr(strings.Repeat("x", 1000))
	for range events {
		// the status reports the failures of the full session
		_, _, _ = write.Call(uintptr(provider), etw.TraceLevelInformation, 0, uintptr(unsafe.Pointer(msg)))
	}

	props, err := etw.QueryTrace(other)
	require.NoError(t, err)
	require.NotZero(t, props.EventsLost, "the other session didn't run out of buffers")
	assert.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.EqualValues(c, events, received.Load())
	}, 5*time.Second, 10*time.Millisecond)
}
