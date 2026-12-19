//go:build integration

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

package firewall

import (
	"net"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// TestIsolate adds the isolation filters to the live filter engine. The host
// loses the network connectivity for the duration of the test, so the test
// runs only if FIBRATUS_TEST_ISOLATION is set.
func TestIsolate(t *testing.T) {
	if os.Getenv("FIBRATUS_TEST_ISOLATION") == "" {
		t.Skip("set FIBRATUS_TEST_ISOLATION to isolate the host")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires administrator")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	f, err := Open()
	require.NoError(t, err)
	defer f.Close()

	require.NoError(t, f.Isolate([]net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1")}))
	assert.True(t, f.IsIsolated())

	// the loopback connections are permitted
	c, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	_ = c.Close()

	// the next isolation only adds the new addresses
	require.NoError(t, f.Isolate([]net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2")}))
	assert.Len(t, f.allowed, 3)

	require.NoError(t, f.Close())
	assert.False(t, f.IsIsolated())
	assert.ErrorIs(t, f.Isolate(nil), ErrClosed)
}
