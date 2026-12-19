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

package callstack

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInitSizeClasses(t *testing.T) {
	tests := []struct {
		n   int
		cap int
	}{
		{0, 0},
		{1, 16},
		{16, 16},
		{17, 32},
		{45, 64},
		{128, 128},
		{129, 129},
		{300, 300},
	}
	for _, tt := range tests {
		var s Callstack
		s.Init(tt.n)
		assert.Equal(t, tt.cap, cap(s), "n=%d", tt.n)
		assert.Zero(t, s.Depth())
		s.Release()
		assert.Nil(t, s)
	}
}

func TestInitReusesFrames(t *testing.T) {
	var s Callstack
	s.Init(40)
	s.PushFrame(Frame{Symbol: "CreateProcessW"})
	p := &s[:1][0]

	s.Init(20)
	require.Equal(t, 64, cap(s))
	assert.Same(t, p, &s[:1][0])

	s.Init(100)
	assert.Equal(t, 128, cap(s))
	assert.Zero(t, s.Depth())
}

func TestReleaseClearsFrames(t *testing.T) {
	var s Callstack
	s.Init(16)
	s.PushFrame(Frame{Symbol: "CreateProcessW", Module: "kernel32.dll"})
	f := s[:16]
	s.Release()
	assert.Nil(t, s)
	assert.Equal(t, Frame{}, f[0])
}

func TestReleaseEmptyCallstack(t *testing.T) {
	var s Callstack
	s.Release()
	assert.Nil(t, s)
}

func BenchmarkInitRelease(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		var s Callstack
		s.Init(45)
		s.Release()
	}
}
