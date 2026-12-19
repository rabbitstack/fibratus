//go:build windows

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
	"testing"

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSizeBufferPool(t *testing.T) {
	var tests = []struct {
		name string
		ncpu int
		c    config.EventSourceConfig
		want bufferPool
	}{
		{"defaults 1 cpu", 1, config.EventSourceConfig{BufferSize: 512, MinBuffers: 2, MaxBuffers: 8}, bufferPool{512, 2, 8}},
		{"defaults 2 cpus", 2, config.EventSourceConfig{BufferSize: 512, MinBuffers: 4, MaxBuffers: 16}, bufferPool{512, 4, 16}},
		{"defaults 4 cpus", 4, config.EventSourceConfig{BufferSize: 512, MinBuffers: 8, MaxBuffers: 32}, bufferPool{512, 8, 32}},
		{"2 cpus max buffers capped by pool size", 2, config.EventSourceConfig{BufferSize: 512, MinBuffers: 4, MaxBuffers: 1000}, bufferPool{512, 4, 256}},
		{"2 cpus min buffers below per cpu", 2, config.EventSourceConfig{BufferSize: 512, MinBuffers: 1}, bufferPool{512, 4, 4}},
		{"4 cpus largest buffers", 4, config.EventSourceConfig{BufferSize: 1024, MinBuffers: 8, MaxBuffers: 32}, bufferPool{1024, 8, 32}},
		{"defaults 8 cpus", 8, config.EventSourceConfig{BufferSize: 512, MinBuffers: 16, MaxBuffers: 64}, bufferPool{512, 16, 64}},
		{"defaults 64 cpus capped by pool size", 64, config.EventSourceConfig{BufferSize: 512, MinBuffers: 128, MaxBuffers: 512}, bufferPool{512, 128, 256}},
		{"defaults 128 cpus shrink buffers", 128, config.EventSourceConfig{BufferSize: 512, MinBuffers: 256, MaxBuffers: 1024}, bufferPool{256, 256, 512}},
		{"max buffers above min plus twenty", 4, config.EventSourceConfig{BufferSize: 512, MinBuffers: 8, MaxBuffers: 100}, bufferPool{512, 8, 100}},
		{"max buffers below min", 4, config.EventSourceConfig{BufferSize: 512, MaxBuffers: 4}, bufferPool{512, 8, 8}},
		{"min buffers below per cpu", 4, config.EventSourceConfig{BufferSize: 512, MinBuffers: 2, MaxBuffers: 32}, bufferPool{512, 8, 32}},
		{"buffer size above max", 4, config.EventSourceConfig{BufferSize: 4096, MaxBuffers: 200}, bufferPool{1024, 8, 128}},
		{"zero buffer size", 4, config.EventSourceConfig{MaxBuffers: 16}, bufferPool{64, 8, 16}},
		{"huge min buffers", 4, config.EventSourceConfig{BufferSize: 512, MinBuffers: 100000}, bufferPool{64, 1024, 1024}},
		{"zero cpus", 0, config.EventSourceConfig{BufferSize: 512}, bufferPool{512, 2, 2}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, sizeBufferPool(tt.c, tt.ncpu))
		})
	}
}

func FuzzSizeBufferPool(f *testing.F) {
	f.Add(uint32(512), uint32(16), uint32(64), uint16(8))
	f.Add(uint32(0), uint32(0), uint32(0), uint16(0))
	f.Add(uint32(1<<31), uint32(1<<31), uint32(1<<31), uint16(1024))
	f.Fuzz(func(t *testing.T, size, minBuffers, maxBuffers uint32, ncpu uint16) {
		c := config.EventSourceConfig{BufferSize: size, MinBuffers: minBuffers, MaxBuffers: maxBuffers}
		pool := sizeBufferPool(c, int(ncpu))
		perCPU := uint32(2 * max(int(ncpu), 1))

		require.GreaterOrEqual(t, pool.size, uint32(minBufferSize))
		require.LessOrEqual(t, pool.size, uint32(maxBufferSize))
		require.GreaterOrEqual(t, pool.min, perCPU)
		require.GreaterOrEqual(t, pool.max, pool.min)
		if perCPU*minBufferSize <= maxPoolSize/2 {
			require.LessOrEqual(t, uint64(pool.min)*uint64(pool.size), uint64(maxPoolSize/2))
			require.LessOrEqual(t, uint64(pool.max)*uint64(pool.size), uint64(maxPoolSize))
		}
	})
}
