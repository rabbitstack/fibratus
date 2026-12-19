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

import "github.com/rabbitstack/fibratus/pkg/config"

// Buffer pool limits, in kilobytes.
const (
	// maxBufferSize is the largest buffer ETW accepts.
	maxBufferSize = 1024
	// minBufferSize keeps a buffer large enough for many stack-enriched events.
	minBufferSize = 64
	// maxPoolSize bounds the memory of each session's buffer pool. Real-time
	// buffers come from the nonpaged pool, so they must not scale unbounded
	// with the processor count.
	maxPoolSize = 128 * 1024
)

// bufferPool describes the buffers of a session. The size is in kilobytes.
type bufferPool struct {
	size uint32
	min  uint32
	max  uint32
}

// sizeBufferPool derives the session buffer pool from the configuration.
// ETW needs two buffers per processor. The preallocated minimum is held to
// half of maxPoolSize, shrinking the buffers on large hosts, so the other
// half is left for bursts. The maximum never drops below the minimum.
func sizeBufferPool(c config.EventSourceConfig, ncpu int) bufferPool {
	perCPU := uint32(2 * max(ncpu, 1))
	reserve := uint32(maxPoolSize / 2)

	size := min(max(c.BufferSize, minBufferSize), maxBufferSize)
	minBuffers := min(max(c.MinBuffers, perCPU), max(perCPU, reserve/minBufferSize))
	if minBuffers*size > reserve {
		size = max(reserve/minBuffers, minBufferSize)
	}
	maxBuffers := min(max(c.MaxBuffers, minBuffers), max(minBuffers, maxPoolSize/size))

	return bufferPool{size: size, min: minBuffers, max: maxBuffers}
}
