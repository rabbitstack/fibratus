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

import "sync"

// The frames are pooled in size classes, apart from the events. A recycled
// event gives its frames back, so the memory of the stacks follows the events
// that carry a stack, not the number of pooled events. Deeper stacks than the
// largest class aren't pooled.
var (
	frames16  = sync.Pool{New: func() any { return new([16]Frame) }}
	frames32  = sync.Pool{New: func() any { return new([32]Frame) }}
	frames64  = sync.Pool{New: func() any { return new([64]Frame) }}
	frames128 = sync.Pool{New: func() any { return new([128]Frame) }}
)

// Init makes room for n frames. The frames of the callstack are reused
// if they fit, otherwise they are released and taken from the pool.
func (s *Callstack) Init(n int) {
	if cap(*s) >= n {
		*s = (*s)[:0]
		return
	}
	s.Release()
	switch {
	case n <= 16:
		*s = frames16.Get().(*[16]Frame)[:0]
	case n <= 32:
		*s = frames32.Get().(*[32]Frame)[:0]
	case n <= 64:
		*s = frames64.Get().(*[64]Frame)[:0]
	case n <= 128:
		*s = frames128.Get().(*[128]Frame)[:0]
	default:
		*s = make(Callstack, 0, n)
	}
}

// Release returns the frames to the pool and empties the callstack. The
// frames must not be referenced afterwards.
func (s *Callstack) Release() {
	f := (*s)[:cap(*s)]
	*s = nil
	// the frames hold the module and symbol strings
	clear(f)
	switch len(f) {
	case 16:
		frames16.Put((*[16]Frame)(f))
	case 32:
		frames32.Put((*[32]Frame)(f))
	case 64:
		frames64.Put((*[64]Frame)(f))
	case 128:
		frames128.Put((*[128]Frame)(f))
	}
}
