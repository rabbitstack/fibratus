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

package pipeline

import (
	"sync"

	"github.com/rabbitstack/fibratus/pkg/event"
)

// pool hands out reusable events.
//
// Storage is a sync.Pool. Per-P caches keep get/put contention-free between
// the callbacks and the drainer. A recycled event keeps no call stack frames,
// since they are pooled on their own.
type pool struct {
	p sync.Pool
}

func newPool() *pool {
	p := &pool{}
	p.p.New = func() any { return new(event.Event) }
	return p
}

// get returns a reset event.
func (p *pool) get() *event.Event {
	return p.p.Get().(*event.Event)
}

// put resets the event and returns it to the pool. The event must not be used
// afterwards.
func (p *pool) put(ev *event.Event) {
	ev.Reset()
	p.p.Put(ev)
}
