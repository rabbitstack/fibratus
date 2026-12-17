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

package eval

import (
	"sync"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/event"
)

// Context is the per-event evaluation context. It holds the field values
// extracted from the event, so they are extracted at most once even though
// many rules of the same bucket reference them. It is pooled, reset between
// events and shared by every rule evaluated against the event.
//
// The context is not safe for concurrent use, since the evaluation of an
// event is single threaded.
type Context struct {
	// Evt is the event the context is evaluated against. The typed
	// evaluators read the event from here.
	Evt *event.Event

	// Values are the values the expression reads, by their key. The values the
	// sequence binds from the preceding steps, and the variables of the foreach
	// function, are keyed by the variable as written in the expression,
	// e.g. $e1.ps.name or $mod.path.
	Values map[string]any

	// StringCache keeps the string forms of the fields that are costly to
	// build, so they are built once per event, even though many rules compare
	// them. See CachedString.
	StringCache map[fields.Field]string

	// Resolvers allow evaluators of the model to find what they need
	// besides the event.
	Resolvers *Resolvers

	// ResolverCache keeps what the resolvers produced for the event.
	ResolverCache ResolverCache

	// IteratorCache keeps the elements and the position of the iterators,
	// and the state the walks over them need.
	IteratorCache IteratorCache

	// clone is the copy of the event cloneOf, see Clone.
	clone, cloneOf *event.Event
}

// Resettable is the state that starts from scratch for the next event.
type Resettable interface {
	Reset()
}

// maxCacheEntries bounds the entries the cache of the pooled context holds on
// to. The resolvers and the iterators replaced by the reload of the rules would
// otherwise pile up in it.
const maxCacheEntries = 64

// cacheEntry is the state the owner keeps in the cache.
type cacheEntry struct {
	owner any
	state Resettable
}

// stateCache keeps the state of each owner for the event under evaluation. The
// owner is the pointer to the resolver or the iterator. There are only a handful
// of them, so a scan is cheaper than hashing the key of a map.
type stateCache struct {
	entries []cacheEntry
}

func (c *stateCache) lookup(owner any) (Resettable, bool) {
	for i := range c.entries {
		if c.entries[i].owner == owner {
			return c.entries[i].state, true
		}
	}
	return nil, false
}

func (c *stateCache) add(owner any, state Resettable) {
	c.entries = append(c.entries, cacheEntry{owner: owner, state: state})
}

// reset resets the state of every owner, so it is reused by the next event. The
// entries of the owners that went away are dropped once there are too many of them.
func (c *stateCache) reset() {
	if len(c.entries) > maxCacheEntries {
		clear(c.entries)
		c.entries = c.entries[:0]
		return
	}
	for i := range c.entries {
		c.entries[i].state.Reset()
	}
}

// Len returns the number of the owners that keep the state in the cache.
func (c *stateCache) Len() int { return len(c.entries) }

// ResolverCache keeps the values each resolver produced for the event, so the
// fields that need the same resolution share it. See Resolver.Of.
type ResolverCache struct{ stateCache }

// IteratorCache keeps the state of each iterator for the event: the elements,
// which are produced once, the position of the walk, and whatever the walk needs,
// e.g. the handle of the process the attributes of the elements are read from.
type IteratorCache struct{ stateCache }

// IteratorState returns the state the owner keeps in the iterator cache of the
// context. The state is made the first time the owner asks for it, and it is
// reset and reused by the next events.
func IteratorState[S Resettable](ctx *Context, owner any, make func() S) S {
	if s, ok := ctx.IteratorCache.lookup(owner); ok {
		return s.(S)
	}
	s := make()
	ctx.IteratorCache.add(owner, s)
	return s
}

// CachedString returns the string form of the field that is built by the
// function. The function is called only the first time the field is asked for
// during the evaluation of the event.
func (c *Context) CachedString(f fields.Field, fn func(*Context) string) string {
	if s, ok := c.StringCache[f]; ok {
		return s
	}
	s := fn(c)
	c.StringCache[f] = s
	return s
}

// Clone returns the copy of the event that outlives the evaluation. The copy is
// made once per event, so the sequences that keep the same event share it. The
// copy must not be modified.
func (c *Context) Clone(evt *event.Event) *event.Event {
	if c.cloneOf != evt {
		c.clone, c.cloneOf = evt.Clone(), evt
	}
	return c.clone
}

var evalCtxPool = sync.Pool{
	New: func() any {
		return &Context{
			Values:      make(map[string]any),
			StringCache: make(map[fields.Field]string),
		}
	},
}

// AcquireCtx takes the context from the pool.
func AcquireCtx() *Context {
	return evalCtxPool.Get().(*Context)
}

// Release puts the context back to the pool, after it was reset.
func (c *Context) Release() {
	c.reset()
	evalCtxPool.Put(c)
}

// reset drops everything the context learned about the event.
func (c *Context) reset() {
	c.Evt = nil
	c.Resolvers = nil
	c.clone, c.cloneOf = nil, nil

	clear(c.Values)
	clear(c.StringCache)

	c.ResolverCache.reset()
	c.IteratorCache.reset()
}
