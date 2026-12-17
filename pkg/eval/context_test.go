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

package eval

import (
	"testing"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCachedStringIsBuiltOncePerEvent(t *testing.T) {
	ctx := AcquireCtx()
	defer ctx.Release()

	calls := 0
	build := func(*Context) string {
		calls++
		return "ntdll.dll|kernelbase.dll"
	}
	for range 20 {
		assert.Equal(t, "ntdll.dll|kernelbase.dll", ctx.CachedString(fields.ThreadCallstackSummary, build))
	}
	assert.Equal(t, 1, calls, "many rules of the bucket share the string")

	// the fields have a string of their own
	assert.Equal(t, "other", ctx.CachedString(fields.ThreadCallstackDetail, func(*Context) string { return "other" }))
	assert.Equal(t, "ntdll.dll|kernelbase.dll", ctx.CachedString(fields.ThreadCallstackSummary, nil))
}

func TestCloneIsMadeOncePerEvent(t *testing.T) {
	ctx := AcquireCtx()
	defer ctx.Release()

	e1, e2 := treeEvent(), treeEvent()
	c1 := ctx.Clone(e1)
	require.NotSame(t, e1, c1)
	assert.Equal(t, e1.PID, c1.PID)
	assert.Same(t, c1, ctx.Clone(e1), "the sequences that keep the event share the copy")

	c2 := ctx.Clone(e2)
	assert.NotSame(t, c1, c2, "another event has a copy of its own")
}

func TestContextIsResetOnRelease(t *testing.T) {
	ctx := AcquireCtx()
	evt := treeEvent()
	clone := ctx.Clone(evt)
	ctx.Values["$e1.ps.name"] = "cmd.exe"
	ctx.StringCache[fields.ThreadCallstackSummary] = "a|b"
	ctx.Resolvers = &Resolvers{}
	ctx.Release()

	for range 10 {
		c := AcquireCtx()
		assert.Empty(t, c.Values)
		assert.Empty(t, c.StringCache)
		assert.Nil(t, c.Resolvers)
		assert.Nil(t, c.Evt)
		assert.NotSame(t, clone, c.Clone(evt), "the copy doesn't outlive the evaluation")
		c.Release()
	}
}

func TestResolverCache(t *testing.T) {
	ctx := newContext()

	calls := 0
	r := NewResolver("len", func(k string) int {
		calls++
		return len(k)
	})
	other := NewResolver("double", func(k string) int { return 2 * len(k) })

	assert.Equal(t, 3, r.Of(ctx, "abc"))
	assert.Equal(t, 3, r.Of(ctx, "abc"))
	assert.Equal(t, 1, r.Of(ctx, "a"))
	assert.Equal(t, 6, other.Of(ctx, "abc"), "each resolver has the values of its own")
	assert.Equal(t, 2, calls)
	assert.Equal(t, 2, ctx.ResolverCache.Len())
	assert.Zero(t, ctx.IteratorCache.Len())

	// the values are resolved again for the next event
	ctx.reset()
	assert.Equal(t, 3, r.Of(ctx, "abc"))
	assert.Equal(t, 3, calls)
	assert.Equal(t, 2, ctx.ResolverCache.Len(), "the state of the resolvers is reused")

	var nilResolver *Resolver[string, int]
	assert.Zero(t, nilResolver.Of(ctx, "abc"))
}

// newContext creates the context that isn't pooled, so it starts out empty.
func newContext() *Context {
	return &Context{Values: make(map[string]any), StringCache: make(map[fields.Field]string)}
}

type walkState struct{ pos int }

func (s *walkState) Reset() { s.pos = 0 }

func TestIteratorCache(t *testing.T) {
	ctx := newContext()

	var owner byte
	s := IteratorState(ctx, &owner, func() *walkState { return new(walkState) })
	s.pos = 3
	assert.Same(t, s, IteratorState(ctx, &owner, func() *walkState { return new(walkState) }))
	assert.Equal(t, 1, ctx.IteratorCache.Len())
	assert.Zero(t, ctx.ResolverCache.Len())

	ctx.reset()
	assert.Zero(t, IteratorState(ctx, &owner, func() *walkState { return new(walkState) }).pos)
}

func TestContextCachesAreBounded(t *testing.T) {
	ctx := newContext()

	for range maxCacheEntries + 10 {
		NewResolver("r", func(k int) int { return k }).Of(ctx, 1)
		var owner byte
		IteratorState(ctx, &owner, func() *walkState { return new(walkState) })
	}
	assert.Equal(t, maxCacheEntries+10, ctx.ResolverCache.Len())
	assert.Equal(t, maxCacheEntries+10, ctx.IteratorCache.Len())
	ctx.reset()
	assert.Zero(t, ctx.ResolverCache.Len(), "the state of the owners that went away isn't kept around")
	assert.Zero(t, ctx.IteratorCache.Len())
}

func BenchmarkResolverCacheHit(b *testing.B) {
	ctx := AcquireCtx()
	defer ctx.Release()
	r := NewResolver("len", func(k string) int { return len(k) })
	r.Of(ctx, "abc")

	b.ReportAllocs()
	for b.Loop() {
		r.Of(ctx, "abc")
	}
}

func BenchmarkContextCycle(b *testing.B) {
	r := NewResolver("len", func(k string) int { return len(k) })

	b.ReportAllocs()
	for b.Loop() {
		ctx := AcquireCtx()
		for range 20 {
			r.Of(ctx, "abc")
			ctx.CachedString(fields.ThreadCallstackSummary, func(*Context) string { return "a|b" })
		}
		ctx.Release()
	}
}
