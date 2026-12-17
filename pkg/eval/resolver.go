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

// Resolver is a named source of values that are expensive to produce: a
// signature verification, the metadata of a file, a reverse DNS lookup or a
// PE parse. The resolvers are injected into the programs, so tests can replace
// them and count the calls. The result is cached in the evaluation context, so
// the fields of the event that need the same resolution share it, no matter
// how many rules of the bucket read them.
type Resolver[K comparable, V any] struct {
	// Name identifies the resolver in the diagnostics.
	Name string
	// Resolve produces the value for the key.
	Resolve func(K) V
}

// NewResolver creates the named resolver.
func NewResolver[K comparable, V any](name string, resolve func(K) V) *Resolver[K, V] {
	return &Resolver[K, V]{Name: name, Resolve: resolve}
}

// Of returns the value of the key, resolving it only the first time it
// is asked for during the evaluation of the event. A nil resolver resolves
// to the zero value.
func (r *Resolver[K, V]) Of(ctx *Context, key K) V {
	if r == nil || r.Resolve == nil {
		var zero V
		return zero
	}
	c := r.cache(ctx)
	if v, ok := c.m[key]; ok {
		return v
	}
	v := r.Resolve(key)
	c.m[key] = v
	return v
}

// cache returns the values of the resolver in the resolver cache of the context.
func (r *Resolver[K, V]) cache(ctx *Context) *resolverCache[K, V] {
	if c, ok := ctx.ResolverCache.lookup(r); ok {
		return c.(*resolverCache[K, V])
	}
	c := &resolverCache[K, V]{m: make(map[K]V, 4)}
	ctx.ResolverCache.add(r, c)
	return c
}

// maxCachedKeys bounds the number of the keys a single resolver holds on to
// between the events, so an event that resolves a lot of keys doesn't leave a
// big map in the pooled context.
const maxCachedKeys = 256

// resolverCache keeps the results of one resolver for the event under evaluation.
type resolverCache[K comparable, V any] struct {
	m map[K]V
}

func (c *resolverCache[K, V]) Reset() {
	if len(c.m) > maxCachedKeys {
		c.m = make(map[K]V, 4)
		return
	}
	clear(c.m)
}
