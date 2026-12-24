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

package stringcache

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// u16 encodes s as UTF-16 without a terminating NUL.
func u16(s string) []uint16 { return utf16.Encode([]rune(s)) }

// u16nul encodes s as UTF-16 with n trailing NUL code units.
func u16nul(s string, n int) []uint16 {
	return append(u16(s), make([]uint16, n)...)
}

// collidingKeys returns two distinct keys that hash into the same slot.
func collidingKeys(t *testing.T, c *StringCache) ([]uint16, []uint16) {
	t.Helper()
	seen := make(map[*slot][]uint16)
	for i := 0; i < 1_000_000; i++ {
		k := u16(fmt.Sprintf("key-%d", i))
		s := c.slotFor(utf16View(k))
		if prev, ok := seen[s]; ok {
			return prev, k
		}
		seen[s] = k
	}
	t.Fatal("could not find colliding keys")
	return nil, nil
}

func TestCacheSizeIsPowerOfTwo(t *testing.T) {
	require.Greater(t, CacheSize, 0)
	assert.Zero(t, CacheSize&(CacheSize-1))
}

func TestLookupNilAndEmpty(t *testing.T) {
	c := New()

	tests := []struct {
		name string
		key  []uint16
	}{
		{"nil", nil},
		{"empty", []uint16{}},
		{"only nul", []uint16{0}},
		{"multiple nuls", []uint16{0, 0, 0}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, ok := c.Lookup(tt.key)
			assert.False(t, ok)
			assert.Empty(t, v)
		})
	}
}

func TestLookupMiss(t *testing.T) {
	c := New()
	v, ok := c.Lookup(u16("C:\\Windows\\System32\\kernel32.dll"))
	assert.False(t, ok)
	assert.Empty(t, v)
}

func TestAddNilAndEmptyAreNoOps(t *testing.T) {
	c := New()

	c.Add(nil, "x")
	c.Add([]uint16{}, "x")
	c.Add([]uint16{0, 0}, "x")

	for i := range c.slots {
		require.Empty(t, c.slots[i].key, "slot %d should be untouched", i)
		require.Empty(t, c.slots[i].val, "slot %d should be untouched", i)
	}
}

func TestOutlierKeysAreNotKept(t *testing.T) {
	longest := strings.Repeat("p", maxKeyLen)
	short := u16("notepad.exe")

	tests := []struct {
		name string
		key  []uint16
		val  string
		kept bool
	}{
		{"longest kept key", u16(longest), longest, true},
		{"longest kept key with trailing nuls", u16nul(longest, 2), longest, true},
		{"key over the limit", u16(longest + "p"), longest + "p", false},
		{"longest possible name", u16(strings.Repeat("p", 32767)), strings.Repeat("p", 32767), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := New()
			// the outlier must not evict the key that owns its slot either
			s := c.slotFor(utf16View(trimNul(tt.key)))
			s.key, s.val = utf16View(short), "notepad"

			assert.Equal(t, tt.val, c.Get(tt.key))

			v, ok := c.Lookup(tt.key)
			assert.Equal(t, tt.kept, ok)
			if tt.kept {
				assert.Equal(t, tt.val, v)
			} else {
				assert.Empty(t, v)
				assert.Equal(t, "notepad", s.val)
			}
		})
	}
}

func TestAddAndLookup(t *testing.T) {
	c := New()
	key := u16(`\Device\HarddiskVolume3\Windows\System32\ntdll.dll`)

	c.Add(key, `C:\Windows\System32\ntdll.dll`)

	v, ok := c.Lookup(key)
	require.True(t, ok)
	assert.Equal(t, `C:\Windows\System32\ntdll.dll`, v)
}

func TestAddAllowsEmptyValue(t *testing.T) {
	c := New()
	key := u16("abc")

	c.Add(key, "")

	v, ok := c.Lookup(key)
	assert.True(t, ok)
	assert.Empty(t, v)
}

func TestTrailingNulsAreNormalized(t *testing.T) {
	c := New()

	c.Add(u16nul("notepad.exe", 1), "notepad")

	for _, n := range []int{0, 1, 2, 5} {
		v, ok := c.Lookup(u16nul("notepad.exe", n))
		require.True(t, ok, "trailing nuls: %d", n)
		assert.Equal(t, "notepad", v)
	}
}

func TestAddSameKeyReplacesValue(t *testing.T) {
	c := New()
	key := u16("explorer.exe")

	c.Add(key, "first")
	c.Add(key, "second")

	v, ok := c.Lookup(key)
	require.True(t, ok)
	assert.Equal(t, "second", v)
}

func TestAddSameKeyKeepsKeyCopy(t *testing.T) {
	c := New()
	key := u16("explorer.exe")

	c.Add(key, "first")
	s := c.slotFor(utf16View(key))
	keyBefore := s.key

	c.Add(key, "second")

	// the owned key copy must not be re-cloned when only the value changes
	assert.Equal(t, keyBefore, s.key)
	assert.Equal(t, "second", s.val)
}

func TestAddClonesKey(t *testing.T) {
	c := New()
	buf := u16("hello")

	c.Add(buf, "greeting")

	// simulate the ETW buffer being reused for another event
	buf[0] = 'j'

	v, ok := c.Lookup(u16("hello"))
	require.True(t, ok, "cached key must not alias the caller's buffer")
	assert.Equal(t, "greeting", v)

	_, ok = c.Lookup(buf) // "jello"
	assert.False(t, ok)
}

func TestLookupIgnoresDifferentKeys(t *testing.T) {
	c := New()
	c.Add(u16("abc"), "1")
	c.Add(u16("abd"), "2")

	v, ok := c.Lookup(u16("abc"))
	require.True(t, ok)
	assert.Equal(t, "1", v)

	v, ok = c.Lookup(u16("abd"))
	require.True(t, ok)
	assert.Equal(t, "2", v)

	_, ok = c.Lookup(u16("ab"))
	assert.False(t, ok)
	_, ok = c.Lookup(u16("abcd"))
	assert.False(t, ok)
}

func TestCollisionEvictsPreviousEntry(t *testing.T) {
	c := New()
	a, b := collidingKeys(t, c)
	require.NotEqual(t, a, b)

	c.Add(a, "a")
	v, ok := c.Lookup(a)
	require.True(t, ok)
	assert.Equal(t, "a", v)

	c.Add(b, "b")

	// b takes over the slot
	v, ok = c.Lookup(b)
	require.True(t, ok)
	assert.Equal(t, "b", v)

	// a was evicted, and must be a miss rather than returning b's value
	v, ok = c.Lookup(a)
	assert.False(t, ok)
	assert.Empty(t, v)
}

func TestGetDecodesAndCaches(t *testing.T) {
	c := New()
	key := u16nul(`C:\Windows\System32\cmd.exe`, 1)

	_, ok := c.Lookup(key)
	require.False(t, ok)

	assert.Equal(t, `C:\Windows\System32\cmd.exe`, c.Get(key))

	v, ok := c.Lookup(key)
	require.True(t, ok, "Get should populate the cache on a miss")
	assert.Equal(t, `C:\Windows\System32\cmd.exe`, v)
}

func TestGetNilAndEmpty(t *testing.T) {
	c := New()

	assert.Empty(t, c.Get(nil))
	assert.Empty(t, c.Get([]uint16{}))
	assert.Empty(t, c.Get([]uint16{0}))
	assert.Empty(t, c.Get([]uint16{0, 0, 0}))

	for i := range c.slots {
		require.Empty(t, c.slots[i].key, "empty keys must not be cached")
	}
}

func TestGetReturnsCachedValueInsteadOfDecoding(t *testing.T) {
	c := New()
	key := u16(`\??\C:\Windows\notepad.exe`)

	c.Add(key, `C:\Windows\notepad.exe`)

	// a normalized value previously added must win over the raw decoding
	assert.Equal(t, `C:\Windows\notepad.exe`, c.Get(key))
}

func TestGetUnicode(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		{"ascii", "svchost.exe"},
		{"bmp", "Ünïcödé-файл-文件.txt"},
		{"surrogate pairs", "emoji-\U0001F600-\U00010348.txt"},
		{"spaces and separators", `C:\Program Files (x86)\App\app.exe`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := New()
			key := u16nul(tt.in, 1)

			assert.Equal(t, tt.in, c.Get(key)) // miss: decode
			assert.Equal(t, tt.in, c.Get(key)) // hit: cached
		})
	}
}

func TestGetStopsAtEmbeddedNul(t *testing.T) {
	c := New()
	key := []uint16{'a', 0, 'b', 0}

	assert.Equal(t, "a", c.Get(key))
	assert.Equal(t, "a", c.Get(key))
}
func TestGetDoesNotAliasInputBuffer(t *testing.T) {
	c := New()
	buf := u16("hello")

	got := c.Get(buf)
	buf[0] = 'j'

	assert.Equal(t, "hello", got)
	assert.Equal(t, "hello", c.Get(u16("hello")))
}

func TestCachesAreIndependent(t *testing.T) {
	c1, c2 := New(), New()
	key := u16("shared")

	c1.Add(key, "one")

	_, ok := c2.Lookup(key)
	assert.False(t, ok)
}

func TestLookupAndGetHitDoNotAllocate(t *testing.T) {
	c := New()
	key := u16nul("kernelbase.dll", 1)
	c.Add(key, "kernelbase")
	miss := u16("not-cached.dll")

	assert.Zero(t, testing.AllocsPerRun(100, func() { _, _ = c.Lookup(key) }), "Lookup hit")
	assert.Zero(t, testing.AllocsPerRun(100, func() { _, _ = c.Lookup(miss) }), "Lookup miss")
	assert.Zero(t, testing.AllocsPerRun(100, func() { _ = c.Get(key) }), "Get hit")
	assert.Zero(t, testing.AllocsPerRun(100, func() { c.Add(key, "kernelbase") }), "Add existing key")
}

func BenchmarkGetHit(b *testing.B) {
	c := New()
	key := u16nul(`C:\Windows\System32\kernel32.dll`, 1)
	c.Get(key)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = c.Get(key)
	}
}

func BenchmarkGetMiss(b *testing.B) {
	c := New()
	keys := make([][]uint16, CacheSize*4)
	for i := range keys {
		keys[i] = u16nul(fmt.Sprintf(`C:\Windows\System32\file-%d.dll`, i), 1)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = c.Get(keys[i%len(keys)])
	}
}
