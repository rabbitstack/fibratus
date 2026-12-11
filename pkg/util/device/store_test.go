//go:build windows

/*
 * Copyright 2021-2022 by Nedim Sabic Sabic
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

package device

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestNameTailHash(t *testing.T) {
	var tests = []struct {
		name string
		hash uint64
	}{
		// confirmed by pairing Ast.DeviceCreated and Ast.IoctlCalled on the same device object
		{`\Device\HarddiskVolumeShadowCopy3`, 7454799432968230557},
		{`HarddiskVolumeShadowCopy3`, 7454799432968230557},
		// the tail is hashed by its leaf only
		{`\Device\Foo\HarddiskVolumeShadowCopy3`, 7454799432968230557},
		// empty tail hashes the zeroed buffer to the constant seen in ntoskrnl
		{``, 0x04d9751421b9040b},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name := windows.StringToUTF16(tt.name)
			name = name[:len(name)-1] // strip the NUL terminator
			assert.Equal(t, tt.hash, nameTailHash(nameTail(name)))
		})
	}
}

func TestNameTailHashTruncation(t *testing.T) {
	// only the first 32 UTF-16 units contribute to the hash
	a := windows.StringToUTF16(strings.Repeat("A", 32) + "B")
	b := windows.StringToUTF16(strings.Repeat("A", 32) + "C")
	assert.Equal(t, nameTailHash(a[:len(a)-1]), nameTailHash(b[:len(b)-1]))

	c := windows.StringToUTF16(strings.Repeat("A", 31) + "C")
	assert.NotEqual(t, nameTailHash(a[:len(a)-1]), nameTailHash(c[:len(c)-1]))
}

func utf16Name(path string) []uint16 {
	name := windows.StringToUTF16(path)
	return name[:len(name)-1]
}

func TestStore(t *testing.T) {
	const shadowCopy = `\Device\HarddiskVolumeShadowCopy3`
	const shadowCopyHash = uint64(7454799432968230557)

	s := NewStore()
	s.Add(utf16Name(shadowCopy))
	s.Add(utf16Name(`\Device\`))

	path, ok := s.Lookup(shadowCopyHash, 50)
	require.True(t, ok)
	assert.Equal(t, shadowCopy, path)

	// the length disambiguates names that only differ past the hashed prefix
	_, ok = s.Lookup(shadowCopyHash, 52)
	assert.False(t, ok)
	assert.Equal(t, 1, s.Len())

	// the same tail in another directory replaces the previous path
	s.Add(utf16Name(`\Device\Volumes\HarddiskVolumeShadowCopy3`))
	path, _ = s.Lookup(shadowCopyHash, 50)
	assert.Equal(t, `\Device\Volumes\HarddiskVolumeShadowCopy3`, path)
}

func TestStoreBounded(t *testing.T) {
	s := NewStore()
	for i := range maxStoreSize + 100 {
		s.Add(utf16Name(fmt.Sprintf(`\Device\Dev%d`, i)))
	}
	assert.Equal(t, maxStoreSize, s.Len())

	// the most recent device is always kept
	last := fmt.Sprintf(`\Device\Dev%d`, maxStoreSize+99)
	k := deviceKey(nameTail(utf16Name(last)))
	path, ok := s.Lookup(k.First, k.Second)
	require.True(t, ok)
	assert.Equal(t, last, path)
}

func TestStoreLoad(t *testing.T) {
	s := NewStore()
	// a device added by an event before the load completes is newer than the snapshot
	s.Add(utf16Name(`\Device\Renamed\Null`))
	require.NoError(t, s.Load())
	require.Greater(t, s.Len(), 1)

	k := deviceKey(utf16Name(`Null`))
	path, ok := s.Lookup(k.First, k.Second)
	require.True(t, ok)
	assert.Equal(t, `\Device\Renamed\Null`, path, "load must not replace existing devices")

	k = deviceKey(utf16Name(`KsecDD`))
	path, ok = s.Lookup(k.First, k.Second)
	require.True(t, ok)
	assert.Equal(t, `\Device\KsecDD`, path)
}

func TestStoreConcurrentUse(t *testing.T) {
	s := NewStore()
	k := deviceKey(utf16Name(`Null`))

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = s.Load()
	}()
	go func() {
		defer wg.Done()
		for i := range 1000 {
			s.Add(utf16Name(fmt.Sprintf(`\Device\Dev%d`, i)))
			s.Lookup(k.First, k.Second)
		}
	}()
	wg.Wait()
	assert.Greater(t, s.Len(), 1000)
}

func TestStoreRun(t *testing.T) {
	s := NewStore()
	s.refresh = 10 * time.Millisecond
	k := deviceKey(utf16Name(`Null`))

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Run(ctx, func(error) {})
	}()

	loaded := func() bool {
		_, ok := s.Lookup(k.First, k.Second)
		return ok
	}
	require.Eventually(t, loaded, 5*time.Second, time.Millisecond)

	// the refresh restores the devices missing from the store
	s.mu.Lock()
	delete(s.devices, k)
	s.mu.Unlock()
	require.Eventually(t, loaded, 5*time.Second, time.Millisecond)

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("run didn't return after the context was canceled")
	}
}
