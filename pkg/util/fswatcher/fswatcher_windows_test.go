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

package fswatcher

import (
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Windows tracks a pending read by the thread that started it. That thread can
// be blocked in another read by the time the watcher is closed.
func TestCloseWhileThreadIsBlocked(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer r.Close()
	defer w.Close()

	watcher, err := NewWatcher()
	require.NoError(t, err)
	added := make(chan error)
	dir := t.TempDir()
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		added <- watcher.Add(dir)
		_, _ = r.Read(make([]byte, 1))
	}()
	require.NoError(t, <-added)
	time.Sleep(100 * time.Millisecond)

	closed := make(chan error, 1)
	go func() { closed <- watcher.Close() }()
	select {
	case err := <-closed:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("the watcher doesn't close")
	}
}
