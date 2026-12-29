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

// Package oplock lets tests hold back files the way other programs do.
package oplock

import (
	"runtime"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// Hold makes everybody else who opens the file wait until it is released. A
// hostile program can do this with every file it can read.
func Hold(t testing.TB, path string) (release func()) {
	t.Helper()
	_, release = hold(t, path, windows.GENERIC_READ, requestBatchOplock, nil, nil)
	return release
}

// Lend lets go of the file as soon as somebody else opens it, like most programs.
func Lend(t testing.TB, path string) {
	t.Helper()
	asked, release := hold(t, path, windows.GENERIC_READ, requestBatchOplock, nil, nil)
	go func() {
		_, _ = windows.WaitForSingleObject(asked, windows.INFINITE)
		release()
	}()
}

// HoldForWriting only makes those wait who don't share the file with a writer.
func HoldForWriting(t testing.TB, path string) {
	t.Helper()
	in := struct {
		version, length uint16
		level, flags    uint32
	}{version: 1, length: 12, level: cacheRead | cacheHandle, flags: 1}
	b := unsafe.Slice((*byte)(unsafe.Pointer(&in)), unsafe.Sizeof(in))
	hold(t, path, windows.GENERIC_READ|windows.GENERIC_WRITE, requestOplock, b, make([]byte, 24))
}

const (
	requestBatchOplock = 0x00090008 // FSCTL_REQUEST_BATCH_OPLOCK
	requestOplock      = 0x00090240 // FSCTL_REQUEST_OPLOCK
	cacheRead          = 1          // OPLOCK_LEVEL_CACHE_READ
	cacheHandle        = 2          // OPLOCK_LEVEL_CACHE_HANDLE
)

// hold returns an event that is signaled when somebody else wants the file.
func hold(t testing.TB, path string, access, code uint32, in, out []byte) (asked windows.Handle, release func()) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	require.NoError(t, err)
	file, err := windows.CreateFile(
		name,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OVERLAPPED,
		0,
	)
	require.NoError(t, err)
	asked, err = windows.CreateEvent(nil, 1, 0, nil)
	require.NoError(t, err)

	// it takes a moment if a virus scanner still has the new file open
	ov := &windows.Overlapped{HEvent: asked}
	require.Eventually(t, func() bool {
		err = windows.DeviceIoControl(file, code, unsafe.SliceData(in), uint32(len(in)), unsafe.SliceData(out), uint32(len(out)), nil, ov)
		return err == windows.ERROR_IO_PENDING
	}, 10*time.Second, 10*time.Millisecond)

	// a test that still waits then fails instead of hanging
	const limit = 30 * time.Second
	release = sync.OnceFunc(func() {
		_ = windows.CloseHandle(file)
		// the request ends with the file, and writes to its buffers until then
		_, _ = windows.WaitForSingleObject(asked, windows.INFINITE)
		runtime.KeepAlive(out)
		runtime.KeepAlive(ov)
		_ = windows.CloseHandle(asked)
	})
	timer := time.AfterFunc(limit, release)
	t.Cleanup(func() {
		timer.Stop()
		release()
	})
	return asked, release
}
