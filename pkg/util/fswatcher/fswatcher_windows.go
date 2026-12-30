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

package fswatcher

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	fileListDirectory = 0x1 // FILE_LIST_DIRECTORY

	notifyFilter = syscall.FILE_NOTIFY_CHANGE_FILE_NAME |
		syscall.FILE_NOTIFY_CHANGE_DIR_NAME |
		syscall.FILE_NOTIFY_CHANGE_SIZE |
		syscall.FILE_NOTIFY_CHANGE_LAST_WRITE |
		syscall.FILE_NOTIFY_CHANGE_CREATION
)

// fileNotifyInformation mirrors the FILE_NOTIFY_INFORMATION structure.
type fileNotifyInformation struct {
	NextEntryOffset uint32
	Action          uint32
	FileNameLength  uint32
	FileName        uint16
}

// dirWatch is a single watched directory. The directory handle is opened for
// overlapped I/O and used by the reader goroutine only. Other goroutines ask it to
// exit by signaling the stop event, so no one has to cancel an I/O request that is
// issued on another thread.
type dirWatch struct {
	dir  string
	done chan struct{} // closed when the reader goroutine exits

	// owned by the reader once it has started
	handle windows.Handle
	ioEv   windows.Handle // auto reset, signaled when the pending read completes
	ov     windows.Overlapped
	buf    []byte

	mu     sync.Mutex // guards the stop event against use-after-close
	stopEv windows.Handle
	closed bool
}

// openDirWatch opens the directory and creates the events. The reader goroutine
// takes over from there.
func openDirWatch(dir string) (*dirWatch, error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return nil, fmt.Errorf("fswatcher: unable to watch directory %s: %w", dir, err)
	}
	h, err := windows.CreateFile(
		p,
		fileListDirectory,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OVERLAPPED,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("fswatcher: unable to open directory %s: %w", dir, err)
	}
	dw := &dirWatch{dir: dir, handle: h, done: make(chan struct{}), buf: make([]byte, 64*1024)}
	// the stop event is manual reset, so it stays signaled once it is set
	if dw.stopEv, err = windows.CreateEvent(nil, 1, 0, nil); err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("fswatcher: unable to create the stop event for %s: %w", dir, err)
	}
	if dw.ioEv, err = windows.CreateEvent(nil, 0, 0, nil); err != nil {
		_ = windows.CloseHandle(dw.stopEv)
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("fswatcher: unable to create the I/O event for %s: %w", dir, err)
	}
	dw.ov.HEvent = dw.ioEv
	return dw, nil
}

// issue starts the overlapped directory read.
func (dw *dirWatch) issue() error {
	err := windows.ReadDirectoryChanges(dw.handle, &dw.buf[0], uint32(len(dw.buf)), false, notifyFilter, nil, &dw.ov, 0)
	if err != nil {
		return fmt.Errorf("fswatcher: directory change notification for %s failed: %w", dw.dir, err)
	}
	return nil
}

// release closes the directory handle and the events. It is only called once the
// reader is done with them.
func (dw *dirWatch) release() {
	_ = windows.CloseHandle(dw.ioEv)
	_ = windows.CloseHandle(dw.handle)
	dw.mu.Lock()
	defer dw.mu.Unlock()
	if !dw.closed {
		dw.closed = true
		_ = windows.CloseHandle(dw.stopEv)
	}
}

// stop asks the reader to exit and waits until it does.
func (dw *dirWatch) stop() {
	dw.mu.Lock()
	if !dw.closed {
		_ = windows.SetEvent(dw.stopEv)
	}
	dw.mu.Unlock()
	<-dw.done
}

// Watcher watches directories for changes and delivers the notifications
// on the Events channel. Failures are delivered on the Errors channel.
// Both channels are closed when the watcher is closed.
//
// A Watcher must be created with NewWatcher or NewBufferedWatcher.
type Watcher struct {
	// Events is the channel of file system events.
	Events chan Event
	// Errors is the channel of asynchronous errors.
	Errors chan error

	mu      sync.Mutex
	watches map[string]*dirWatch
	closed  bool

	wg   sync.WaitGroup
	done chan struct{} // closed by Close to unblock senders
}

// NewWatcher creates a watcher whose Events channel is unbuffered.
func NewWatcher() (*Watcher, error) {
	return NewBufferedWatcher(0)
}

// NewBufferedWatcher creates a watcher whose Events channel has room for
// sz events. A buffer absorbs bursts so the OS is drained even if the
// consumer is briefly slow.
func NewBufferedWatcher(sz uint) (*Watcher, error) {
	return &Watcher{
		Events:  make(chan Event, sz),
		Errors:  make(chan error),
		watches: make(map[string]*dirWatch),
		done:    make(chan struct{}),
	}, nil
}

// Add starts watching the named directory. It is not an error to add a
// directory that is already watched. Subdirectories are not watched.
func (w *Watcher) Add(name string) error {
	name = filepath.Clean(name)

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return ErrClosed
	}
	if _, ok := w.watches[name]; ok {
		return nil
	}
	fi, err := os.Stat(name)
	if err != nil {
		return fmt.Errorf("fswatcher: unable to watch directory %s: %w", name, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("fswatcher: unable to watch %s: not a directory", name)
	}
	dw, err := openDirWatch(name)
	if err != nil {
		return err
	}
	// the first read is pending once the reader has started, so the changes
	// made after this call are not missed
	started := make(chan error, 1)
	w.wg.Add(1)
	go w.read(dw, started)
	if err := <-started; err != nil {
		return err
	}
	w.watches[name] = dw
	return nil
}

// Remove stops watching the named directory.
func (w *Watcher) Remove(name string) error {
	name = filepath.Clean(name)

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return ErrClosed
	}
	dw, ok := w.watches[name]
	if !ok {
		w.mu.Unlock()
		return fmt.Errorf("%w: %s", ErrNonExistentWatch, name)
	}
	delete(w.watches, name)
	w.mu.Unlock()

	dw.stop()
	return nil
}

// WatchList returns the directories currently being watched.
func (w *Watcher) WatchList() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	list := make([]string, 0, len(w.watches))
	for name := range w.watches {
		list = append(list, name)
	}
	return list
}

// Close stops the watcher, releases the OS resources, and closes the
// Events and Errors channels. It is safe to call Close more than once.
func (w *Watcher) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	close(w.done)
	watches := w.watches
	w.watches = make(map[string]*dirWatch)
	w.mu.Unlock()

	for _, dw := range watches {
		dw.stop()
	}
	// readers that already dropped themselves after a failure
	// are not in the map, so wait for every goroutine
	w.wg.Wait()
	close(w.Events)
	close(w.Errors)
	return nil
}

func (w *Watcher) sendEvent(e Event) bool {
	select {
	case w.Events <- e:
		return true
	case <-w.done:
		return false
	}
}

func (w *Watcher) sendError(err error) bool {
	select {
	case w.Errors <- err:
		return true
	case <-w.done:
		return false
	}
}

// read issues the directory reads until it is told to stop, and reports on started
// how the first one went. It keeps its thread because Windows ties a pending read to
// the thread that issued it. The read is lost if that thread exits, and canceling it
// hangs while the thread is blocked elsewhere.
func (w *Watcher) read(dw *dirWatch, started chan<- error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer w.wg.Done()
	defer close(dw.done)
	defer dw.release()

	err := dw.issue()
	started <- err
	if err != nil {
		return
	}
	evs := []windows.Handle{dw.ioEv, dw.stopEv}
	for {
		ev, err := windows.WaitForMultipleObjects(evs, false, windows.INFINITE)
		if err != nil || ev != windows.WAIT_OBJECT_0 {
			// stop was requested, or the wait itself failed
			_ = windows.CancelIoEx(dw.handle, &dw.ov)
			var n uint32
			_ = windows.GetOverlappedResult(dw.handle, &dw.ov, &n, true)
			if err != nil {
				w.fail(dw, fmt.Errorf("fswatcher: wait for directory changes in %s failed: %w", dw.dir, err))
			}
			return
		}
		var n uint32
		if err := windows.GetOverlappedResult(dw.handle, &dw.ov, &n, false); err != nil {
			w.fail(dw, fmt.Errorf("fswatcher: directory change notification for %s failed: %w", dw.dir, err))
			return
		}
		// a zero-length result means the notification buffer overflowed,
		// so some changes were lost
		if n == 0 {
			if !w.sendError(ErrEventOverflow) {
				return
			}
		} else if !w.dispatch(dw.dir, dw.buf[:n]) {
			return
		}
		// the buffer is consumed, so the next read can reuse it
		if err := dw.issue(); err != nil {
			w.fail(dw, err)
			return
		}
	}
}

// fail reports the error and stops tracking the dead watch.
func (w *Watcher) fail(dw *dirWatch, err error) {
	w.sendError(err)
	w.mu.Lock()
	if w.watches[dw.dir] == dw {
		delete(w.watches, dw.dir)
	}
	w.mu.Unlock()
}

// dispatch decodes the FILE_NOTIFY_INFORMATION records in the buffer.
// It returns false when the watcher was closed while delivering.
func (w *Watcher) dispatch(dir string, buf []byte) bool {
	hdr := int(unsafe.Offsetof(fileNotifyInformation{}.FileName))
	var off uint32
	for int(off)+hdr <= len(buf) {
		info := (*fileNotifyInformation)(unsafe.Pointer(&buf[off]))
		if int(off)+hdr+int(info.FileNameLength) > len(buf) {
			return true
		}
		var name string
		if n := info.FileNameLength / 2; n > 0 {
			name = syscall.UTF16ToString(unsafe.Slice(&info.FileName, n))
		}

		var op Op
		switch info.Action {
		case syscall.FILE_ACTION_ADDED, syscall.FILE_ACTION_RENAMED_NEW_NAME:
			op = Create
		case syscall.FILE_ACTION_REMOVED:
			op = Remove
		case syscall.FILE_ACTION_MODIFIED:
			op = Write
		case syscall.FILE_ACTION_RENAMED_OLD_NAME:
			op = Rename
		}
		if op != 0 {
			if !w.sendEvent(Event{Name: filepath.Join(dir, name), Op: op}) {
				return false
			}
		}
		if info.NextEntryOffset == 0 {
			return true
		}
		off += info.NextEntryOffset
	}
	return true
}
