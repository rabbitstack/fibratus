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

package policy

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/rabbitstack/fibratus/pkg/util/fswatcher"
	log "github.com/sirupsen/logrus"
)

// defaultDebounce is the quiet period that has to elapse after the last
// file system notification before the provider reports the change. Editors
// and copy operations usually emit several notifications per file.
const defaultDebounce = 500 * time.Millisecond

// dirWatcher reports the changes of policy files to the callback. The providers
// that load the policies from directories embed it.
type dirWatcher struct {
	debounce time.Duration
	// tree is set if the watched directories include the subdirectories. The
	// directories are then listed again after every change.
	tree bool

	list  func() []string        // returns the directories to watch
	match func(path string) bool // tells if the path is a policy file

	mu     sync.Mutex
	cb     func()
	w      *fswatcher.Watcher
	done   chan struct{} // closed when the watch goroutine exits
	timer  *time.Timer
	closed bool
}

// SetOnPoliciesChanged registers the callback invoked when policy files change.
func (d *dirWatcher) SetOnPoliciesChanged(cb func()) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cb = cb
}

// start watches the listed directories for changes of the matching files.
func (d *dirWatcher) start(list func() []string, match func(path string) bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.w != nil || d.closed {
		return nil
	}
	d.list, d.match = list, match

	err := d.open()
	if errors.Is(err, fswatcher.ErrUnsupported) {
		log.Warn("policy changes can't be watched on this platform")
		return nil
	}
	return err
}

// open watches the directories as they are now. The caller holds the lock.
func (d *dirWatcher) open() error {
	dirs := d.list()
	if len(dirs) == 0 {
		return nil
	}

	w, err := fswatcher.NewWatcher()
	if err != nil {
		return fmt.Errorf("unable to watch policy directories: %w", err)
	}
	for _, dir := range dirs {
		if err := w.Add(dir); err != nil {
			_ = w.Close()
			return fmt.Errorf("unable to watch policy directory %s: %w", dir, err)
		}
	}

	d.w, d.done = w, make(chan struct{})
	go d.watch(w, dirs, d.done)

	return nil
}

// watch reports the changes of the policy files until the watcher is closed.
func (d *dirWatcher) watch(w *fswatcher.Watcher, dirs []string, done chan struct{}) {
	defer close(done)
	events, errs := w.Events, w.Errors
	for events != nil || errs != nil {
		select {
		case e, ok := <-events:
			if !ok {
				events = nil
				continue
			}
			if d.match(e.Name) || (d.tree && isDirChange(e, dirs)) {
				d.notify()
			}
		case err, ok := <-errs:
			if !ok {
				errs = nil
				continue
			}
			// the notifications were dropped, so any file may have changed
			if errors.Is(err, fswatcher.ErrEventOverflow) {
				d.notify()
				continue
			}
			log.Warnf("policy directory watch error: %v", err)
		}
	}
}

// isDirChange determines if a directory was added, or if one of the watched
// directories is gone. Its files don't always get events of their own.
func isDirChange(e fswatcher.Event, dirs []string) bool {
	if e.Has(fswatcher.Create) {
		fi, err := os.Stat(e.Name)
		return err == nil && fi.IsDir()
	}
	return e.Has(fswatcher.Remove|fswatcher.Rename) && slices.Contains(dirs, e.Name)
}

// notify schedules the change callback. A burst of notifications is
// collapsed into a single callback invocation.
func (d *dirWatcher) notify() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	if d.timer != nil {
		d.timer.Stop()
	}
	d.timer = time.AfterFunc(d.debounce, d.fire)
}

func (d *dirWatcher) fire() {
	if d.tree {
		// the callback reads the files after the new directories are
		// watched, so no change is missed in between
		d.reopen()
	}
	d.mu.Lock()
	cb, closed := d.cb, d.closed
	d.mu.Unlock()
	if closed || cb == nil {
		return
	}
	cb()
}

// reopen replaces the watcher with one for the current directories. The old
// one stays if that fails.
func (d *dirWatcher) reopen() {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}
	w, done := d.w, d.done
	err := d.open()
	replaced := d.w != w
	d.mu.Unlock()

	if err != nil {
		log.Warnf("changes in new policy directories won't be noticed: %v", err)
	}
	if replaced && w != nil {
		_ = w.Close()
		<-done
	}
}

// Close stops watching directories and waits for the watch goroutine to exit.
func (d *dirWatcher) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	if d.timer != nil {
		d.timer.Stop()
	}
	w, done := d.w, d.done
	d.mu.Unlock()

	// the lock is released, since the watch goroutine takes it to notify
	if w == nil {
		return nil
	}
	err := w.Close()
	<-done
	return err
}
