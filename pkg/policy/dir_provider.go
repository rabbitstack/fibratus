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
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rabbitstack/fibratus/pkg/util/fswatcher"
	"github.com/rabbitstack/fibratus/pkg/util/multierror"
	log "github.com/sirupsen/logrus"
)

// DirProviderType is the type of the directory provider.
const DirProviderType = "dir"

// defaultDebounce is the quiet period that has to elapse after the last
// file system notification before the provider reports the change. Editors
// and copy operations usually emit several notifications per file.
const defaultDebounce = 500 * time.Millisecond

// DirProvider loads policies from YAML files that reside in the local
// file system. Rule and macro paths are glob expressions. All the files
// make up a single behaviour policy. Rule files hold one or more rules,
// while macro files hold a list of macros. The directories of the globs
// are watched for changes, so the policy is reloaded when a file changes.
type DirProvider struct {
	ruleGlobs  []string
	macroGlobs []string

	debounce time.Duration

	mu     sync.Mutex
	cb     func()
	w      *fswatcher.Watcher
	done   chan struct{} // closed when the watch goroutine exits
	timer  *time.Timer
	closed bool
}

// NewDirProvider creates the provider that loads rules and macros from
// the given glob expressions.
func NewDirProvider(ruleGlobs, macroGlobs []string) *DirProvider {
	return &DirProvider{
		ruleGlobs:  ruleGlobs,
		macroGlobs: macroGlobs,
		debounce:   defaultDebounce,
	}
}

// Type returns the provider type.
func (p *DirProvider) Type() string { return DirProviderType }

// SetOnPoliciesChanged registers the callback invoked when policy files change.
func (p *DirProvider) SetOnPoliciesChanged(cb func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cb = cb
}

// LoadPolicies decodes the policy from all rule and macro files. A file that
// can't be read, decoded or validated is reported in the returned error, but
// it doesn't prevent the remaining files from being loaded. Every load starts
// from scratch, so it always reflects the files as they are on disk.
func (p *DirProvider) LoadPolicies() ([]*Policy, error) {
	var errs []error

	macroFiles, err := p.readFiles(p.macroGlobs)
	if err != nil {
		errs = append(errs, err)
	}
	ruleFiles, err := p.readFiles(p.ruleGlobs)
	if err != nil {
		errs = append(errs, err)
	}

	// The file that matches both the macro and rule globs is a macro file,
	// so the rule glob can be as wide as the rules directory
	ruleFiles = slices.DeleteFunc(ruleFiles, func(path string) bool {
		_, ok := slices.BinarySearch(macroFiles, path)
		return ok
	})

	policy := &Policy{
		ID:           YAMLFsPolicyID,
		Name:         "Runtime",
		Type:         Behaviour,
		InternalType: YAMLInternalType,
		Source:       strings.Join(p.ruleGlobs, ","),
	}

	for _, path := range macroFiles {
		b := NewMacroBundle()
		if err := addFile(b, path); err != nil {
			errs = append(errs, err)
			continue
		}
		macros, err := b.Macros()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		policy.Macros = append(policy.Macros, macros...)
	}

	seen := make(map[RuleID]string)
	for _, path := range ruleFiles {
		b := NewRuleBundle()
		if err := addFile(b, path); err != nil {
			errs = append(errs, err)
			continue
		}
		rules, err := b.Rules()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, r := range rules {
			if err := r.Validate(); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", path, err))
				continue
			}
			if src, ok := seen[r.ID]; ok {
				errs = append(errs, fmt.Errorf("%s: rule %q uses duplicate id %s (already defined in %s)", path, r.Name, r.ID, src))
				continue
			}
			seen[r.ID] = path
			policy.Rules = append(policy.Rules, r)
		}
	}

	if len(policy.Rules) == 0 && len(policy.Macros) == 0 {
		if len(errs) == 0 {
			log.Warnf("no rules were loaded from [%s] path(s)", policy.Source)
		}
		return nil, multierror.Wrap(errs...)
	}

	return []*Policy{policy}, multierror.Wrap(errs...)
}

// validatingBundle is the bundle the YAML file is decoded into.
type validatingBundle interface {
	YAMLBundleAdder
	Validate() error
}

// addFile reads the YAML file into the bundle, and validates its definitions.
func addFile(b validatingBundle, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open YAML file %q: %w", path, err)
	}
	defer f.Close()
	if err := b.AddFrom(path, f); err != nil {
		return err
	}
	return b.Validate()
}

// readFiles expands the glob expressions and returns the unique YAML file paths
// in lexical order.
func (p *DirProvider) readFiles(globs []string) ([]string, error) {
	var (
		files []string
		errs  []error
	)

	for _, pattern := range globs {
		paths, err := filepath.Glob(pattern)
		if err != nil {
			errs = append(errs, fmt.Errorf("invalid path pattern %q: %w", pattern, err))
			continue
		}
		for _, path := range paths {
			if !isYAMLFile(path) {
				continue
			}
			fi, err := os.Stat(path)
			if err != nil {
				errs = append(errs, fmt.Errorf("stat YAML file %q: %w", path, err))
				continue
			}
			if !fi.Mode().IsRegular() {
				continue
			}
			files = append(files, filepath.Clean(path))
		}
	}

	slices.Sort(files)

	return slices.Compact(files), errors.Join(errs...)
}

func isYAMLFile(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yml", ".yaml":
		return true
	default:
		return false
	}
}

// watchDirs returns the existing directories that have to be watched
// to detect changes in files matched by the glob expressions.
func watchDirs(globs ...[]string) []string {
	var dirs []string
	visited := make(map[string]struct{})
	for _, patterns := range globs {
		for _, pattern := range patterns {
			dir := filepath.Dir(pattern)
			// climb up to the directory with no glob meta characters
			for strings.ContainsAny(dir, "*?[") {
				parent := filepath.Dir(dir)
				if parent == dir {
					break
				}
				dir = parent
			}
			if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
				log.Warnf("cannot watch %s for policy changes: directory doesn't exist", dir)
				continue
			}
			path := filepath.Clean(dir)
			if _, ok := visited[path]; ok {
				continue
			}
			visited[path] = struct{}{}
			dirs = append(dirs, path)
		}
	}
	return dirs
}

// Start starts watching the rule and macro directories. The platforms
// without the watcher load the policies once and never reload them.
func (p *DirProvider) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.w != nil || p.closed {
		return nil
	}

	dirs := watchDirs(p.ruleGlobs, p.macroGlobs)
	if len(dirs) == 0 {
		return nil
	}

	w, err := fswatcher.NewWatcher()
	if errors.Is(err, fswatcher.ErrUnsupported) {
		log.Warn("policy changes can't be watched on this platform")
		return nil
	}
	if err != nil {
		return fmt.Errorf("unable to watch policy directories: %w", err)
	}
	for _, dir := range dirs {
		if err := w.Add(dir); err != nil {
			_ = w.Close()
			return fmt.Errorf("unable to watch policy directory %s: %w", dir, err)
		}
	}

	p.w, p.done = w, make(chan struct{})
	go p.watch(w, p.done)

	return nil
}

// watch reports the changes of the YAML files until the watcher is closed.
func (p *DirProvider) watch(w *fswatcher.Watcher, done chan struct{}) {
	defer close(done)
	events, errs := w.Events, w.Errors
	for events != nil || errs != nil {
		select {
		case e, ok := <-events:
			if !ok {
				events = nil
				continue
			}
			if isYAMLFile(e.Name) {
				p.notify()
			}
		case err, ok := <-errs:
			if !ok {
				errs = nil
				continue
			}
			// the notifications were dropped, so any file may have changed
			if errors.Is(err, fswatcher.ErrEventOverflow) {
				p.notify()
				continue
			}
			log.Warnf("policy directory watch error: %v", err)
		}
	}
}

// notify schedules the change callback. A burst of notifications is
// collapsed into a single callback invocation.
func (p *DirProvider) notify() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	if p.timer != nil {
		p.timer.Stop()
	}
	p.timer = time.AfterFunc(p.debounce, p.fire)
}

func (p *DirProvider) fire() {
	p.mu.Lock()
	cb, closed := p.cb, p.closed
	p.mu.Unlock()
	if closed || cb == nil {
		return
	}
	cb()
}

// Close stops watching directories and waits for the watch goroutine to exit.
func (p *DirProvider) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	if p.timer != nil {
		p.timer.Stop()
	}
	w, done := p.w, p.done
	p.mu.Unlock()

	// the lock is released, since the watch goroutine takes it to notify
	if w == nil {
		return nil
	}
	err := w.Close()
	<-done
	return err
}
