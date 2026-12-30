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

	"github.com/rabbitstack/fibratus/pkg/util/multierror"
	log "github.com/sirupsen/logrus"
)

// DirProviderType is the type of the directory provider.
const DirProviderType = "dir"

// DirProvider loads policies from YAML files that reside in the local
// file system. Rule and macro paths are glob expressions. All the files
// make up a single behaviour policy. Rule files hold one or more rules,
// while macro files hold a list of macros. The directories of the globs
// are watched for changes, so the policy is reloaded when a file changes.
type DirProvider struct {
	ruleGlobs  []string
	macroGlobs []string

	dirWatcher
}

// NewDirProvider creates the provider that loads rules and macros from
// the given glob expressions.
func NewDirProvider(ruleGlobs, macroGlobs []string) *DirProvider {
	return &DirProvider{
		ruleGlobs:  ruleGlobs,
		macroGlobs: macroGlobs,
		dirWatcher: dirWatcher{debounce: defaultDebounce},
	}
}

// Type returns the provider type.
func (p *DirProvider) Type() string { return DirProviderType }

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
	return p.start(func() []string { return watchDirs(p.ruleGlobs, p.macroGlobs) }, isYAMLFile)
}
