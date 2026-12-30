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
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/util/multierror"
	log "github.com/sirupsen/logrus"
)

// SignatureDirProviderType is the type of the signature directory provider.
const SignatureDirProviderType = "signature-dir"

const (
	// maxSignatureSize is the size limit of a single signature. The public
	// rule sets ship as one file with several megabytes.
	maxSignatureSize = 16 << 20
	// maxSignaturesSize is the size limit of all signatures.
	maxSignaturesSize = 64 << 20
	// maxSignatureDirs limits the watched directories, since each one takes
	// a goroutine and a buffer.
	maxSignatureDirs = 64
)

// SignatureDir is a directory with YARA files.
type SignatureDir struct {
	Path      string
	Namespace string
}

// InlineSignature contains YARA rules that are given in the config.
type InlineSignature struct {
	Content   string
	Namespace string
}

// SignatureDirProvider loads YARA files from directories and their
// subdirectories, along with the rules that are given in the config. All of
// them make up a single signature policy. The files aren't parsed, so errors
// in the rules are only found by the scanner. The directories are watched, so
// the policy is reloaded when a file changes.
type SignatureDirProvider struct {
	dirs   []SignatureDir
	inline []InlineSignature

	maxSize      int64
	maxTotalSize int64

	dirWatcher
}

// NewSignatureDirProvider creates the provider for the given directories and
// inline rules.
func NewSignatureDirProvider(dirs []SignatureDir, inline []InlineSignature) *SignatureDirProvider {
	return &SignatureDirProvider{
		dirs:         dirs,
		inline:       inline,
		maxSize:      maxSignatureSize,
		maxTotalSize: maxSignaturesSize,
		dirWatcher:   dirWatcher{debounce: defaultDebounce, tree: true},
	}
}

// Type returns the provider type.
func (p *SignatureDirProvider) Type() string { return SignatureDirProviderType }

// Start watches the directories for changes until the provider is closed.
func (p *SignatureDirProvider) Start() error {
	return p.start(p.watchDirs, isYARAFile)
}

// LoadPolicies reads the inline rules and all YARA files. A file that can't be
// read or is too large is reported in the returned error, but it doesn't
// prevent the remaining files from being loaded.
func (p *SignatureDirProvider) LoadPolicies() ([]*Policy, error) {
	var errs []error
	set := signatureSet{limit: p.maxTotalSize, ids: make(map[SignatureID]struct{})}

	for i, s := range p.inline {
		source := fmt.Sprintf("yara.rule.strings[%d]", i)
		if int64(len(s.Content)) > p.maxSize {
			errs = append(errs, fmt.Errorf("%s exceeds the size limit of %d bytes", source, p.maxSize))
			continue
		}
		if err := set.add(NewSignatureDef(YARASignature, s.Namespace, source, []byte(s.Content))); err != nil {
			errs = append(errs, err)
		}
	}

	paths := make([]string, 0, len(p.dirs))
	for _, dir := range p.dirs {
		paths = append(paths, dir.Path)
		errs = append(errs, p.loadDir(dir, &set)...)
	}

	source := strings.Join(paths, ",")
	if len(set.signatures) == 0 {
		if len(errs) == 0 {
			log.Warnf("no signatures were loaded from [%s] path(s)", source)
		}
		return nil, multierror.Wrap(errs...)
	}

	return []*Policy{{
		ID:           YARAFsPolicyID,
		Name:         "YARA",
		Type:         Signature,
		InternalType: YARAInternalType,
		Source:       source,
		Signatures:   set.signatures,
	}}, multierror.Wrap(errs...)
}

// loadDir adds the YARA files in the directory tree to the set.
func (p *SignatureDirProvider) loadDir(dir SignatureDir, set *signatureSet) []error {
	var errs []error
	err := walkTree(dir.Path, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			errs = append(errs, fmt.Errorf("unable to read signature directory %q: %w", path, err))
			return nil
		}
		if d.IsDir() || !isYARAFile(path) {
			return nil
		}
		content, err := readSignature(path, p.maxSize)
		if err != nil {
			errs = append(errs, err)
			return nil
		}
		if content == nil {
			return nil
		}
		return set.add(NewSignatureDef(YARASignature, dir.Namespace, path, content))
	})
	if err != nil {
		errs = append(errs, err)
	}
	return errs
}

// watchDirs returns the existing directories and their subdirectories.
func (p *SignatureDirProvider) watchDirs() []string {
	var dirs []string
	seen := make(map[string]struct{})
	for _, dir := range p.dirs {
		err := walkTree(dir.Path, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				log.Warnf("cannot watch %s for signature changes: %v", path, err)
				return nil
			}
			if !d.IsDir() {
				return nil
			}
			if _, ok := seen[path]; ok {
				return nil
			}
			if len(dirs) == maxSignatureDirs {
				return fmt.Errorf("only %d directories can be watched", maxSignatureDirs)
			}
			seen[path] = struct{}{}
			dirs = append(dirs, path)
			return nil
		})
		if err != nil {
			log.Warnf("some changes in %s won't be noticed: %v", dir.Path, err)
		}
	}
	return dirs
}

// signatureSet collects signatures up to the size limit.
type signatureSet struct {
	signatures []*SignatureDef
	ids        map[SignatureID]struct{}
	size       int64
	limit      int64
}

// add puts the signature into the set. It is only added once, since the
// configured directories can overlap.
func (s *signatureSet) add(sig *SignatureDef) error {
	if _, ok := s.ids[sig.ID]; ok {
		return nil
	}
	size := int64(len(sig.Content))
	if s.size+size > s.limit {
		return fmt.Errorf("signatures exceed the total size limit of %d bytes in %s", s.limit, sig.Source)
	}
	s.size += size
	s.ids[sig.ID] = struct{}{}
	s.signatures = append(s.signatures, sig)
	return nil
}

// walkTree visits the directory and everything below it in lexical order. The
// root can be a link, but the links below it aren't followed, so the walk ends.
func walkTree(root string, fn fs.WalkDirFunc) error {
	return fs.WalkDir(os.DirFS(root), ".", func(rel string, d fs.DirEntry, err error) error {
		// rule repositories are often cloned in place
		if err == nil && d.IsDir() && d.Name() == ".git" {
			return fs.SkipDir
		}
		return fn(filepath.Join(root, filepath.FromSlash(rel)), d, err)
	})
}

// readSignature returns the content of the file, or nil if the path isn't a
// regular file.
func readSignature(path string, limit int64) ([]byte, error) {
	// opening a named pipe would block
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat signature file %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open signature file %q: %w", path, err)
	}
	defer f.Close()
	// the file can grow after its size was queried
	content, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read signature file %q: %w", path, err)
	}
	if int64(len(content)) > limit {
		return nil, fmt.Errorf("signature file %q exceeds the size limit of %d bytes", path, limit)
	}
	return content, nil
}

func isYARAFile(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yar", ".yara":
		return true
	default:
		return false
	}
}
