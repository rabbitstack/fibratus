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

package pe

import (
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/rabbitstack/fibratus/pkg/sys"
)

const (
	// maxCachedFiles bounds the number of files the cache holds on to.
	maxCachedFiles = 256
	// cacheTTL is the time the parsed file is served. The file stamp gives away
	// the changed file, but it can be forged, so it isn't trusted for long.
	cacheTTL = time.Minute
	// retryPeriod is the time the file that can't be parsed is left alone.
	retryPeriod = 10 * time.Second
)

// files are the parsed files shared by the processes started from them.
var files, _ = lru.New[string, cachedFile](maxCachedFiles)

// cachedFile is the outcome of parsing the file.
type cachedFile struct {
	pe      *PE
	err     error
	stamp   sys.FileStamp
	expires time.Time
}

// ParseFileCached is ParseFile for the callers that keep asking for the same files.
// Checking that the file hasn't changed is a lot cheaper than parsing it again. The
// PE is shared, so it must not be modified. It may have more parts than requested.
func ParseFileCached(path string, options ...Option) (*PE, error) {
	opts := newOpts(options)
	if opts.isImageExcluded(path) {
		return nil, nil
	}

	now := time.Now()
	f, _ := files.Get(path)
	fresh := now.Before(f.expires)
	if fresh && f.err != nil {
		return nil, f.err
	}

	// if the file is replaced while it is parsed, the next caller notices, since
	// the stamp is older than the content
	stamp, err := sys.GetFileStamp(path)
	if f.pe != nil {
		if fresh && err == nil && stamp == f.stamp && !f.pe.Lacks(opts.parts) {
			return f.pe, nil
		}
		// keep the parts the other callers need
		opts.parts |= f.pe.Parts()
	}

	f = cachedFile{stamp: stamp, err: err, expires: now.Add(cacheTTL)}
	if err == nil {
		f.pe, f.err = ParseFile(path, WithParts(opts.parts))
	}
	if f.err != nil {
		f.expires = now.Add(retryPeriod)
	}
	files.Add(path, f)

	return f.pe, f.err
}
