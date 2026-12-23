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
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	dllFixture    = "./_fixtures/mscorlib.dll"
	driverFixture = "./_fixtures/054299e09cea38df2b84e6b29348b418.bin"
)

// copyTo writes the contents of the file over the destination file.
func copyTo(t *testing.T, dst, src string) {
	t.Helper()
	data, err := os.ReadFile(src)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(dst, data, 0o600))
}

func TestParseFileCached(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.exe")
	copyTo(t, path, dllFixture)

	p, err := ParseFileCached(path, WithVersionResources())
	require.NoError(t, err)
	assert.Equal(t, "mscorlib.dll", p.VersionResources[OriginalFilename])

	again, err := ParseFileCached(path, WithVersionResources())
	require.NoError(t, err)
	assert.Same(t, p, again)

	// the callers that need different parts must not take turns in parsing the file
	more, err := ParseFileCached(path, WithSymbols())
	require.NoError(t, err)
	assert.False(t, more.Lacks(VersionResources|Symbols))
	for _, opt := range []Option{WithSymbols(), WithVersionResources(), WithParts(0)} {
		again, err = ParseFileCached(path, opt)
		require.NoError(t, err)
		assert.Same(t, more, again)
	}

	excluded, err := ParseFileCached(path, WithExcludedImages([]string{"app.exe"}))
	require.NoError(t, err)
	assert.Nil(t, excluded)
}

func TestParseFileCachedChangedFile(t *testing.T) {
	var tests = []struct {
		name   string
		change func(t *testing.T, path string)
	}{
		{"overwritten", func(t *testing.T, path string) {
			copyTo(t, path, driverFixture)
		}},
		{"overwritten with the write time set back", func(t *testing.T, path string) {
			info, err := os.Stat(path)
			require.NoError(t, err)
			copyTo(t, path, driverFixture)
			require.NoError(t, os.Chtimes(path, info.ModTime(), info.ModTime()))
		}},
		{"replaced by the file with the same write time", func(t *testing.T, path string) {
			info, err := os.Stat(path)
			require.NoError(t, err)
			copyTo(t, path+".new", driverFixture)
			require.NoError(t, os.Chtimes(path+".new", info.ModTime(), info.ModTime()))
			require.NoError(t, os.Rename(path+".new", path))
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "app.exe")
			copyTo(t, path, dllFixture)

			p, err := ParseFileCached(path, WithVersionResources())
			require.NoError(t, err)
			require.False(t, p.IsDriver)

			// the change time moves with the system clock, which may tick only every 16 ms
			time.Sleep(20 * time.Millisecond)
			tt.change(t, path)

			p, err = ParseFileCached(path, WithSymbols())
			require.NoError(t, err)
			assert.True(t, p.IsDriver)
			assert.False(t, p.Lacks(VersionResources), "the parts others need are gone")
		})
	}
}

func TestParseFileCachedExpires(t *testing.T) {
	expire := func(t *testing.T, path string) {
		f, ok := files.Get(path)
		require.True(t, ok)
		f.expires = time.Now().Add(-time.Second)
		files.Add(path, f)
	}

	t.Run("parsed file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "app.exe")
		copyTo(t, path, dllFixture)

		p, err := ParseFileCached(path)
		require.NoError(t, err)
		expire(t, path)

		again, err := ParseFileCached(path)
		require.NoError(t, err)
		assert.NotSame(t, p, again)
	})

	t.Run("failed file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "app.exe")

		_, err := ParseFileCached(path)
		require.ErrorIs(t, err, os.ErrNotExist)

		copyTo(t, path, dllFixture)
		_, err = ParseFileCached(path)
		require.ErrorIs(t, err, os.ErrNotExist, "the failed file is parsed again right away")

		expire(t, path)
		_, err = ParseFileCached(path)
		require.NoError(t, err)
	})
}

func TestParseFileCachedIsBounded(t *testing.T) {
	dir := t.TempDir()
	for i := range maxCachedFiles + 10 {
		_, err := ParseFileCached(filepath.Join(dir, fmt.Sprintf("%d.exe", i)))
		require.Error(t, err)
	}
	assert.Equal(t, maxCachedFiles, files.Len())
}

func BenchmarkParseFileCached(b *testing.B) {
	for _, file := range []string{"svchost.exe", "cmd.exe", "missing.exe"} {
		path := filepath.Join(os.Getenv("windir"), "System32", file)
		for _, bb := range []struct {
			name  string
			parse func(string, ...Option) (*PE, error)
		}{
			{"parse", ParseFile},
			{"cached", ParseFileCached},
		} {
			b.Run(file+"/"+bb.name, func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					_, _ = bb.parse(path, WithVersionResources(), WithImphash(), WithCLR())
				}
			})
		}
	}
}
