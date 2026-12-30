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
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const yaraRule = "rule test { condition: true }"

func signatureSources(policies []*Policy) []string {
	var sources []string
	for _, p := range policies {
		for _, s := range p.Signatures {
			sources = append(sources, s.Source)
		}
	}
	return sources
}

func TestSignatureDirProviderLoadPolicies(t *testing.T) {
	dir := t.TempDir()
	a := filepath.Join(dir, "a.yar")
	b := filepath.Join(dir, "apt", "windows", "b.YARA")
	writeFile(t, a, yaraRule)
	writeFile(t, b, "rule b { condition: false }")
	writeFile(t, filepath.Join(dir, "README.md"), "not a rule")
	writeFile(t, filepath.Join(dir, ".git", "c.yar"), yaraRule)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "dir.yar"), 0o755))

	p := NewSignatureDirProvider(
		[]SignatureDir{{Path: dir, Namespace: "files"}},
		[]InlineSignature{{Content: "rule inline { condition: true }", Namespace: "config"}},
	)
	assert.Equal(t, SignatureDirProviderType, p.Type())

	policies, err := p.LoadPolicies()
	require.NoError(t, err)
	require.Len(t, policies, 1)

	pol := policies[0]
	assert.Equal(t, YARAFsPolicyID, pol.ID)
	assert.True(t, pol.IsSignature())
	assert.Equal(t, YARAInternalType, pol.InternalType)
	assert.Equal(t, dir, pol.Source)
	assert.Empty(t, pol.Rules)
	assert.Equal(t, []string{"yara.rule.strings[0]", a, b}, signatureSources(policies))

	assert.Equal(t, "config", pol.Signatures[0].Namespace)
	assert.Equal(t, "files", pol.Signatures[1].Namespace)
	assert.Equal(t, YARASignature, pol.Signatures[1].Kind)
	assert.Equal(t, yaraRule, string(pol.Signatures[1].Content))

	// every load reads the files from scratch
	writeFile(t, a, "rule changed { condition: true }")
	policies, err = p.LoadPolicies()
	require.NoError(t, err)
	assert.Equal(t, "rule changed { condition: true }", string(policies[0].Signatures[1].Content))
}

func TestSignatureDirProviderOverlappingDirs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "apt", "a.yar")
	writeFile(t, path, yaraRule)

	p := NewSignatureDirProvider([]SignatureDir{
		{Path: dir}, {Path: filepath.Join(dir, "apt")}, {Path: dir, Namespace: "other"},
	}, nil)
	policies, err := p.LoadPolicies()
	require.NoError(t, err)
	// the namespace makes it another signature
	assert.Equal(t, []string{path, path}, signatureSources(policies))
	assert.Equal(t, "other", policies[0].Signatures[1].Namespace)
}

func TestSignatureDirProviderNoSignatures(t *testing.T) {
	policies, err := NewSignatureDirProvider([]SignatureDir{{Path: t.TempDir()}}, nil).LoadPolicies()
	require.NoError(t, err)
	assert.Empty(t, policies)
}

func TestSignatureDirProviderMissingDir(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	path := filepath.Join(dir, "rules", "a.yar")
	writeFile(t, path, yaraRule)

	p := NewSignatureDirProvider([]SignatureDir{{Path: missing}, {Path: filepath.Dir(path)}}, nil)
	policies, err := p.LoadPolicies()
	require.Error(t, err)
	assert.ErrorContains(t, err, fmt.Sprintf("%q", missing))
	assert.Equal(t, []string{path}, signatureSources(policies))
}

func TestSignatureDirProviderSizeLimits(t *testing.T) {
	dir := t.TempDir()
	content := func(size int) string { return strings.Repeat("x", size) }
	for name, size := range map[string]int{"a.yar": 10, "b.yar": 11, "c.yar": 10, "d.yar": 10} {
		writeFile(t, filepath.Join(dir, name), content(size))
	}

	p := NewSignatureDirProvider([]SignatureDir{{Path: dir}}, []InlineSignature{{Content: content(11)}})
	p.maxSize, p.maxTotalSize = 10, 25

	policies, err := p.LoadPolicies()
	require.Error(t, err)
	assert.ErrorContains(t, err, "yara.rule.strings[0] exceeds the size limit of 10 bytes")
	assert.ErrorContains(t, err, "b.yar\" exceeds the size limit of 10 bytes")
	assert.ErrorContains(t, err, "exceed the total size limit of 25 bytes in "+filepath.Join(dir, "d.yar"))
	assert.Equal(t, []string{filepath.Join(dir, "a.yar"), filepath.Join(dir, "c.yar")}, signatureSources(policies))
}

// linkDir creates a link to the directory. Windows only lets administrators
// create symbolic links, but everybody can create junctions.
func linkDir(t *testing.T, target, link string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		require.NoError(t, os.Symlink(target, link))
		return
	}
	out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput()
	require.NoError(t, err, string(out))
}

func TestSignatureDirProviderDirLinks(t *testing.T) {
	dir, target := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(target, "a.yar"), yaraRule)
	root := filepath.Join(dir, "root")
	linkDir(t, target, root)
	// following the link back to the root would make the walk endless
	linkDir(t, target, filepath.Join(target, "loop"))

	p := NewSignatureDirProvider([]SignatureDir{{Path: root}}, nil)
	policies, err := p.LoadPolicies()
	require.NoError(t, err)
	assert.Equal(t, []string{filepath.Join(root, "a.yar")}, signatureSources(policies))
	assert.Equal(t, []string{root}, p.watchDirs())
}

func TestSignatureDirProviderFileLinks(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.yar"), filepath.Join(dir, "b.yar")
	writeFile(t, a, yaraRule)
	if err := os.Symlink(a, b); err != nil {
		t.Skipf("links can't be created: %v", err)
	}
	policies, err := NewSignatureDirProvider([]SignatureDir{{Path: dir}}, nil).LoadPolicies()
	require.NoError(t, err)
	assert.Equal(t, []string{a, b}, signatureSources(policies))
}

func TestSignatureDirProviderWatchDirsLimit(t *testing.T) {
	dir := t.TempDir()
	for i := range maxSignatureDirs + 5 {
		require.NoError(t, os.Mkdir(filepath.Join(dir, fmt.Sprint(i)), 0o755))
	}
	dirs := NewSignatureDirProvider([]SignatureDir{{Path: dir}}, nil).watchDirs()
	assert.Len(t, dirs, maxSignatureDirs)
	assert.Equal(t, dir, dirs[0])
}

func assertNotCalled(t *testing.T, called chan struct{}) {
	t.Helper()
	select {
	case <-called:
		t.Fatal("unexpected callback")
	case <-time.After(300 * time.Millisecond):
	}
}

func TestSignatureDirProviderWatchesChanges(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "apt", "a.yar"), yaraRule)

	p := NewSignatureDirProvider([]SignatureDir{{Path: dir}}, nil)
	p.debounce = 50 * time.Millisecond
	called := make(chan struct{}, 16)
	p.SetOnPoliciesChanged(func() { called <- struct{}{} })
	require.NoError(t, p.Start())
	t.Cleanup(func() { _ = p.Close() })

	// loaded waits until the provider returns the given files
	loaded := func(files ...string) {
		t.Helper()
		want := make([]string, 0, len(files))
		for _, f := range files {
			want = append(want, filepath.Join(dir, f))
		}
		deadline := time.After(5 * time.Second)
		for {
			select {
			case <-called:
				policies, _ := p.LoadPolicies()
				if assert.ObjectsAreEqual(want, append([]string{}, signatureSources(policies)...)) {
					return
				}
			case <-deadline:
				t.Fatalf("%v weren't reported", files)
			}
		}
	}

	// file in an existing subdirectory
	writeFile(t, filepath.Join(dir, "apt", "b.yar"), yaraRule)
	loaded("apt/a.yar", "apt/b.yar")

	// new directory with files
	writeFile(t, filepath.Join(dir, "new", "deep", "c.yar"), yaraRule)
	loaded("apt/a.yar", "apt/b.yar", "new/deep/c.yar")

	// later file in the new directory
	writeFile(t, filepath.Join(dir, "new", "deep", "d.yara"), yaraRule)
	loaded("apt/a.yar", "apt/b.yar", "new/deep/c.yar", "new/deep/d.yara")

	// moving a directory away reports no event for its files
	require.NoError(t, os.Rename(filepath.Join(dir, "apt"), filepath.Join(t.TempDir(), "apt")))
	loaded("new/deep/c.yar", "new/deep/d.yara")

	// a new directory with the same name is watched again
	writeFile(t, filepath.Join(dir, "apt", "e.yar"), yaraRule)
	loaded("apt/e.yar", "new/deep/c.yar", "new/deep/d.yara")
	writeFile(t, filepath.Join(dir, "apt", "f.yar"), yaraRule)
	loaded("apt/e.yar", "apt/f.yar", "new/deep/c.yar", "new/deep/d.yara")

	// other files are ignored, and so are all changes after close
	time.Sleep(200 * time.Millisecond)
	for len(called) > 0 {
		<-called
	}
	writeFile(t, filepath.Join(dir, "apt", "notes.txt"), "x")
	assertNotCalled(t, called)
	require.NoError(t, p.Close())
	writeFile(t, filepath.Join(dir, "g.yar"), yaraRule)
	assertNotCalled(t, called)
}

func TestSignatureDirProviderCloseWhileReopening(t *testing.T) {
	dir := t.TempDir()
	for range 20 {
		p := NewSignatureDirProvider([]SignatureDir{{Path: dir}}, nil)
		p.debounce = 0
		require.NoError(t, p.Start())
		done := make(chan struct{})
		go func() {
			defer close(done)
			for range 5 {
				p.notify()
				time.Sleep(time.Millisecond)
			}
		}()
		time.Sleep(2 * time.Millisecond)
		require.NoError(t, p.Close())
		<-done
	}
}
