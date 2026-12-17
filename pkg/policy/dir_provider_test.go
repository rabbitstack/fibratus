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
package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const ruleTmpl = `name: %s
id: %s
version: 1.0.0
condition: evt.name = 'CreateProcess'
min-engine-version: 2.0.0
`

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

func writeRule(t *testing.T, dir, file, name, id string) string {
	t.Helper()
	path := filepath.Join(dir, file)
	writeFile(t, path, fmt.Sprintf(ruleTmpl, name, id))
	return path
}

const (
	id1 = "11111111-1111-4111-8111-111111111111"
	id2 = "22222222-2222-4222-8222-222222222222"
	id3 = "33333333-3333-4333-8333-333333333333"
)

func TestDirProviderLoadPolicies(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "a_rule.yml", "first rule", id1)
	writeRule(t, dir, "b_rule.yaml", "second rule", id2)
	writeFile(t, filepath.Join(dir, "notes.txt"), "not a rule")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "subdir.yml"), 0o755)) // directory with yaml ext
	writeFile(t, filepath.Join(dir, "macros", "macros.yml"), "- macro: spawn_process\n  expr: evt.name = 'CreateProcess'\n")

	p := NewDirProvider([]string{filepath.Join(dir, "*")}, []string{filepath.Join(dir, "macros", "*")})
	assert.Equal(t, DirProviderType, p.Type())

	policies, err := p.LoadPolicies()
	require.NoError(t, err)
	require.Len(t, policies, 1)

	pol := policies[0]
	assert.Equal(t, YAMLFsPolicyID, pol.ID)
	assert.Equal(t, Behaviour, pol.Type)
	assert.Equal(t, YAMLInternalType, pol.InternalType)
	require.Len(t, pol.Macros, 1)
	assert.Equal(t, "spawn_process", pol.Macros[0].ID)
	require.Len(t, pol.Rules, 2)
	assert.Equal(t, RuleID(id1), pol.Rules[0].ID)
	assert.Equal(t, RuleID(id2), pol.Rules[1].ID)

	// every load reads the files from scratch
	policies, err = p.LoadPolicies()
	require.NoError(t, err)
	assert.Len(t, policies[0].Rules, 2)
}

func TestDirProviderLoadErrors(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "good.yml", "good rule", id1)
	bad := filepath.Join(dir, "bad.yml")
	writeFile(t, bad, "name: only a name\n")
	dup := writeRule(t, dir, "z_dup.yml", "duplicate rule", id1)
	badMacro := filepath.Join(dir, "macros", "bad.yml")
	writeFile(t, badMacro, "- macro: broken\n")
	writeFile(t, filepath.Join(dir, "macros", "good.yml"), "- macro: shells\n  list: [cmd.exe]\n")

	p := NewDirProvider([]string{filepath.Join(dir, "*")}, []string{filepath.Join(dir, "macros", "*")})
	policies, err := p.LoadPolicies()
	require.Error(t, err)
	assert.Contains(t, err.Error(), bad)
	assert.Contains(t, err.Error(), badMacro)
	assert.Contains(t, err.Error(), dup)
	assert.Contains(t, err.Error(), "duplicate id "+id1)

	// the valid definitions are still returned
	require.Len(t, policies, 1)
	require.Len(t, policies[0].Rules, 1)
	assert.Equal(t, "good rule", policies[0].Rules[0].Name)
	require.Len(t, policies[0].Macros, 1)
	assert.Equal(t, "shells", policies[0].Macros[0].ID)
}

func TestDirProviderInvalidPattern(t *testing.T) {
	p := NewDirProvider([]string{"[invalid"}, nil)
	_, err := p.LoadPolicies()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid path pattern")
}

func TestDirProviderNoFiles(t *testing.T) {
	p := NewDirProvider([]string{filepath.Join(t.TempDir(), "*")}, nil)
	policies, err := p.LoadPolicies()
	require.NoError(t, err)
	assert.Empty(t, policies)
}

func TestDirProviderDeduplicatesFiles(t *testing.T) {
	dir := t.TempDir()
	writeRule(t, dir, "rule.yml", "rule", id1)

	// both patterns match the same file
	p := NewDirProvider([]string{filepath.Join(dir, "*.yml"), filepath.Join(dir, "rule.*")}, nil)
	policies, err := p.LoadPolicies()
	require.NoError(t, err)
	require.Len(t, policies, 1)
	assert.Len(t, policies[0].Rules, 1)
}

func TestDirProviderMacroFileWinsOverRulePattern(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "macros.yml"), "- macro: mm\n  expr: evt.name = 'CreateFile'\n")
	writeRule(t, dir, "rule.yml", "rule", id1)

	// the macro file also matches the rule pattern but must not be decoded as a rule
	p := NewDirProvider([]string{filepath.Join(dir, "*")}, []string{filepath.Join(dir, "macros.yml")})
	policies, err := p.LoadPolicies()
	require.NoError(t, err)
	require.Len(t, policies, 1)
	assert.Len(t, policies[0].Macros, 1)
	assert.Len(t, policies[0].Rules, 1)
}

func TestDirProviderLoadsShippedRules(t *testing.T) {
	for _, root := range []string{filepath.Join("..", "..", "rules"), filepath.Join("..", "..", "rules", "linux")} {
		p := NewDirProvider([]string{filepath.Join(root, "*.yml")}, []string{filepath.Join(root, "macros", "*.yml")})
		policies, err := p.LoadPolicies()
		require.NoError(t, err, root)
		require.Len(t, policies, 1)
		assert.NotEmpty(t, policies[0].Rules)
		assert.NotEmpty(t, policies[0].Macros)
	}
}

func TestWatchDirs(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "macros"), 0o755))

	dirs := watchDirs(
		[]string{filepath.Join(dir, "*"), filepath.Join(dir, "*.yml")},
		[]string{filepath.Join(dir, "macros", "*"), filepath.Join(dir, "missing", "*")},
	)
	assert.Equal(t, []string{dir, filepath.Join(dir, "macros")}, dirs)

	// glob meta characters inside directory part climb up to the first plain directory
	dirs = watchDirs([]string{filepath.Join(dir, "mac*", "*.yml")})
	assert.Equal(t, []string{dir}, dirs)
}

func newWatchedProvider(t *testing.T, dir string) (*DirProvider, chan struct{}, *atomic.Int32) {
	t.Helper()
	p := NewDirProvider([]string{filepath.Join(dir, "*")}, nil)
	p.debounce = 50 * time.Millisecond
	var calls atomic.Int32
	called := make(chan struct{}, 16)
	p.SetOnPoliciesChanged(func() {
		calls.Add(1)
		called <- struct{}{}
	})
	require.NoError(t, p.Start())
	t.Cleanup(func() { _ = p.Close() })
	return p, called, &calls
}

func waitCalled(t *testing.T, called chan struct{}) {
	t.Helper()
	select {
	case <-called:
	case <-time.After(5 * time.Second):
		t.Fatal("policies changed callback was not invoked")
	}
}

func TestDirProviderWatchesChanges(t *testing.T) {
	dir := t.TempDir()
	_, called, calls := newWatchedProvider(t, dir)

	// a burst of writes results in a single callback
	path := writeRule(t, dir, "rule.yml", "rule", id1)
	for i := 0; i < 5; i++ {
		writeRule(t, dir, "rule.yml", "rule", id1)
	}
	waitCalled(t, called)
	time.Sleep(200 * time.Millisecond)
	assert.Equal(t, int32(1), calls.Load())

	// the removal is a change too
	require.NoError(t, os.Remove(path))
	waitCalled(t, called)

	// files that aren't policies are ignored
	writeFile(t, filepath.Join(dir, "notes.txt"), "x")
	select {
	case <-called:
		t.Fatal("unexpected callback")
	case <-time.After(300 * time.Millisecond):
	}
}

func TestDirProviderClose(t *testing.T) {
	dir := t.TempDir()
	p, _, calls := newWatchedProvider(t, dir)

	// a change pending when the provider is closed must not fire
	p.notify()
	require.NoError(t, p.Close())
	time.Sleep(150 * time.Millisecond)
	assert.Equal(t, int32(0), calls.Load())

	// changes after close are ignored and close is idempotent
	writeRule(t, dir, "rule.yml", "rule", id1)
	require.NoError(t, p.Close())
	time.Sleep(150 * time.Millisecond)
	assert.Equal(t, int32(0), calls.Load())
}

func TestDirProviderStartIsIdempotent(t *testing.T) {
	p, _, _ := newWatchedProvider(t, t.TempDir())
	w := p.w
	require.NoError(t, p.Start())
	assert.Same(t, w, p.w)
}

func TestDirProviderStartWithoutDirectories(t *testing.T) {
	p := NewDirProvider([]string{filepath.Join(t.TempDir(), "missing", "*")}, nil)
	require.NoError(t, p.Start())
	assert.Nil(t, p.w)
	require.NoError(t, p.Close())
}

func TestDirProviderConcurrentNotify(t *testing.T) {
	p, called, _ := newWatchedProvider(t, t.TempDir())
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			defer func() { done <- struct{}{} }()
			for j := 0; j < 20; j++ {
				p.notify()
			}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	waitCalled(t, called)
	require.NoError(t, p.Close())
}
