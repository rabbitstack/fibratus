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

package client

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// scannerPath returns the program that was built in the scanner directory. CI
// sets FIBRATUS_SCANNER, so a missing program fails the tests there.
func scannerPath(t testing.TB) string {
	t.Helper()
	if path := os.Getenv("FIBRATUS_SCANNER"); path != "" {
		return path
	}
	path, err := filepath.Abs(filepath.Join("..", "..", "..", "scanner", "target", "release", "fibratus-scanner.exe"))
	require.NoError(t, err)
	if _, err := os.Stat(path); err != nil {
		t.Skip("build the scanner with `make.bat release` in the scanner directory first")
	}
	return path
}

func startScanner(t *testing.T, memoryLimit uint64, scanTimeout time.Duration, rules ...string) *Client {
	t.Helper()
	c := New(Config{
		Path:        scannerPath(t),
		MemoryLimit: memoryLimit,
		CPULimit:    100,
		ScanTimeout: scanTimeout,
		FastScan:    true,
	})
	c.Load(yaraRules(rules...))
	c.Start()
	t.Cleanup(func() { require.NoError(t, c.Close()) })
	return c
}

func yaraRules(rules ...string) []*policy.SignatureDef {
	defs := make([]*policy.SignatureDef, len(rules))
	for i, rule := range rules {
		defs[i] = policy.NewSignatureDef(policy.YARASignature, "default", string(rune('a'+i))+".yar", []byte(rule))
	}
	return defs
}

func scanTarget(t *testing.T, c *Client, target Target) outcome {
	t.Helper()
	done := make(chan outcome, 1)
	require.True(t, c.Submit(&Scan{Target: target, Done: func(r Result, err error) { done <- outcome{r, err} }}))
	select {
	case o := <-done:
		return o
	case <-time.After(30 * time.Second):
		require.FailNow(t, "the scan doesn't end")
		return outcome{}
	}
}

func ruleNames(result Result) []string {
	names := make([]string, len(result.Matches))
	for i, m := range result.Matches {
		names[i] = m.Rule
	}
	return names
}

const testMemory = 512 << 20

const (
	findEvil = `rule evil : T1055 { meta: score = 90 threat_name = "Evil" strings: $a = "fibratus-evil-content" condition: $a }`
	findPE   = `import "pe" rule program { condition: pe.is_pe and filesize > 1KB }`
	findPing = `rule ping { strings: $a = "ping.pdb" condition: $a }`
	slow     = `rule slow { condition: for all i in (0..100000000000) : (i >= 0) }`
)

func TestScanner(t *testing.T) {
	c := startScanner(t, testMemory, 10*time.Second, findEvil, findPE, findPing)

	t.Run("buffer", func(t *testing.T) {
		o := scanTarget(t, c, Target{Data: []byte("a fibratus-evil-content b")})
		require.NoError(t, o.err)
		require.Len(t, o.result.Matches, 1)
		match := o.result.Matches[0]
		assert.Equal(t, "evil", match.Rule)
		assert.Equal(t, "default", match.Namespace)
		assert.Equal(t, []string{"T1055"}, match.Tags)
		assert.Equal(t, "Evil", match.ThreatName())
		assert.Equal(t, map[string]string{"score": "90", "threat_name": "Evil"}, match.Labels())
		require.Len(t, match.Strings, 1)
		assert.EqualValues(t, 2, match.Strings[0].Offset)
		assert.Equal(t, "fibratus-evil-content", string(match.Strings[0].Data))
	})

	t.Run("registry value", func(t *testing.T) {
		const name = "FibratusTestScan"
		k, _, err := registry.CreateKey(registry.CURRENT_USER, "Volatile Environment", registry.SET_VALUE)
		require.NoError(t, err)
		defer k.Close()
		defer func() { _ = k.DeleteValue(name) }()
		start := bytes.Repeat([]byte("x"), 2048)
		require.NoError(t, k.SetBinaryValue(name, append(start[:2048:2048], "fibratus-evil-content"...)))

		target := Target{Data: start, Key: `HKEY_CURRENT_USER\Volatile Environment\` + name, Value: name}
		o := scanTarget(t, c, target)
		require.NoError(t, o.err)
		assert.Equal(t, []string{"evil"}, ruleNames(o.result), "the rest is read")

		// the start is what the program wrote first
		target.Data = []byte("another fibratus-evil-content")
		require.NoError(t, k.SetBinaryValue(name, []byte("harmless")))
		assert.Equal(t, []string{"evil"}, ruleNames(scanTarget(t, c, target).result), "the value was replaced")
		require.NoError(t, k.DeleteValue(name))
		assert.Equal(t, []string{"evil"}, ruleNames(scanTarget(t, c, target).result), "the value was removed")
	})

	t.Run("file", func(t *testing.T) {
		o := scanTarget(t, c, Target{Path: `C:\Windows\System32\PING.EXE`})
		require.NoError(t, o.err)
		assert.ElementsMatch(t, []string{"program", "ping"}, ruleNames(o.result))
	})

	t.Run("alternate data stream", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "file.txt") + ":stream"
		require.NoError(t, os.WriteFile(path, []byte("fibratus-evil-content"), 0o600))
		o := scanTarget(t, c, Target{Path: path})
		require.NoError(t, o.err)
		assert.Equal(t, []string{"evil"}, ruleNames(o.result))
	})

	t.Run("process", func(t *testing.T) {
		started := time.Now()
		ping := exec.Command(`C:\Windows\System32\PING.EXE`, "-n", "60", "127.0.0.1")
		require.NoError(t, ping.Start())
		defer func() { _ = ping.Process.Kill(); _ = ping.Wait() }()
		time.Sleep(200 * time.Millisecond)

		target := Target{PID: uint32(ping.Process.Pid), StartTime: started}
		o := scanTarget(t, c, target)
		require.NoError(t, o.err)
		assert.Equal(t, []string{"ping"}, ruleNames(o.result))
		assert.Positive(t, o.result.ScannedBytes)

		target.StartTime = started.Add(-time.Hour)
		o = scanTarget(t, c, target)
		require.ErrorIs(t, o.err, sys.ErrProcessReplaced)
	})

	t.Run("target is gone", func(t *testing.T) {
		o := scanTarget(t, c, Target{Path: filepath.Join(t.TempDir(), "missing")})
		require.ErrorIs(t, o.err, os.ErrNotExist)
	})

	t.Run("file is too large", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "large")
		file, err := os.Create(path)
		require.NoError(t, err)
		require.NoError(t, file.Truncate(maxFileSize+1))
		require.NoError(t, file.Close())
		o := scanTarget(t, c, Target{Path: path})
		require.ErrorContains(t, o.err, "but the limit is")
	})

	pid := c.PID()
	assert.NotZero(t, pid)

	t.Run("new rules", func(t *testing.T) {
		c.Load(yaraRules(strings.ReplaceAll(findEvil, "evil", "bad"), "rule broken {"))
		require.Eventually(t, func() bool {
			o := scanTarget(t, c, Target{Data: []byte("fibratus-bad-content")})
			return len(o.result.Matches) == 1
		}, 5*time.Second, 10*time.Millisecond)
		assert.Equal(t, pid, c.PID(), "the scanner goes on")
	})

	t.Run("killed", func(t *testing.T) {
		process, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
		if err == nil {
			// this works for LocalSystem only
			require.NoError(t, windows.TerminateProcess(process, 7))
			require.NoError(t, windows.CloseHandle(process))
			require.Eventually(t, func() bool { return c.PID() != 0 && c.PID() != pid }, 5*time.Second, 10*time.Millisecond)
		} else {
			require.ErrorIs(t, err, windows.ERROR_ACCESS_DENIED)
		}
	})
}

func TestScannerCancelsSlowScans(t *testing.T) {
	c := startScanner(t, testMemory, time.Second, slow, findEvil)

	o := scanTarget(t, c, Target{Data: []byte("fibratus-evil-content")})
	require.NoError(t, o.err)
	assert.True(t, o.result.TimedOut)
	assert.Less(t, o.result.Duration, 4*time.Second)
}

func TestScannerSurvivesMemoryLimit(t *testing.T) {
	// the rules fit into the memory, but the file doesn't
	const limit = 48 << 20
	c := startScanner(t, limit, 10*time.Second, findEvil)
	path := filepath.Join(t.TempDir(), "large")
	file, err := os.Create(path)
	require.NoError(t, err)
	require.NoError(t, file.Truncate(limit+1<<20))
	require.NoError(t, file.Close())

	o := scanTarget(t, c, Target{Path: path})
	require.ErrorIs(t, o.err, ErrScannerEnded)
	o = scanTarget(t, c, Target{Data: []byte("fibratus-evil-content")})
	require.NoError(t, o.err)
	assert.Len(t, o.result.Matches, 1)
}

func TestScannerIsMissing(t *testing.T) {
	c := New(Config{Path: filepath.Join(t.TempDir(), "missing.exe"), MemoryLimit: testMemory, CPULimit: 10})
	c.Start()
	require.Eventually(t, func() bool {
		reason, _ := c.IsHealthy(0)
		return strings.Contains(string(reason), "missing.exe is missing")
	}, 5*time.Second, time.Millisecond)
	require.NoError(t, c.Close())
}

func TestScannerFindsInjectedMemory(t *testing.T) {
	c := startScanner(t, testMemory, 10*time.Second, findEvil)
	const size = 4096
	addr, err := windows.VirtualAlloc(0, size, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_EXECUTE_READWRITE)
	require.NoError(t, err)
	defer func() { _ = windows.VirtualFree(addr, 0, windows.MEM_RELEASE) }()
	content := []byte("fibratus-evil-content")
	require.NoError(t, windows.WriteProcessMemory(windows.CurrentProcess(), addr, &content[0], uintptr(len(content)), nil))

	o := scanTarget(t, c, Target{PID: uint32(os.Getpid())})
	require.NoError(t, o.err)
	require.Len(t, o.result.Matches, 1)
	assert.NotEmpty(t, o.result.Matches[0].Strings)
}
