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

package symbolize

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/testutil/oplock"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestSymbolLookupGivesUpOnHeldModules(t *testing.T) {
	image, err := os.ReadFile(filepath.Join(os.Getenv("windir"), "System32", "version.dll"))
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "held.dll")
	require.NoError(t, os.WriteFile(path, image, 0600))
	mod, err := windows.LoadLibrary(path)
	require.NoError(t, err)
	defer windows.FreeLibrary(mod) //nolint:errcheck
	export, err := windows.GetProcAddress(mod, "VerQueryValueW")
	require.NoError(t, err)
	addr := va.Address(export).Inc(4)

	proc, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_INFORMATION, false, uint32(os.Getpid()))
	require.NoError(t, err)
	defer windows.CloseHandle(proc) //nolint:errcheck
	r := NewDebugHelpResolver(&config.Config{})
	require.NoError(t, r.Initialize(proc, sys.SymDeferredLoads))

	release := oplock.Hold(t, path)
	start := time.Now()
	symbol, _ := r.GetSymbolNameAndOffset(proc, addr)
	require.Equal(t, "?", symbol)
	require.Equal(t, path, r.GetModuleName(proc, addr))
	require.Less(t, time.Since(start), 10*time.Second)
	r.Cleanup(proc)

	release()
	require.NoError(t, r.Initialize(proc, sys.SymDeferredLoads))
	defer r.Cleanup(proc)
	symbol, offset := r.GetSymbolNameAndOffset(proc, addr)
	require.Equal(t, "VerQueryValueW", symbol)
	require.Equal(t, uint64(4), offset)
}
