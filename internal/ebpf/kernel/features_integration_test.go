//go:build linux && integration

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

package kernel

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// TestRequirementsAreMet asserts that the host satisfies the runtime contract
// instead of skipping when it does not. A runner that silently loses a feature
// would otherwise report a green suite that never loaded a program.
func TestRequirementsAreMet(t *testing.T) {
	t.Logf("kernel %s", Host())
	require.NoError(t, CheckRequirements())
}

func TestCgroupIsAccessible(t *testing.T) {
	group, err := TopCgroup()
	require.NoError(t, err)
	assert.FileExists(t, filepath.Join(group.Path, "cgroup.controllers"))
	assert.Equal(t, inInitialCgroupNamespace(t), group.IsRoot)
}

// inInitialCgroupNamespace compares the namespace with the one the kernel boots with.
func inInitialCgroupNamespace(t *testing.T) bool {
	t.Helper()
	var ns unix.Stat_t
	require.NoError(t, unix.Stat("/proc/self/ns/cgroup", &ns))
	return ns.Ino == 0xeffffffb
}

func TestHasStructMember(t *testing.T) {
	for _, tt := range []struct {
		name, member string
		want         bool
	}{
		{"task_struct", "group_leader", true},
		{"task_struct", "no_such_member", false},
		{"no_such_struct", "group_leader", false},
	} {
		ok, err := HasStructMember(tt.name, tt.member)
		require.NoError(t, err)
		assert.Equal(t, tt.want, ok, "%s.%s", tt.name, tt.member)
	}
}

func TestMissingSymbols(t *testing.T) {
	missing, err := MissingSymbols("no_such_function", "kern_path", "module_load")
	require.NoError(t, err)
	assert.Equal(t, []string{"no_such_function"}, missing, "neither functions nor tracepoints are missing")
}
