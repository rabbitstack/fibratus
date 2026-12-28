//go:build linux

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

package params

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

func TestFormatFlags(t *testing.T) {
	tests := []struct {
		name   string
		format func(uint64) string
		value  uint64
		want   string
	}{
		{"none", RenameFlags.Format, 0, "0"},
		{"named zero", ProtectFlags.Format, 0, "PROT_NONE"},
		{"unnamed bits", RenameFlags.Format, unix.RENAME_EXCHANGE | 0x8, "RENAME_EXCHANGE|0x8"},
		{"only unnamed bits", RenameFlags.Format, 0x8, "0x8"},
		{"all bits", RenameFlags.Format, math.MaxUint64, "RENAME_NOREPLACE|RENAME_EXCHANGE|RENAME_WHITEOUT|0xfffffffffffffff8"},
		{"composite", MapFlags.Format, unix.MAP_SHARED_VALIDATE | unix.MAP_SYNC, "MAP_SHARED_VALIDATE|MAP_SYNC"},
		{"part of composite", MapFlags.Format, unix.MAP_SHARED, "MAP_SHARED"},

		{"read only", FormatOpenFlags, 0, "O_RDONLY"},
		{"access mode", FormatOpenFlags, unix.O_RDWR | unix.O_TRUNC, "O_RDWR|O_TRUNC"},
		{"sync implies dsync", FormatOpenFlags, unix.O_WRONLY | unix.O_SYNC, "O_WRONLY|O_SYNC"},
		{"dsync", FormatOpenFlags, unix.O_DSYNC, "O_RDONLY|O_DSYNC"},
		{"tmpfile implies directory", FormatOpenFlags, unix.O_TMPFILE | unix.O_RDWR, "O_RDWR|O_TMPFILE"},

		{"fork", formatCloneFlags, uint64(unix.SIGCHLD), "SIGCHLD"},
		{"no flags", formatCloneFlags, 0, "0"},
		{"time namespace", formatCloneFlags, unix.CLONE_NEWTIME | uint64(unix.SIGCHLD), "CLONE_NEWTIME|SIGCHLD"},
		{"real-time exit signal", formatCloneFlags, unix.CLONE_VM | 40, "CLONE_VM|40"},

		{"mode", FormatFileMode, 0o4755, "04755"},
		{"no permissions", FormatFileMode, 0, "0"},

		{"no capabilities", Capabilities.Format, 0, "0"},
		{"capabilities", Capabilities.Format, 1<<unix.CAP_CHOWN | 1<<unix.CAP_CHECKPOINT_RESTORE, "CAP_CHOWN|CAP_CHECKPOINT_RESTORE"},
		{"unnamed capability", Capabilities.Format, 1 << 63, "0x8000000000000000"},

		{"success", formatWaitStatus, 0, "0"},
		{"exit code", formatWaitStatus, 255 << 8, "255"},
		{"terminated by signal", formatWaitStatus, uint64(unix.SIGKILL), "SIGKILL"},
		{"core dumped", formatWaitStatus, uint64(unix.SIGSEGV) | 0x80, "SIGSEGV"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { assert.Equal(t, tt.want, tt.format(tt.value)) })
	}
}

// The kernel numbers these one after the other, so a gap is a name that is missing.
func TestNamesWithoutGaps(t *testing.T) {
	tests := []struct {
		names Enumeration
		first uint32
	}{
		{SeccompOperations, 0},
		{KeyctlOperations, 0},
		{BPFCommands, 0},
		{BPFProgTypes, 1},
		{BPFMapTypes, 1},
	}
	for _, tt := range tests {
		for i := range uint32(len(tt.names)) {
			assert.Contains(t, tt.names, tt.first+i)
		}
	}
	for i, capability := range Capabilities {
		assert.Equal(t, uint64(1)<<i, capability.Value, capability.Name)
	}
}
