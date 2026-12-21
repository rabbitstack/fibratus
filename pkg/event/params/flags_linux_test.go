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
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestFormatFlags(t *testing.T) {
	tests := []struct {
		name   string
		format func(uint64) string
		value  uint64
		want   string
	}{
		{"none", UnlinkFlags.Format, 0, "0"},
		{"named zero", ProtectFlags.Format, 0, "PROT_NONE"},
		{"unnamed bits", UnlinkFlags.Format, unix.AT_REMOVEDIR | 0x1, "AT_REMOVEDIR|0x1"},
		{"only unnamed bits", UnlinkFlags.Format, 0x1, "0x1"},
		{"all bits", RenameFlags.Format, math.MaxUint64, "RENAME_NOREPLACE|RENAME_EXCHANGE|RENAME_WHITEOUT|0xfffffffffffffff8"},
		{"composite", MapFlags.Format, unix.MAP_SHARED_VALIDATE | unix.MAP_SYNC, "MAP_SHARED_VALIDATE|MAP_SYNC"},
		{"part of composite", MapFlags.Format, unix.MAP_SHARED, "MAP_SHARED"},

		{"read only", formatOpenFlags, 0, "O_RDONLY"},
		{"access mode", formatOpenFlags, unix.O_RDWR | unix.O_TRUNC, "O_RDWR|O_TRUNC"},
		{"sync implies dsync", formatOpenFlags, unix.O_WRONLY | unix.O_SYNC, "O_WRONLY|O_SYNC"},
		{"dsync", formatOpenFlags, unix.O_DSYNC, "O_RDONLY|O_DSYNC"},
		{"tmpfile implies directory", formatOpenFlags, unix.O_TMPFILE | unix.O_RDWR, "O_RDWR|O_TMPFILE"},

		{"fork", formatCloneFlags, uint64(unix.SIGCHLD), "SIGCHLD"},
		{"no flags", formatCloneFlags, 0, "0"},
		{"time namespace", formatCloneFlags, unix.CLONE_NEWTIME | uint64(unix.SIGCHLD), "CLONE_NEWTIME|SIGCHLD"},
		{"real-time exit signal", formatCloneFlags, unix.CLONE_VM | 40, "CLONE_VM|40"},

		{"mode", formatFileMode, 0o4755, "04755"},
		{"no mode", formatFileMode, 0, "0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { assert.Equal(t, tt.want, tt.format(tt.value)) })
	}
}

func TestCommonParamPositions(t *testing.T) {
	want := map[int]string{
		ProcessIDIndex: ProcessID, ThreadIDIndex: ThreadID, ProcessParentIDIndex: ProcessParentID, ProcessNameIndex: ProcessName,
		UIDIndex: UID, GIDIndex: GID, EUIDIndex: EUID, EGIDIndex: EGID,
		SyscallIDIndex: SyscallID, RetvalIndex: Retval, StartBootTimeIndex: StartBootTime, TruncatedIndex: Truncated,
	}
	require.Len(t, want, CommonLen)
	require.Len(t, SyscallCommonDescriptor, CommonLen)
	for i, name := range want {
		assert.Equal(t, name, SyscallCommonDescriptor[i].Name)
	}
}
