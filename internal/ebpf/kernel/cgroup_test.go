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

package kernel

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTopCgroup(t *testing.T) {
	const (
		root   = "24 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda1 rw"
		legacy = "30 24 0:26 / /sys/fs/cgroup/cpu rw,nosuid shared:9 - cgroup cgroup rw,cpu"
		own    = "31 24 0:27 / /sys/fs/cgroup rw,nosuid,nodev shared:10 - cgroup2 cgroup2 rw,nsdelegate"
		slice  = "32 24 0:27 /user.slice /mnt/user rw - cgroup2 none rw"
		nested = "33 24 0:27 /../sibling /mnt/sibling rw - cgroup2 none rw"
		host   = `34 24 0:27 /../../.. /host/sys\040fs/cgroup ro master:4 propagate_from:2 - cgroup2 cgroup2 rw`
		parent = "35 24 0:27 /.. /mnt/parent rw - cgroup2 none rw"
	)
	tests := map[string]struct {
		mounts []string
		want   string
	}{
		"only one":                 {[]string{root, legacy, own}, "/sys/fs/cgroup"},
		"parts of the hierarchy":   {[]string{slice, nested, own}, "/sys/fs/cgroup"},
		"container with host view": {[]string{own, parent, host, slice}, "/host/sys fs/cgroup"},
		"nothing but a part":       {[]string{nested, slice}, "/mnt/user"},
		"malformed":                {[]string{"", " - cgroup2 ", "1 2 3 - cgroup2 cgroup2 rw", "1 2 3  /mnt rw - cgroup2 cgroup2 rw", own}, "/sys/fs/cgroup"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			path, err := topCgroup(strings.NewReader(strings.Join(tt.mounts, "\n")))
			require.NoError(t, err)
			assert.Equal(t, tt.want, path)
		})
	}

	_, err := topCgroup(strings.NewReader(root + "\n" + legacy))
	require.ErrorContains(t, err, "not mounted")
	_, err = topCgroup(strings.NewReader(strings.Repeat("x", 1<<20)))
	require.ErrorContains(t, err, "reading mounts")
}

func FuzzTopCgroup(f *testing.F) {
	f.Add("31 24 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n34 24 0:27 /../.. /host/sys\\040fs/cgroup ro - cgroup2 none rw")
	f.Fuzz(func(t *testing.T, mounts string) {
		path, err := topCgroup(strings.NewReader(mounts))
		require.Equal(t, err == nil, path != "")
	})
}
