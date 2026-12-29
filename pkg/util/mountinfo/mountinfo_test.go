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

package mountinfo

import (
	"bufio"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParse(t *testing.T) {
	table := strings.Join([]string{
		"24 1 254:1 / / rw,relatime shared:1 master:2 - ext4 /dev/vda1 rw,errors=remount-ro",
		`34 24 0:27 /../.. /host/a\040b\011c\012d\134e ro - tmpfs  rw`,
		`35 24 0:28 / /merged rw - overlay overlay rw,lowerdir=/a\054b:/c\134:d,upperdir=/up`,
		"",
		" - cgroup2 ",
		"1 2 3 - ext4 none rw",
		"1 2 3  /mnt rw - ext4 none rw",
		"36 24 0:29 / /cut rw - ext4",
	}, "\n")

	mounts, err := Parse(strings.NewReader(table))
	require.NoError(t, err)
	assert.Equal(t, []Mount{
		{Root: "/", Point: "/", Type: "ext4", Options: []string{"rw", "errors=remount-ro"}},
		{Root: "/../..", Point: "/host/a b\tc\nd\\e", Type: "tmpfs", Options: []string{"rw"}},
		{Root: "/", Point: "/merged", Type: "overlay", Options: []string{"rw", `lowerdir=/a,b:/c\:d`, "upperdir=/up"}},
	}, mounts)

	_, err = Parse(strings.NewReader(strings.Repeat("x", bufio.MaxScanTokenSize+1)))
	require.ErrorContains(t, err, "reading mounts")
}

func FuzzParse(f *testing.F) {
	f.Add("31 24 0:27 / /sys/fs/cgroup rw - cgroup2 cgroup2 rw\n34 24 0:27 /../.. /host/sys\\040fs/cgroup ro - cgroup2 none rw")
	f.Fuzz(func(t *testing.T, table string) {
		mounts, err := Parse(strings.NewReader(table))
		if err == nil {
			assert.LessOrEqual(t, len(mounts), strings.Count(table, "\n")+1)
		}
		for _, m := range mounts {
			assert.NotEmpty(t, m.Root)
			assert.NotEmpty(t, m.Point)
		}
	})
}
