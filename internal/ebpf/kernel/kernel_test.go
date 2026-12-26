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

func TestParseVersion(t *testing.T) {
	tests := []struct {
		release string
		want    Version
	}{
		{"6.8.0-49-generic", Version{6, 8, 0}},
		{"5.14.0-503.11.1.el9_5.x86_64", Version{5, 14, 0}},
		{"6.18.58.1-microsoft-standard-WSL2", Version{6, 18, 58}},
		{"6.1.115-126.197.amzn2023.x86_64", Version{6, 1, 115}},
		{"6.12-amd64", Version{6, 12, 0}},
		{"7.0.0-rc3+", Version{7, 0, 0}},
	}
	for _, tt := range tests {
		t.Run(tt.release, func(t *testing.T) {
			v, err := ParseVersion(tt.release)
			require.NoError(t, err)
			assert.Equal(t, tt.want, v)
		})
	}

	for _, release := range []string{"", "generic", "6..1", ".5"} {
		t.Run("malformed "+release, func(t *testing.T) {
			_, err := ParseVersion(release)
			require.Error(t, err)
		})
	}
}

func TestVersionCompare(t *testing.T) {
	assert.Zero(t, Version{5, 18, 0}.Compare(Version{5, 18, 0}))
	assert.Negative(t, Version{5, 17, 9}.Compare(Version{5, 18, 0}))
	assert.Negative(t, Version{5, 18, 0}.Compare(Version{5, 18, 1}))
	assert.Positive(t, Version{6, 0, 0}.Compare(Version{5, 18, 0}))
}

func TestParseDistro(t *testing.T) {
	rocky := parseDistro(strings.NewReader(`NAME="Rocky Linux"
# a comment

VERSION="9.5 (Blue Onyx)"
ID="rocky"
ID_LIKE="rhel centos fedora"
VERSION_ID="9.5"
PRETTY_NAME="Rocky Linux 9.5 (Blue Onyx)"
`))
	assert.Equal(t, Distro{
		ID:        "rocky",
		Like:      []string{"rhel", "centos", "fedora"},
		VersionID: "9.5",
		Name:      "Rocky Linux 9.5 (Blue Onyx)",
	}, rocky)
	assert.True(t, rocky.Is("rocky"))
	assert.True(t, rocky.Is("rhel"))
	assert.False(t, rocky.Is("debian"))

	arch := parseDistro(strings.NewReader("ID=arch\nPRETTY_NAME='Arch Linux'\n"))
	assert.Equal(t, Distro{ID: "arch", Name: "Arch Linux"}, arch)
}

func TestHost(t *testing.T) {
	k := Host()
	require.Positive(t, k.Version.Major)
	assert.True(t, strings.HasPrefix(k.String(), k.Release))
}
