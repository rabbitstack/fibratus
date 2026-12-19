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

package rules

import (
	"testing"

	semver "github.com/hashicorp/go-version"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEngineVersionFilter(t *testing.T) {
	var tests = []struct {
		engine   string
		min      string
		accepted bool
		err      bool
	}{
		{"3.0.0", "", true, false},
		{"3.0.0", "2.0.0", true, false},
		{"3.0.0", "3.0.0", true, false},
		{"3.0.0", "3.0.1", false, false},
		{"3.0.0", "4.0.0", false, false},
		// the release candidate runs the rules of its release
		{"3.1.0-rc.1", "3.1.0", true, false},
		{"3.1.0+build.5", "3.1.0", true, false},
		{"3.0.0", "not-a-version", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.engine+"/"+tt.min, func(t *testing.T) {
			filter := NewEngineVersionFilter(semver.Must(semver.NewVersion(tt.engine)))
			ok, err := filter(&policy.RuleDef{Name: "r", MinEngineVersion: tt.min})
			if tt.err {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.accepted, ok)
		})
	}
}

func TestEngineVersionFilterDevBuild(t *testing.T) {
	// the development builds run every rule
	ok, err := NewEngineVersionFilter(nil)(&policy.RuleDef{MinEngineVersion: "99.0.0"})
	require.NoError(t, err)
	assert.True(t, ok)
}
