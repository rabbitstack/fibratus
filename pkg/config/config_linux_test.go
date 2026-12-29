//go:build linux

/*
 * Copyright 2026 by Mostafa Moradian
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

package config

import (
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaults(t *testing.T) {
	// No config file on the box, which is the state a fresh install starts in.
	c := NewWithOpts(WithRun())
	cmd := &cobra.Command{}
	c.MustViperize(cmd)
	require.NoError(t, c.Init())

	// The API stays off the network unless asked, so a default install exposes
	// nothing beyond what socket permissions allow.
	assert.Equal(t, "unix:///var/run/fibratus.sock", c.API.Transport)

	assert.True(t, c.EventSource.StackEnrichment)

	assert.Equal(t, filepath.Join("/etc", "fibratus", "fibratus.yml"), configFilePath)
	assert.Equal(t, []string{filepath.Join("/etc", "fibratus", "rules", "*")}, rulesPaths)
	assert.Equal(t, []string{filepath.Join("/etc", "fibratus", "rules", "macros", "*")}, macrosPaths)
}
