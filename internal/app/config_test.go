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

package app

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/config"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInitConfigAndLogger(t *testing.T) {
	// the log file stays open, which fails the cleanup of t.TempDir on Windows
	logs, err := os.MkdirTemp("", "fibratus-logs")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(logs) })

	var tests = []struct {
		name    string
		content string
		loaded  bool
	}{
		{"file exists", "logging:\n  level: info\n", true},
		{"file does not exist", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "fibratus.yml")
			if tt.content != "" {
				require.NoError(t, os.WriteFile(file, []byte(tt.content), 0o600))
			}

			cfg := config.NewWithOpts(config.WithStats())
			cmd := &cobra.Command{}
			cfg.MustViperize(cmd)
			require.NoError(t, cmd.PersistentFlags().Set("config-file", file))
			require.NoError(t, cmd.PersistentFlags().Set("logging.path", logs))

			hook := logtest.NewGlobal()
			defer hook.Reset()
			require.NoError(t, InitConfigAndLogger(cfg))

			var messages []string
			for _, e := range hook.AllEntries() {
				messages = append(messages, e.Message)
			}
			if tt.loaded {
				assert.Equal(t, []string{"configuration read from " + file}, messages)
			} else {
				assert.Empty(t, messages)
			}
		})
	}
}
