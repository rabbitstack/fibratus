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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/event"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/require"
)

func TestEventSourceConfig(t *testing.T) {
	c := NewWithOpts(WithRun())
	require.NoError(t, c.flags.Parse([]string{
		"--eventsource.enable-fileio=false",
		"--eventsource.blacklist.events=execve",
		"--eventsource.blacklist.images=systemd",
	}))
	require.NoError(t, c.viper.BindPFlags(c.flags))
	require.NoError(t, c.Init())

	require.False(t, c.EventSource.EnableFileIOEvents)
	require.True(t, c.EventSource.HasDropType(event.Execve))
	require.True(t, c.EventSource.HasDropProcess(&pstypes.PS{Name: "systemd"}))
}

func TestValidateEventSource(t *testing.T) {
	var events strings.Builder
	for _, info := range event.GetTypesInfo() {
		events.WriteString("\n      - " + info.Name)
	}
	file := filepath.Join(t.TempDir(), "fibratus.yml")
	require.NoError(t, os.WriteFile(file, []byte(`eventsource:
  enable-fileio: true
  enable-net: true
  enable-mem: true
  enable-dns: true
  blacklist:
    images:
      - systemd
    events:`+events.String()), 0o600))

	c := NewWithOpts(WithRun())
	require.NoError(t, c.flags.Parse([]string{"--config-file=" + file}))
	require.NoError(t, c.viper.BindPFlags(c.flags))
	require.NoError(t, c.TryLoadFile(c.GetConfigFile()))
	require.NoError(t, c.Init())
	require.NoError(t, c.Validate())
}

func TestEventSourceIsFieldEnabled(t *testing.T) {
	flds := []fields.Field{fields.NetDport, fields.DNSName, fields.FilePath, fields.MountTarget, fields.MemBaseAddress, fields.MemfdName}
	c := &EventSourceConfig{EnableNetEvents: true, EnableFileIOEvents: true, EnableMemEvents: true, EnableDNSEvents: true}
	for _, f := range flds {
		require.True(t, c.IsFieldEnabled(f), f)
	}
	c = &EventSourceConfig{}
	for _, f := range flds {
		require.False(t, c.IsFieldEnabled(f), f)
	}
	require.True(t, c.IsFieldEnabled(fields.PsName))

	c = &EventSourceConfig{EnableDNSEvents: true}
	require.True(t, c.IsFieldEnabled(fields.NetDIP), "the address of the DNS server")
}
