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
	"slices"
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
		"--eventsource.stack-enrichment=false",
		"--eventsource.blacklist.events=execve",
		"--eventsource.blacklist.images=systemd",
	}))
	require.NoError(t, c.viper.BindPFlags(c.flags))
	require.NoError(t, c.Init())

	require.False(t, c.EventSource.EnableFileIOEvents)
	require.False(t, c.EventSource.StackEnrichment)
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
  stack-enrichment: true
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

// Several sources can have the same field. It is only unavailable if all of them are
// disabled.
func TestEventSourceIsFieldEnabled(t *testing.T) {
	var (
		none   = &EventSourceConfig{}
		fileIO = &EventSourceConfig{EnableFileIOEvents: true}
		net    = &EventSourceConfig{EnableNetEvents: true}
		mem    = &EventSourceConfig{EnableMemEvents: true}
		dns    = &EventSourceConfig{EnableDNSEvents: true}
		stacks = &EventSourceConfig{StackEnrichment: true}
	)
	tests := []struct {
		fields []fields.Field
		// sources are the configurations with a single source that has the fields
		sources []*EventSourceConfig
	}{
		{[]fields.Field{fields.PsName, fields.PsSetuidUID, fields.PsCapsetEffective, fields.PsSeccompFlags, fields.PsKeyctlOperation,
			fields.ModuleName, fields.ModuleParams, fields.BPFCmd, fields.BPFProgName, fields.ThreadTID,
			fields.FilePath, fields.FilePathStem, fields.FileName, fields.FileExtension},
			[]*EventSourceConfig{none, fileIO, net, mem, dns, stacks}},
		{[]fields.Field{fields.FilePathTarget, fields.FileDirFD, fields.FileFDTarget, fields.FileFlags, fields.FileMode, fields.FileUID, fields.FileGID, fields.MountTarget},
			[]*EventSourceConfig{fileIO}},
		{[]fields.Field{fields.FileFD}, []*EventSourceConfig{fileIO, mem}},
		{[]fields.Field{fields.NetDIP, fields.NetDport, fields.NetSIP, fields.NetSport, fields.NetFamily},
			[]*EventSourceConfig{fileIO, net, dns}},
		{[]fields.Field{fields.NetFD}, []*EventSourceConfig{fileIO, net}},
		{[]fields.Field{fields.NetUnixPath}, []*EventSourceConfig{net}},
		{[]fields.Field{fields.MemBaseAddress, fields.MemProtectionOld, fields.MemMmapFD, fields.MemfdName}, []*EventSourceConfig{mem}},
		{[]fields.Field{fields.DNSName, fields.DNSRcode}, []*EventSourceConfig{dns}},
		{[]fields.Field{fields.ThreadCallstack, fields.ThreadCallstackSummary, fields.ThreadCallstackFinalUserModuleName}, []*EventSourceConfig{stacks}},
	}
	for _, tt := range tests {
		for _, f := range tt.fields {
			for _, c := range []*EventSourceConfig{none, fileIO, net, mem, dns, stacks} {
				require.Equal(t, slices.Contains(tt.sources, c), c.IsFieldEnabled(f), "%s with %+v", f, c)
			}
		}
	}
}
