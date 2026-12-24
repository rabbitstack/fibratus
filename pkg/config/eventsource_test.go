//go:build windows
// +build windows

/*
 * Copyright 2019-2020 by Nedim Sabic Sabic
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
	"fmt"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"

	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEventSourceConfig(t *testing.T) {
	c := NewWithOpts(WithRun())

	err := c.flags.Parse([]string{
		"--eventsource.enable-thread=false",
		"--eventsource.enable-registry=false",
		"--eventsource.enable-fileio=false",
		"--eventsource.enable-net=false",
		"--eventsource.enable-module=false",
		"--eventsource.blacklist.events=CloseFile,CloseHandle",
		"--eventsource.blacklist.images=System,svchost.exe",
	})
	require.NoError(t, err)
	require.NoError(t, c.viper.BindPFlags(c.flags))
	require.NoError(t, err)

	require.NoError(t, c.Init())

	assert.False(t, c.EventSource.EnableThreadEvents)
	assert.False(t, c.EventSource.EnableNetEvents)
	assert.False(t, c.EventSource.EnableRegistryEvents)
	assert.False(t, c.EventSource.EnableModuleEvents)
	assert.False(t, c.EventSource.EnableFileIOEvents)

	assert.False(t, c.EventSource.HasDropType(event.CreateProcess))
	assert.True(t, c.EventSource.HasDropType(event.CloseFile))

	assert.True(t, c.EventSource.HasDropProcess(&pstypes.PS{Name: "svchost.exe"}))
	assert.False(t, c.EventSource.HasDropProcess(&pstypes.PS{Name: "explorer.exe"}))

	c.EventSource.RemoveDropType(event.CloseFile)
	assert.False(t, c.EventSource.HasDropType(event.CloseFile))

	assert.Equal(t, 250*time.Millisecond, c.EventSource.FlushTimer)
	assert.False(t, c.EventSource.TrackMmaps)
}

func TestBoostWorkerPriority(t *testing.T) {
	var tests = []struct {
		name  string
		flags []string
		want  bool
	}{
		{"raised by default", nil, true},
		{"turned off", []string{"--eventsource.boost-worker-priority=false"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewWithOpts(WithRun())
			require.NoError(t, c.flags.Parse(tt.flags))
			require.NoError(t, c.viper.BindPFlags(c.flags))
			require.NoError(t, c.Init())
			assert.Equal(t, tt.want, c.EventSource.BoostWorkerPriority)
		})
	}
}

func TestBoolOptionsSchema(t *testing.T) {
	var tests = []struct {
		value any
		valid bool
	}{
		{true, true},
		{false, true},
		{"yes", false},
	}

	for _, option := range []string{"boost-worker-priority", "track-mmaps"} {
		for _, tt := range tests {
			t.Run(fmt.Sprintf("%s=%v", option, tt.value), func(t *testing.T) {
				m := map[string]any{"eventsource": map[string]any{option: tt.value}}
				valid, errs := validate(configSchema, m)
				assert.Equal(t, tt.valid, valid, errs)
			})
		}
	}
}

func TestFlushIntervalSchema(t *testing.T) {
	var tests = []struct {
		interval string
		valid    bool
	}{
		{"250ms", true},
		{"1s", true},
		{"250", false},
	}

	for _, tt := range tests {
		t.Run(tt.interval, func(t *testing.T) {
			m := map[string]any{"eventsource": map[string]any{"flush-interval": tt.interval}}
			valid, errs := validate(configSchema, m)
			assert.Equal(t, tt.valid, valid, errs)
		})
	}
}
