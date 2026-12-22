//go:build windows && integration

/*
 * Copyright 2021-2022 by Nedim Sabic Sabic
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

package etw

import (
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/sys/etw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStartTrace(t *testing.T) {
	cfg := &config.Config{
		EventSource: config.EventSourceConfig{
			EnableThreadEvents: true,
			EnableNetEvents:    true,
			EnableFileIOEvents: true,
			BufferSize:         1024,
			FlushTimer:         time.Millisecond * 2300,
		},
	}

	cfg.EventSource.Init()

	trace := NewKernelTrace(cfg)
	require.NoError(t, trace.Start())
	require.True(t, trace.IsStarted())
	defer trace.Stop()
	require.Error(t, trace.Start())
	require.True(t, trace.IsRunning())
}

func TestFlushTimer(t *testing.T) {
	var tests = []struct {
		name  string
		flush time.Duration
		want  time.Duration
		timer uint32
		ms    bool
	}{
		{"unset", 0, 100 * time.Millisecond, 100, true},
		{"below the floor", 20 * time.Millisecond, 100 * time.Millisecond, 100, true},
		{"default", 250 * time.Millisecond, 250 * time.Millisecond, 250, true},
		{"sub millisecond truncated", 250*time.Millisecond + 400*time.Microsecond, 250 * time.Millisecond, 250, true},
		{"one second", time.Second, time.Second, 1, false},
		{"fractional seconds", 2300 * time.Millisecond, 2300 * time.Millisecond, 2300, true},
		{"whole seconds", 5 * time.Second, 5 * time.Second, 5, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := config.EventSourceConfig{FlushTimer: tt.flush}
			assert.Equal(t, tt.want, FlushTimer(c))

			props := initEventTraceProps(c)
			assert.Equal(t, tt.timer, props.FlushTimer)
			assert.Equal(t, tt.ms, props.LogFileMode&etw.EventTraceUseMsFlushTimer != 0)
			assert.NotZero(t, props.LogFileMode&etw.ProcessTraceModeRealtime)
		})
	}
}
