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
	"context"
	"errors"
	"expvar"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExitOnFatal(t *testing.T) {
	tests := []struct {
		name     string
		shutdown func() error
	}{
		{"graceful", func() error { return nil }},
		{"shutdown error", func() error { return errors.New("probe close failed") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var shutdowns atomic.Int32
			codes := make(chan int, 2)
			fn := exitOnFatal(func() error { shutdowns.Add(1); return tt.shutdown() }, func(code int) { codes <- code })

			fn(health.Pipeline, "no heartbeat")
			fn(health.KernelTrace, "restart budget exhausted") // a second verdict must not exit twice

			select {
			case code := <-codes:
				assert.Equal(t, fatalExitCode, code)
			case <-time.After(3 * time.Second):
				t.Fatal("no exit")
			}
			select {
			case <-codes:
				t.Fatal("exited twice")
			case <-time.After(50 * time.Millisecond):
			}
			require.Equal(t, int32(1), shutdowns.Load())
		})
	}
}

func TestExitOnFatalReturnsAtOnce(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	fn := exitOnFatal(func() error { <-block; return nil }, func(int) {})

	returned := make(chan struct{})
	go func() { fn(health.Pipeline, "wedged"); close(returned) }()
	select {
	case <-returned:
	case <-time.After(time.Second):
		t.Fatal("the handler blocked the supervisor on the shutdown")
	}
}

func TestHealthLifecycle(t *testing.T) {
	var shutdowns atomic.Int32
	a := &App{supervisor: newSupervisor(func() error { shutdowns.Add(1); return nil })}
	a.startSupervisor(context.Background())

	v := expvar.Get("health")
	require.NotNil(t, v, "the reports are published under the health variable")
	assert.JSONEq(t, "[]", v.String())

	a.stopSupervisor()
	a.stopSupervisor() // Shutdown may run after a fatal exit already stopped it
	assert.Zero(t, shutdowns.Load())
}

func TestUnsupervisedApp(t *testing.T) {
	a := &App{}
	a.startSupervisor(context.Background())
	a.stopSupervisor()
	assert.Empty(t, a.close(), "an app without a supervisor tears down cleanly")
}
