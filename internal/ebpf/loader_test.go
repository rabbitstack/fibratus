//go:build linux && !integration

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

package ebpf

import (
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

// Attaching only what is needed keeps the overhead of unused telemetry away
// from the monitored workload.
func TestTracepointsFollowEnabledTypes(t *testing.T) {
	l := &loader{}
	names := func(tps []tracepoint) []string {
		var out []string
		for _, tp := range tps {
			out = append(out, tp.name)
		}
		return out
	}

	lifecycle := map[event.Type]bool{event.Execve: true, event.Clone: true, event.Exit: true}
	syscalls := names(l.syscallTracepoints(lifecycle))
	assert.Contains(t, syscalls, "sys_enter_execve")
	assert.Contains(t, syscalls, "sys_exit_clone3")
	assert.NotContains(t, syscalls, "sys_enter_openat")
	assert.NotContains(t, syscalls, "sys_enter_connect")
	assert.NotContains(t, syscalls, "sys_enter_mmap")
	assert.Equal(t, []string{"sched_process_fork", "sched_process_exit"}, names(l.tracingPrograms(lifecycle)))

	assert.Contains(t, names(l.syscallTracepoints(map[event.Type]bool{event.Unlink: true})), "sys_enter_openat")
	assert.Contains(t, names(l.syscallTracepoints(map[event.Type]bool{event.Accept: true})), "sys_enter_connect")
	assert.Contains(t, names(l.syscallTracepoints(map[event.Type]bool{event.ProcessVMRead: true})), "sys_enter_mmap")
	assert.Contains(t, names(l.tracingPrograms(map[event.Type]bool{event.Prctl: true})), "sys_exit")
}

func TestIsAttachUnavailable(t *testing.T) {
	assert.False(t, isAttachUnavailable(nil))
	assert.False(t, isAttachUnavailable(errors.New("verifier rejected")))
	assert.True(t, isAttachUnavailable(unix.EPERM))
	assert.True(t, isAttachUnavailable(unix.ENOENT))
	assert.True(t, isAttachUnavailable(os.ErrPermission))
	assert.True(t, isAttachUnavailable(fmt.Errorf("attaching syscalls/sys_enter_fork: cannot create bpf perf link: %w", unix.EPERM)))
	assert.True(t, isAttachUnavailable(errors.New("cannot create bpf perf link: permission denied")))
}
