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

package ps

import (
	"fmt"
	"strings"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/pkg/event"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

// Mapper turns eBPF records into process state. It is stateless, except for the
// clock, and safe for concurrent use.
type Mapper struct {
	clock *ebpf.Clock
}

// NewMapper creates a mapper that converts kernel timestamps with the clock.
func NewMapper(clock *ebpf.Clock) *Mapper { return &Mapper{clock: clock} }

// Proc builds the process state from a record that carries the image of the
// process. That is the case when a process is created, executes a program or is
// visited by the task iterator. The parent is the current parent of the process
// and it is not linked. Nothing in the state aliases the record.
func (m *Mapper) Proc(r *ebpf.EventRecord) (*pstypes.PS, error) {
	if r.Header.Image == 0 {
		return nil, fmt.Errorf("record type %d of process %d carries no image", r.Header.Type, r.Header.PID)
	}

	proc := &pstypes.PS{
		PID:           r.Header.PID,
		Ppid:          r.Header.PPID,
		Name:          r.Task.Comm(),
		UID:           r.Task.UID,
		GID:           r.Task.GID,
		StartBootTime: r.Task.StartBootTime,
		StartTime:     m.clock.Time(r.Task.StartBootTime),
		Threads:       make(map[uint32]pstypes.Thread),
	}

	// the order is given by arena__store_image in the C source
	cur := event.NewCursor(r, r.Header.Image)
	proc.Exe = cur.Str()
	proc.Args = cur.Strs()
	proc.Cwd = cur.Str()
	proc.CapEffective = cur.U64()
	proc.SensorPID = cur.U32()
	proc.Envs = envs(cur.Strs())
	if err := cur.Err(); err != nil {
		return nil, fmt.Errorf("decoding image of process %d: %w", r.Header.PID, err)
	}

	proc.Cmdline = strings.Join(proc.Args, " ")
	if event.Type(r.Header.Type) == event.Execve {
		proc.ExecBootTime = r.Header.Timestamp
	}

	return proc, nil
}

// Thread builds the thread state from the record.
func (m *Mapper) Thread(r *ebpf.EventRecord) pstypes.Thread {
	return pstypes.Thread{Tid: r.Header.TID, Pid: r.Header.PID}
}

// envs indexes the environment variables by name. The first definition wins if
// a variable is defined more than once, just like getenv(3) does.
func envs(env []string) map[string]string {
	if len(env) == 0 {
		return nil
	}
	m := make(map[string]string, len(env))
	for _, e := range env {
		k, v, ok := strings.Cut(e, "=")
		if !ok || k == "" {
			continue
		}
		if _, dup := m[k]; !dup {
			m[k] = v
		}
	}
	return m
}
