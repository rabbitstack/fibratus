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

package event

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/rabbitstack/fibratus/pkg/callstack"
	capver "github.com/rabbitstack/fibratus/pkg/cap/version"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/util/hostname"
)

// SerializeEnvs indicates if environment variables are serialized with process state.
var SerializeEnvs bool

// MarshalJSON serializes the event to JSON. The payload has the same shape as
// on Windows: event header fields, typed parameters, tags and, when
// available, a summary of the process state. The callstack comes on top.
func (e *Event) MarshalJSON() []byte {
	if e == nil {
		return []byte{}
	}

	pars := make(map[string]any, len(e.Params))
	for _, par := range e.Params.WithoutNulls() {
		v := par.Value
		if par.info != nil && par.info.Format != nil {
			pars[par.Name()] = par.String()
			continue
		}
		switch par.Type() {
		case params.Int64:
			pars[par.Name()] = v.Int64()
		case params.Int32:
			pars[par.Name()] = v.Int32()
		case params.Uint64:
			pars[par.Name()] = v.Uint64()
		case params.Uint32, params.PID, params.TID:
			pars[par.Name()] = v.Uint32()
		case params.Uint16, params.Port:
			pars[par.Name()] = v.Uint16()
		case params.Bool:
			pars[par.Name()] = v.Bool()
		case params.Slice:
			pars[par.Name()] = v.StrSlice()
		default:
			pars[par.Name()] = par.String()
		}
	}

	tags := e.Tags
	if tags == nil {
		tags = Tags{} // encoded as an empty object instead of null
	}

	payload := struct {
		Num         uint64          `json:"num"`
		PID         uint32          `json:"pid"`
		Tid         uint32          `json:"tid"`
		CPU         uint16          `json:"cpu"`
		Name        string          `json:"name"`
		Category    string          `json:"category"`
		Description string          `json:"description"`
		Host        string          `json:"host"`
		Timestamp   string          `json:"timestamp"`
		Params      map[string]any  `json:"params"`
		Tags        Tags            `json:"tags"`
		PS          *processSummary `json:"ps,omitempty"`
		Callstack   []frameSummary  `json:"callstack,omitempty"`
	}{
		Num:         e.Num,
		PID:         e.PID,
		Tid:         e.Tid,
		CPU:         e.CPU,
		Name:        e.Name(),
		Category:    e.Category().String(),
		Description: e.Description(),
		Host:        hostname.Get(),
		Timestamp:   e.Time().Format(time.RFC3339Nano),
		Params:      pars,
		Tags:        tags,
		Callstack:   summarizeCallstack(e.Callstack),
	}
	if e.PS != nil {
		payload.PS = &processSummary{
			PID: e.PS.PID, Ppid: e.PS.Ppid, Name: e.PS.Name, Exe: e.PS.Exe,
			Cmdline: e.PS.Cmdline, Cwd: e.PS.Cwd, Credentials: e.PS.Credentials,
			PGID: e.PS.PGID, SessionID: e.PS.SessionID, TTY: e.PS.TTY, LoginShellID: e.PS.LoginShellID,
			ExeInode: e.PS.ExeInode, IsExeWritable: e.PS.IsExeWritable, IsExeMemfd: e.PS.IsExeMemfd,
			Stdin: e.PS.Stdin, Stdout: e.PS.Stdout, Stderr: e.PS.Stderr,
		}
		if e.PS.LoginUID != pstypes.NoLoginUID {
			payload.PS.LoginUID = &e.PS.LoginUID
		}
	}

	b, err := json.Marshal(payload)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// processSummary is the process state included in the JSON payload. What the process
// doesn't have, such as a terminal, and what is unknown is left out.
type processSummary struct {
	PID     uint32 `json:"pid"`
	Ppid    uint32 `json:"ppid"`
	Name    string `json:"name"`
	Exe     string `json:"exe"`
	Cmdline string `json:"cmdline"`
	Cwd     string `json:"cwd"`
	pstypes.Credentials
	PGID          uint32             `json:"pgid"`
	SessionID     uint32             `json:"sessionid"`
	TTY           string             `json:"tty,omitempty"`
	LoginUID      *uint32            `json:"loginuid,omitempty"`
	LoginShellID  uint32             `json:"loginshellid,omitempty"`
	ExeInode      pstypes.Inode      `json:"exe_inode,omitzero"`
	IsExeWritable bool               `json:"is_exe_writable"`
	IsExeMemfd    bool               `json:"is_exe_memfd"`
	Stdin         pstypes.StreamInfo `json:"stdin,omitzero"`
	Stdout        pstypes.StreamInfo `json:"stdout,omitzero"`
	Stderr        pstypes.StreamInfo `json:"stderr,omitzero"`
}

// frameSummary is a frame of the callstack in the JSON payload. A module or a symbol that is
// unknown is left out.
type frameSummary struct {
	Address    string `json:"address"`
	Module     string `json:"module,omitempty"`
	Symbol     string `json:"symbol,omitempty"`
	Offset     uint64 `json:"offset,omitempty"`
	Protection string `json:"protection,omitempty"`
	IsGuessed  bool   `json:"is_guessed,omitempty"`
}

// summarizeCallstack returns the frames beginning with the innermost one, like the alerts.
func summarizeCallstack(s callstack.Callstack) []frameSummary {
	known := func(name string) string {
		if name == callstack.Unknown {
			return ""
		}
		return name
	}
	frames := make([]frameSummary, 0, len(s))
	for _, f := range slices.Backward(s) {
		frames = append(frames, frameSummary{
			Address: f.Addr.String(), Module: known(f.Module), Symbol: known(f.Symbol), Offset: f.Offset,
			Protection: f.Protection, IsGuessed: f.Guessed,
		})
	}
	return frames
}

// UnmarshalRaw recovers an event from a capture buffer.
func (e *Event) UnmarshalRaw(_ []byte, _ capver.Version) error {
	return fmt.Errorf("event capture is not implemented on Linux")
}
