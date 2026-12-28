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
	"time"

	capver "github.com/rabbitstack/fibratus/pkg/cap/version"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/util/hostname"
)

// SerializeEnvs indicates if environment variables are serialized with process state.
var SerializeEnvs bool

// MarshalJSON serializes the event to JSON. The payload has the same shape as
// on Windows: event header fields, typed parameters, tags and, when
// available, a summary of the process state.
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
	}
	if e.PS != nil {
		payload.PS = &processSummary{
			PID: e.PS.PID, Ppid: e.PS.Ppid, Name: e.PS.Name, Exe: e.PS.Exe,
			Cmdline: e.PS.Cmdline, Cwd: e.PS.Cwd, UID: e.PS.Credentials.RealUID, GID: e.PS.Credentials.RealGID,
		}
	}

	b, err := json.Marshal(payload)
	if err != nil {
		return []byte("{}")
	}
	return b
}

// processSummary is the process state included in the JSON payload.
type processSummary struct {
	PID     uint32 `json:"pid"`
	Ppid    uint32 `json:"ppid"`
	Name    string `json:"name"`
	Exe     string `json:"exe"`
	Cmdline string `json:"cmdline"`
	Cwd     string `json:"cwd"`
	UID     uint32 `json:"uid"`
	GID     uint32 `json:"gid"`
}

// UnmarshalRaw recovers an event from a capture buffer.
func (e *Event) UnmarshalRaw(_ []byte, _ capver.Version) error {
	return fmt.Errorf("event capture is not implemented on Linux")
}
