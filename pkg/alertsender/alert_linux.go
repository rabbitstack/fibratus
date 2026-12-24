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

package alertsender

import "github.com/rabbitstack/fibratus/pkg/event"

type alertProcess struct {
	PID       uint32   `json:"pid"`
	TID       uint32   `json:"tid"`
	PPID      uint32   `json:"ppid"`
	Name      string   `json:"name"`
	Exe       string   `json:"exe"`
	Cmdline   string   `json:"cmdline,omitempty"`
	Pname     string   `json:"parent_name,omitempty"`
	Pcmdline  string   `json:"parent_cmdline,omitempty"`
	Cwd       string   `json:"cwd,omitempty"`
	UID       uint32   `json:"uid"`
	GID       uint32   `json:"gid"`
	Username  string   `json:"username"`
	Ancestors []string `json:"ancestors"`
}

func newAlertProcess(e *event.Event) *alertProcess {
	if e.PS == nil {
		return nil
	}
	e.PS.RLock()
	parent := e.PS.Parent
	proc := &alertProcess{
		PID:       e.PS.PID,
		TID:       e.Tid,
		PPID:      e.PS.Ppid,
		Name:      e.PS.Name,
		Exe:       e.PS.Exe,
		Cmdline:   e.PS.Cmdline,
		Cwd:       e.PS.Cwd,
		UID:       e.PS.UID,
		GID:       e.PS.GID,
		Username:  e.PS.Username,
		Ancestors: make([]string, 0),
	}
	e.PS.RUnlock()
	proc.Ancestors = append(proc.Ancestors, e.PS.Ancestors()...)
	if parent != nil {
		proc.Pname = parent.Name
		proc.Pcmdline = parent.Cmdline
	}
	return proc
}

func alertCallstack(*event.Event) []string {
	return nil
}
