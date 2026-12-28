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

import (
	"github.com/rabbitstack/fibratus/pkg/event"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

type alertProcess struct {
	PID      uint32 `json:"pid"`
	TID      uint32 `json:"tid"`
	PPID     uint32 `json:"ppid"`
	Name     string `json:"name"`
	Exe      string `json:"exe"`
	Cmdline  string `json:"cmdline,omitempty"`
	Pname    string `json:"parent_name,omitempty"`
	Pcmdline string `json:"parent_cmdline,omitempty"`
	Cwd      string `json:"cwd,omitempty"`
	pstypes.Credentials
	Username      string             `json:"username"`
	PGID          uint32             `json:"pgid"`
	SessionID     uint32             `json:"session_id"`
	TTY           string             `json:"tty,omitempty"`
	LoginUID      *uint32            `json:"login_uid,omitempty"`
	LoginShellID  uint32             `json:"login_shell_id,omitempty"`
	ExeInode      pstypes.Inode      `json:"exe_inode,omitzero"`
	IsExeWritable bool               `json:"is_exe_writable"`
	IsExeMemfd    bool               `json:"is_exe_memfd"`
	Stdin         pstypes.StreamInfo `json:"stdin,omitzero"`
	Stdout        pstypes.StreamInfo `json:"stdout,omitzero"`
	Stderr        pstypes.StreamInfo `json:"stderr,omitzero"`
	Ancestors     []string           `json:"ancestors"`
}

func newAlertProcess(e *event.Event) *alertProcess {
	if e.PS == nil {
		return nil
	}
	proc := &alertProcess{
		PID:           e.PS.PID,
		TID:           e.Tid,
		PPID:          e.PS.Ppid,
		Name:          e.PS.Name,
		Exe:           e.PS.Exe,
		Cmdline:       e.PS.Cmdline,
		Cwd:           e.PS.Cwd,
		Credentials:   e.PS.Credentials,
		Username:      e.PS.Username,
		PGID:          e.PS.PGID,
		SessionID:     e.PS.SessionID,
		TTY:           e.PS.TTY,
		LoginShellID:  e.PS.LoginShellID,
		ExeInode:      e.PS.ExeInode,
		IsExeWritable: e.PS.IsExeWritable,
		IsExeMemfd:    e.PS.IsExeMemfd,
		Stdin:         e.PS.Stdin,
		Stdout:        e.PS.Stdout,
		Stderr:        e.PS.Stderr,
		Ancestors:     make([]string, 0),
	}
	if e.PS.LoginUID != pstypes.NoLoginUID {
		proc.LoginUID = &e.PS.LoginUID
	}
	proc.Ancestors = append(proc.Ancestors, e.PS.Ancestors()...)
	if e.PS.Parent != nil {
		proc.Pname = e.PS.Parent.Name
		proc.Pcmdline = e.PS.Parent.Cmdline
	}
	return proc
}

func alertCallstack(*event.Event) []string {
	return nil
}
