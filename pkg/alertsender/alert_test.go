//go:build windows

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

package alertsender

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/util/hostname"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAlertString(t *testing.T) {
	var tests = []struct {
		alert      Alert
		verbose    bool
		wantString string
	}{
		{
			NewAlert("Credential discovery via VaultCmd.exe", "", nil, Normal),
			false,
			"Credential discovery via VaultCmd.exe",
		},
		{
			NewAlert("Credential discovery via VaultCmd.exe", "Suspicious vault enumeration via VaultCmd tool", nil, Normal),
			false,
			"Credential discovery via VaultCmd.exe\n\nSuspicious vault enumeration via VaultCmd tool",
		},
		{
			NewAlert("Credential discovery via VaultCmd.exe", "Suspicious vault enumeration via VaultCmd tool", nil, Normal),
			true,
			"Credential discovery via VaultCmd.exe\n\nSuspicious vault enumeration via VaultCmd tool\n\nSeverity: low\n\n",
		},
		{
			NewAlertWithEvents("Credential discovery via VaultCmd.exe", "Suspicious vault enumeration via VaultCmd tool", nil, Normal, []*event.Event{{
				Type: event.CreateProcess,
				Params: event.ParamsOf(
					event.NewParam(params.Cmdline, params.String, params.Str("C:\\Windows\\system32\\svchost-fake.exe -k RPCSS")),
					event.NewParam(params.ProcessName, params.String, params.Str("svchost-fake.exe")),
				),
				PID: 1023,
				PS: &pstypes.PS{
					Name:                "svchost.exe",
					Cmdline:             "C:\\Windows\\System32\\svchost.exe",
					Ppid:                345,
					Username:            "SYSTEM",
					Domain:              "NT AUTHORITY",
					SID:                 "S-1-5-18",
					TokenIntegrityLevel: "HIGH",
				},
			}}),
			true,
			"Credential discovery via VaultCmd.exe\n\nSuspicious vault enumeration via VaultCmd tool\n\nSeverity: low\n\nSystem event involved in this alert:\n\n\tEvent #1:\n\n\t\tNum: 0\n\t\tPid: 1023\n\t\tTid: 0\n\t\tName: CreateProcess\n\t\tCategory: process\n\t\tHost: " + hostname.Get() + "\n\t\tTimestamp: " + time.Unix(0, 0).String() + "\n\t\tParameters: cmdline➜ C:\\Windows\\system32\\svchost-fake.exe -k RPCSS, name➜ svchost-fake.exe\n    \n\t\tPid:  0\n\t\tPpid: 345\n\t\tName: svchost.exe\n\t\tCmdline: C:\\Windows\\System32\\svchost.exe\n\t\tExe: \n\t\tCwd: \n\t\tSID: S-1-5-18\n\t\tIntegrity level: HIGH\n\t\tUsername: SYSTEM\n\t\tDomain: NT AUTHORITY\n\t\tArgs: []\n\t\tSession ID: 0\n\t\tAncestors: \n\t\n",
		},
		{
			NewAlertWithEvents("Credential discovery via VaultCmd.exe", "", nil, Normal, []*event.Event{{
				Type: event.CreateProcess,
				Params: event.ParamsOf(
					event.NewParam(params.Cmdline, params.String, params.Str("C:\\Windows\\system32\\svchost-fake.exe -k RPCSS")),
					event.NewParam(params.ProcessName, params.String, params.Str("svchost-fake.exe")),
				),
				PID: 1023,
				PS: &pstypes.PS{
					Name:                "svchost.exe",
					Cmdline:             "C:\\Windows\\System32\\svchost.exe",
					Ppid:                345,
					Username:            "SYSTEM",
					Domain:              "NT AUTHORITY",
					SID:                 "S-1-5-18",
					TokenIntegrityLevel: "HIGH",
				},
			}}),
			true,
			"Credential discovery via VaultCmd.exe\n\nSeverity: low\n\nSystem event involved in this alert:\n\n\tEvent #1:\n\n\t\tNum: 0\n\t\tPid: 1023\n\t\tTid: 0\n\t\tName: CreateProcess\n\t\tCategory: process\n\t\tHost: " + hostname.Get() + "\n\t\tTimestamp: " + time.Unix(0, 0).String() + "\n\t\tParameters: cmdline➜ C:\\Windows\\system32\\svchost-fake.exe -k RPCSS, name➜ svchost-fake.exe\n    \n\t\tPid:  0\n\t\tPpid: 345\n\t\tName: svchost.exe\n\t\tCmdline: C:\\Windows\\System32\\svchost.exe\n\t\tExe: \n\t\tCwd: \n\t\tSID: S-1-5-18\n\t\tIntegrity level: HIGH\n\t\tUsername: SYSTEM\n\t\tDomain: NT AUTHORITY\n\t\tArgs: []\n\t\tSession ID: 0\n\t\tAncestors: \n\t\n",
		},
	}

	for _, tt := range tests {
		t.Run(tt.wantString, func(t *testing.T) {
			require.Equal(t, tt.wantString, tt.alert.String(tt.verbose))
		})
	}
}

func TestAlertJSON(t *testing.T) {
	alert := NewAlertWithEvents("Credential discovery via VaultCmd.exe", "Suspicious vault enumeration via VaultCmd tool", nil, Normal, []*event.Event{{
		Type: event.CreateProcess,
		Params: event.ParamsOf(
			event.NewParam(params.Cmdline, params.String, params.Str("C:\\Windows\\system32\\svchost-fake.exe -k RPCSS")),
			event.NewParam(params.ProcessName, params.String, params.Str("svchost-fake.exe")),
		),
		PID: 1023,
		PS: &pstypes.PS{
			Name:                "svchost.exe",
			Cmdline:             "C:\\Windows\\System32\\svchost.exe",
			Ppid:                345,
			Username:            "SYSTEM",
			Domain:              "NT AUTHORITY",
			SID:                 "S-1-5-18",
			TokenIntegrityLevel: "HIGH",
		},
	}})

	alert.ID = "64af2e2e-2309-4079-9c0f-985f1dd930f5"

	b, err := json.MarshalIndent(alert, "", "  ")
	require.NoError(t, err)

	expectedJSON := "{\n  \"id\": \"64af2e2e-2309-4079-9c0f-985f1dd930f5\",\n  \"title\": \"Credential discovery via VaultCmd.exe\",\n  \"severity\": \"low\",\n  \"text\": \"Suspicious vault enumeration via VaultCmd tool\",\n  \"description\": \"\",\n  \"events\": [\n    {\n      \"name\": \"CreateProcess\",\n      \"category\": \"process\",\n      \"timestamp\": \"" + time.Unix(0, 0).Format(time.RFC3339Nano) + "\",\n      \"params\": {\n        \"cmdline\": \"C:\\\\Windows\\\\system32\\\\svchost-fake.exe -k RPCSS\",\n        \"name\": \"svchost-fake.exe\"\n      },\n      \"proc\": {\n        \"pid\": 0,\n        \"tid\": 0,\n        \"ppid\": 345,\n        \"name\": \"svchost.exe\",\n        \"exe\": \"\",\n        \"cmdline\": \"C:\\\\Windows\\\\System32\\\\svchost.exe\",\n        \"sid\": \"S-1-5-18\",\n        \"username\": \"SYSTEM\",\n        \"domain\": \"NT AUTHORITY\",\n        \"session_id\": 0,\n        \"integrity_level\": \"HIGH\",\n        \"is_wow64\": false,\n        \"is_packaged\": false,\n        \"is_protected\": false,\n        \"ancestors\": []\n      }\n    }\n  ]\n}"

	require.Equal(t, expectedJSON, string(b))
}

// The senders render the alert on their own goroutines, while the state of the
// process is still being updated and its parent can exit.
func TestAlertConcurrentAccess(t *testing.T) {
	parent := &pstypes.PS{PID: 1, Name: "explorer.exe"}
	child := &pstypes.PS{PID: 2, Name: "cmd.exe", Exe: "cmd.exe", Parent: parent}
	alert := NewAlertWithEvents("title", "text", nil, Normal, []*event.Event{{Type: event.CreateFile, PS: child}})

	var wg sync.WaitGroup
	wg.Go(func() {
		for range 200 {
			_, err := json.Marshal(alert)
			assert.NoError(t, err)
			assert.NotEmpty(t, alert.String(true))
		}
	})
	wg.Go(func() {
		for i := range 200 {
			child.AddModule(pstypes.Module{Name: `C:\` + strings.Repeat("d", i) + `\cmd.exe`, BaseAddress: va.Address(i + 1)})
			child.Merge(&pstypes.PS{TokenIntegrityLevel: "HIGH"})
			child.SetParent(nil)
			child.SetParent(parent)
		}
	})
	wg.Wait()
}

func TestNewAlertWithOps(t *testing.T) {
	evts := []*event.Event{{}}

	t.Run("mandatory only", func(t *testing.T) {
		a := NewAlertWithOps("title", "text", "id")
		require.Equal(t, Alert{ID: "id", Title: "title", Text: "text"}, a)
	})

	t.Run("all options", func(t *testing.T) {
		a := NewAlertWithOps("title", "text", "id",
			WithSeverity(High),
			WithTags([]string{"a", "b"}),
			WithLabels(map[string]string{"k": "v"}),
			WithDescription("desc"),
			WithEvents(evts),
		)
		require.Equal(t, Alert{
			ID:          "id",
			Title:       "title",
			Text:        "text",
			Severity:    High,
			Tags:        []string{"a", "b"},
			Labels:      map[string]string{"k": "v"},
			Description: "desc",
			Events:      evts,
		}, a)
	})
}
