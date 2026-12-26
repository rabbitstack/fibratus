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
	"testing"

	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMarshalJSON(t *testing.T) {
	event := &Event{PID: 42, Tid: 43, Type: Execve}
	var decoded map[string]interface{}
	require.NoError(t, json.Unmarshal(event.MarshalJSON(), &decoded))
	assert.Equal(t, float64(42), decoded["pid"])
	assert.Equal(t, float64(43), decoded["tid"])
	assert.Equal(t, "execve", decoded["name"])
}

func TestMarshalJSONParamsAndState(t *testing.T) {
	evt := parse(t, openatRecord())
	evt.Tags = Tags{"env": "staging"}
	evt.PS = &pstypes.PS{PID: 4242, Name: "bash", Exe: "/bin/bash", Cmdline: "bash -l"}

	var decoded struct {
		Params map[string]any    `json:"params"`
		Tags   map[string]string `json:"tags"`
		PS     map[string]any    `json:"ps"`
		TS     string            `json:"timestamp"`
	}
	require.NoError(t, json.Unmarshal(evt.MarshalJSON(), &decoded))
	assert.Equal(t, "/etc/passwd", decoded.Params["file_path"])
	assert.Equal(t, "O_WRONLY|O_CREAT", decoded.Params["file_flags"])
	assert.Equal(t, "0644", decoded.Params["file_mode"])
	assert.Equal(t, "AT_FDCWD", decoded.Params["dirfd"])
	assert.Equal(t, float64(4242), decoded.Params["pid"])
	assert.Equal(t, map[string]string{"env": "staging"}, decoded.Tags)
	assert.Equal(t, "bash -l", decoded.PS["cmdline"])
	assert.NotEmpty(t, decoded.TS)

	require.NoError(t, json.Unmarshal(parse(t, dnsRecord()).MarshalJSON(), &decoded))
	assert.Equal(t, []any{"www.example.org", "1.2.3.4"}, decoded.Params["answers"])
	assert.Equal(t, "NOERROR", decoded.Params["rcode"])

	var nilEvent *Event
	assert.Empty(t, nilEvent.MarshalJSON())
}
