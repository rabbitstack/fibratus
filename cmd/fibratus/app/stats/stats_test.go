/*
 * Copyright 2019-2020 by Nedim Sabic Sabic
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

package stats

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRender(t *testing.T) {
	body := []byte(`{
		"cmdline": ["fibratus", "run"],
		"memstats": {"Alloc": 1},
		"zeta.count": 3,
		"alpha.name": "x",
		"process.lookup.failure.count": {"20": 2, "10": 1},
		"empty": {}
	}`)

	var buf bytes.Buffer
	require.NoError(t, render(&buf, body))
	out := buf.String()

	assert.NotContains(t, out, "cmdline")
	assert.NotContains(t, out, "memstats")
	assert.Contains(t, out, "ZETA\n  count  3")
	assert.Contains(t, out, "  lookup.failure.count\n    10  1\n    20  2")
	assert.Contains(t, out, "PROCESS")
	assert.Contains(t, out, "{}")
	assert.Less(t, bytes.Index(buf.Bytes(), []byte("ALPHA")), bytes.Index(buf.Bytes(), []byte("ZETA")))
}

func TestRenderInvalid(t *testing.T) {
	require.Error(t, render(&bytes.Buffer{}, []byte(`[1]`)))
}

func TestRenderGroups(t *testing.T) {
	body := []byte(`{
		"probe": {
			"callstack.flushes": 7,
			"callstack.flushes.events": {"CreateFile": 20, "LoadModule": 2}
		},
		"pe.skipped": 2,
		"n": "x"
	}`)
	var buf bytes.Buffer
	require.NoError(t, render(&buf, body))

	expected := "OTHER\n  n  x\n\n" +
		"PE\n  skipped  2\n\n" +
		"PROBE\n" +
		"  callstack.flushes  7\n" +
		"  callstack.flushes.events\n" +
		"    CreateFile  20\n" +
		"    LoadModule  2\n"
	assert.Equal(t, expected, buf.String())
}
