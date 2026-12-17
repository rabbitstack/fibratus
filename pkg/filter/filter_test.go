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

package filter

import (
	"sync"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/event"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNew(t *testing.T) {
	tests := []struct {
		expr string
		err  string
	}{
		{`ps.name = 'cmd.exe'`, ""},
		{`length(ps.name) > 0`, ""},
		{`(ps.name = 'cmd.exe')`, ""},
		{`'cmd.exe'`, "expected at least one field or operator but zero found"},
		{`ps.name`, "ps.name is not a boolean field. Compare it with a value"},
		{`(ps.name)`, "ps.name is not a boolean field. Compare it with a value"},
		{`ps.name =`, "ps.name =\n╭─────────^\n|\n|\n╰─────────────────── expected field, bound field, string, number, bool, ip, function"},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			f, err := New(tt.expr)
			if tt.err != "" {
				require.EqualError(t, err, tt.err)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, f.Program())
			assert.NotEmpty(t, f.Program().GetFields())
		})
	}
}

func TestNewRejectsSequences(t *testing.T) {
	_, err := New(`sequence
|evt.name = 'CreateProcess'| by ps.exe
|evt.name = 'CreateFile'| by file.path
`)
	require.ErrorIs(t, err, ErrSequence)
}

func TestNewFromCLI(t *testing.T) {
	f, err := NewFromCLI(nil)
	require.NoError(t, err)
	assert.Nil(t, f)

	f, err = NewFromCLI([]string{"ps.name", "=", "'cmd.exe'"})
	require.NoError(t, err)
	require.NotNil(t, f)
	assert.True(t, f.Eval(&event.Event{PS: &pstypes.PS{Name: "cmd.exe"}}))

	_, err = NewFromCLI([]string{"ps.name", "="})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bad filter")
}

func TestEval(t *testing.T) {
	f, err := New(`ps.name = 'cmd.exe' or ps.name contains 'svc'`)
	require.NoError(t, err)

	tests := []struct {
		name    string
		evt     *event.Event
		matches bool
	}{
		{"first operand", &event.Event{PS: &pstypes.PS{Name: "cmd.exe"}}, true},
		{"second operand", &event.Event{PS: &pstypes.PS{Name: "svchost.exe"}}, true},
		{"no operand", &event.Event{PS: &pstypes.PS{Name: "explorer.exe"}}, false},
		{"no process", &event.Event{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.matches, f.Eval(tt.evt))
		})
	}
}

// TestEvalConcurrently checks the filter can be shared by goroutines.
func TestEvalConcurrently(t *testing.T) {
	f, err := New(`ps.name = 'cmd.exe'`)
	require.NoError(t, err)
	match := &event.Event{PS: &pstypes.PS{Name: "cmd.exe"}}
	miss := &event.Event{PS: &pstypes.PS{Name: "explorer.exe"}}

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 1000 {
				assert.True(t, f.Eval(match))
				assert.False(t, f.Eval(miss))
			}
		}()
	}
	wg.Wait()
}

func TestEvalEventHandler(t *testing.T) {
	f, err := New(`ps.name = 'cmd.exe'`)
	require.NoError(t, err)

	h := NewEvalEventHandler(f)
	assert.NoError(t, h.HandleEvent(&event.Event{PS: &pstypes.PS{Name: "cmd.exe"}}))
	assert.ErrorIs(t, h.HandleEvent(&event.Event{PS: &pstypes.PS{Name: "explorer.exe"}}), ErrEventFilteredOut)

	// the handler without the filter lets all events through
	assert.NoError(t, NewEvalEventHandler(nil).HandleEvent(&event.Event{}))
}

func BenchmarkEval(b *testing.B) {
	f, err := New(`ps.name = 'mimikatz.exe' or ps.name contains 'svc'`)
	require.NoError(b, err)
	evt := &event.Event{PS: &pstypes.PS{Name: "svchost.exe"}}

	b.ReportAllocs()
	for b.Loop() {
		f.Eval(evt)
	}
}
