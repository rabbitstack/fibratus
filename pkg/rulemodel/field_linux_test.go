//go:build !integration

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

package rulemodel

import (
	"testing"

	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// the event names the field tests scope the rules to
const (
	fileScoped = `evt.name = 'openat'`
	fileEvt    = "openat"
	netEvt     = "connect"
)

// Only some of the programs collect the callstack.
func TestFieldWarningsForEventsWithoutCallstack(t *testing.T) {
	tests := map[string][]string{
		`evt.name = 'connect' and thread.callstack.is_unbacked`:             nil,
		`evt.name in ('openat', 'mmap') and thread.callstack.is_unbacked`:   nil,
		`evt.name = 'openat' and thread.callstack.summary startswith 'app'`: {"thread.callstack.summary"},
	}
	for expr, want := range tests {
		p, err := eval.NewProgram("t", expr, eval.WithModel(New()))
		require.NoError(t, err)
		assert.Equal(t, want, warnedFields(FieldWarnings(p, nil)), expr)
	}
}
