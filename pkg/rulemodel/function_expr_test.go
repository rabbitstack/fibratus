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

func TestFunctionsInExpressions(t *testing.T) {
	evt := treeTestEvent()
	var tests = []struct {
		expr     string
		expected bool
	}{
		{`lower(evt.host) = 'kitty'`, true},
		{`upper(evt.host) = 'KITTY'`, true},
		{`upper(evt.host) = 'kitty'`, false},
		{`length(evt.host) = 5`, true},
		{`length(evt.host) >= 6`, false},
		{`concat(evt.host, '-', evt.pid) = 'kitty-1023'`, true},
		{`substr(evt.host, 0, 2) = 'ki'`, true},
		{`regex(evt.host, 'k.*y')`, true},
		{`not regex(evt.host, 'k.*y')`, false},
		{`not regex(evt.host, 'x')`, true},
		{`regex(lower(evt.host), 'k.*y') and evt.pid = 1023`, true},
		{`indexof(evt.host, 'tt') = 2`, true},
		{`lower(upper(evt.host)) = 'kitty'`, true},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			p, err := eval.NewProgram("t", tt.expr, eval.WithModel(New()))
			require.NoError(t, err)
			got, _ := evalProgram(p, evt)
			assert.Equal(t, tt.expected, got)
		})
	}
}
