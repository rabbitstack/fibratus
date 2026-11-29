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
	"github.com/rabbitstack/fibratus/pkg/eval"
	"testing"

	"github.com/google/uuid"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProgramInterpolatesFieldModifiers(t *testing.T) {
	prog, err := eval.NewProgram(uuid.New().String(), `evt.pid = 1023`, eval.WithModel(New()))
	require.NoError(t, err)

	evts := []*event.Event{{PID: 1023, Host: "kitty"}, {PID: 2048}}

	assert.Equal(t, "no modifiers", prog.InterpolateFields("no modifiers", evts))
	assert.Equal(t, "pid 1023 on kitty", prog.InterpolateFields("pid %evt.pid on %evt.host", evts))
	// the leading ordinal selects the event of the sequence stage
	assert.Equal(t, "1023 then 2048", prog.InterpolateFields("%1.evt.pid then %2.evt.pid", evts))
	// the ordinal beyond the number of events leaves the modifier as is
	assert.Equal(t, "%3.evt.pid", prog.InterpolateFields("%3.evt.pid", evts))
}

func TestProgramInterpolateFieldsIsOptional(t *testing.T) {
	evts := []*event.Event{{PID: 1023, Host: "kitty"}}
	s := "pid %evt.pid on %evt.host"

	// the evaluator is optional, the text is left as is
	var noEvaluator *eval.Program
	assert.Equal(t, s, noEvaluator.InterpolateFields(s, evts))
}

func TestAncestorFieldCarriesTheParsedArgument(t *testing.T) {
	// the fields collected from an expression carry the parsed argument
	prog, err := eval.NewProgram("ancestors", `ps.ancestor[1] = 'svchost.exe'`, eval.WithModel(New()))
	if err != nil {
		t.Skipf("ps.ancestor isn't available on this platform: %v", err)
	}
	require.Len(t, prog.GetFields(), 1)
	n, err := prog.GetFields()[0].IntArg()
	require.NoError(t, err)
	assert.Equal(t, 1, n)
}
