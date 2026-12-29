//go:build linux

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

package rules

import (
	"testing"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadsCallstack(t *testing.T) {
	tests := []struct {
		name string
		rule policy.RuleDef
		want []event.Type
	}{
		{"no", policy.RuleDef{Condition: "evt.name = 'connect' and thread.tid = 1"}, nil},
		{"condition", policy.RuleDef{Condition: "evt.name in ('connect', 'mmap') and thread.callstack.final_user_module.name = 'unbacked'"},
			[]event.Type{event.Connect, event.Mmap}},
		{"iterator", policy.RuleDef{Condition: "evt.name = 'mmap' and foreach(thread._callstack, $frame, $frame.protection = 'RWX')"},
			[]event.Type{event.Mmap}},
		{"text of the alert", policy.RuleDef{Condition: "evt.name = 'connect'", Output: "called by %thread.callstack.summary"},
			[]event.Type{event.Connect}},
		{"step of a sequence", policy.RuleDef{Condition: "sequence maxspan 1m by ps.uuid |evt.name = 'mmap' and thread.callstack.is_unbacked| |evt.name = 'connect'|"},
			[]event.Type{event.Connect, event.Mmap}},
		{"former step of a sequence", policy.RuleDef{Condition: "sequence maxspan 1m |evt.name = 'mmap'| as e1 |evt.name = 'connect' and thread.tid = 1 and $e1.thread.callstack.summary = 'app'|"},
			[]event.Type{event.Connect, event.Mmap}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs := NewRuleSet(nil)
			tt.rule.ID, tt.rule.Name = "a", "a"
			require.NoError(t, rs.AddRule(&tt.rule, nil))
			require.NoError(t, rs.AddRule(&policy.RuleDef{ID: "b", Name: "b", Condition: "evt.name in ('connect', 'execve')"}, nil))
			var got []event.Type
			for _, typ := range event.AllTypes() {
				if rs.ReadsCallstack(typ) {
					got = append(got, typ)
				}
			}
			assert.ElementsMatch(t, tt.want, got)
		})
	}
}
