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

package ebpf

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSelectors(t *testing.T) {
	m := &Manager{Probes: []*Probe{
		{ProbeIdentificationPair: pair("", "up"), running: true},
		{ProbeIdentificationPair: pair("other", "up"), running: true},
		{ProbeIdentificationPair: pair("", "down"), lastErr: ErrExcluded},
	}}
	up, other, down := one("", "up"), one("other", "up"), one("", "down")
	all := func(s ...ProbesSelector) ProbesSelector { return &AllOf{Selectors: s} }
	any := func(s ...ProbesSelector) ProbesSelector { return &OneOf{Selectors: s} }
	best := func(s ...ProbesSelector) ProbesSelector { return &BestEffort{Selectors: s} }

	tests := map[string]struct {
		selector ProbesSelector
		ok       bool
	}{
		"running probe":            {up, true},
		"stopped probe":            {down, false},
		"unknown probe":            {one("missing", "up"), false},
		"all running":              {all(up, other), true},
		"all with a stopped one":   {all(up, down), false},
		"one running":              {any(down, other), true},
		"none running":             {any(down, down), false},
		"best effort":              {best(down), true},
		"optional part is stopped": {all(up, best(down)), true},
		"required part is stopped": {best(up, all(down)), true},
		"nested failure":           {all(up, any(down)), false},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			err := tt.selector.validate(m)
			if tt.ok {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}

	require.ErrorIs(t, all(up, any(down)).validate(m), ErrExcluded)
	assert.Equal(t,
		[]ProbeIdentificationPair{pair("", "up"), pair("", "down"), pair("other", "up")},
		all(up, any(down), best(other)).Pairs())
}

func TestProbeIdentificationPairString(t *testing.T) {
	assert.Equal(t, "sys_openat", pair("", "sys_openat").String())
	assert.Equal(t, "sys_kill[tkill]", pair("tkill", "sys_kill").String())
}
