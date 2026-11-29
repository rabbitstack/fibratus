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
	"strings"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/stretchr/testify/require"
)

type evTypes struct {
	a, b, c    event.Type
	an, bn, cn string
}

// newTypes returns three event types together with their names.
func newTypes(t *testing.T) evTypes {
	t.Helper()
	all := event.AllTypes()
	require.True(t, len(all) >= 3, "need at least three event types")
	ts := evTypes{a: all[0], b: all[1], c: all[2]}
	ts.an, ts.bn, ts.cn = ts.a.String(), ts.b.String(), ts.c.String()
	for _, name := range []string{ts.an, ts.bn, ts.cn} {
		require.NotEqual(t, name, strings.ToUpper(name), "event name has no lowercase letters: "+name)
	}
	return ts
}
