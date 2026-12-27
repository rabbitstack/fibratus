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

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestForeachOverTheModulesOfTheProcess(t *testing.T) {
	evt := &event.Event{PS: &pstypes.PS{Modules: []pstypes.Module{
		{Name: `C:\Windows\System32\kernel32.dll`, Size: 0x1000},
		{Name: `C:\Windows\System32\user32.dll`, Size: 0x2000},
	}}}
	assert.True(t, matches(t, `foreach(ps._modules, $mod, $mod.path imatches '?:\\Windows\\System32\\us?r32.dll' and $mod.name = 'user32.dll')`, evt))
	assert.False(t, matches(t, `foreach(ps._modules, $mod, $mod.name = 'ntdll.dll')`, evt))
	assert.False(t, matches(t, `foreach(ps._modules, $mod, $mod.name = 'ntdll.dll')`, &event.Event{}))

	ev, err := GetEvaluator(fields.PsModuleNames)
	require.NoError(t, err)
	ctx := eval.AcquireCtx()
	defer ctx.Release()
	ctx.Evt = evt
	assert.Equal(t, []string{`C:\Windows\System32\kernel32.dll`, `C:\Windows\System32\user32.dll`}, ev.Eval(ctx))
}

func TestThreadIteratorIsSortedByTheIdentifier(t *testing.T) {
	ctx := eval.AcquireCtx()
	ctx.Evt = &event.Event{PS: &pstypes.PS{Threads: map[uint32]pstypes.Thread{9: {Tid: 9}, 3: {Tid: 3}, 7: {Tid: 7}}}}
	var tids []uint32
	for th, ok := threadIterator.Front(ctx); ok; th, ok = threadIterator.Next(ctx) {
		tids = append(tids, th.Tid)
	}
	assert.Equal(t, []uint32{3, 7, 9}, tids)
}
