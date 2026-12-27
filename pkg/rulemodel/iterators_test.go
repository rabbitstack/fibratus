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

// collectionModel serves the mmaps collection on every platform, so the
// foreach function over an iterator of the model can be tested without
// the platform that has the pseudo field.
type collectionModel struct{ *Model }

func (m collectionModel) GetEvaluator(f fields.Field) (eval.Evaluator, error) {
	if f == fields.PsMmaps {
		return &eval.IteratorEvaluator[pstypes.Mmap]{Iter: mmapIterator, Attrs: newMmapAttrs()}, nil
	}
	return m.Model.GetEvaluator(f)
}

func matches(t *testing.T, expr string, evt *event.Event) bool {
	t.Helper()
	p, err := eval.NewProgram("t", expr, eval.WithModel(New()))
	require.NoError(t, err)
	require.Empty(t, FieldWarnings(p, nil))
	return p.GetPredicate().Eval(evt, eval.AcquireCtx())
}

func TestForeachOverTheAncestors(t *testing.T) {
	root := &pstypes.PS{PID: 4, Name: "System"}
	svc := &pstypes.PS{PID: 700, Name: "services.exe", Parent: root}
	child := &pstypes.PS{PID: 1000, Name: "cmd.exe", Parent: svc}
	evt := &event.Event{PS: child}
	assert.True(t, matches(t, `foreach(ps._ancestors, $proc, $proc.name = 'services.exe' and $proc.pid = 700)`, evt))
	assert.True(t, matches(t, `foreach(ps._ancestors, $proc, $proc.name = 'System')`, evt))
	assert.False(t, matches(t, `foreach(ps._ancestors, $proc, $proc.name = 'lsass.exe')`, evt))
	assert.False(t, matches(t, `foreach(ps._ancestors, $proc, $proc.name = 'cmd.exe')`, evt), "a process isn't its own ancestor")
	assert.False(t, matches(t, `foreach(ps._ancestors, $proc, $proc.name = 'System')`, &event.Event{}), "no process state")
}

func TestForeachOverTheMmapsOfTheProcess(t *testing.T) {
	p, err := eval.NewProgram("t", `foreach(ps._mmaps, $m, $m.size = 8192 and $m.path endswith 'libm.so')`,
		eval.WithModel(collectionModel{New()}))
	require.NoError(t, err)

	evt := func(mmaps ...pstypes.Mmap) *event.Event {
		return &event.Event{PS: &pstypes.PS{Mmaps: mmaps}}
	}
	match := func(e *event.Event) bool { return p.GetPredicate().Eval(e, eval.AcquireCtx()) }

	assert.True(t, match(evt(pstypes.Mmap{Size: 4096, File: "/lib/libc.so"}, pstypes.Mmap{Size: 8192, File: "/lib/libm.so"})))
	// both attributes have to hold for the same mapping
	assert.False(t, match(evt(pstypes.Mmap{Size: 8192, File: "/lib/libc.so"}, pstypes.Mmap{Size: 4096, File: "/lib/libm.so"})))
	assert.False(t, match(evt()))
	assert.False(t, match(&event.Event{}), "no process state")
}

func TestMmapIteratorReadsTheProcessState(t *testing.T) {
	ps := &pstypes.PS{Mmaps: []pstypes.Mmap{{File: "a"}, {File: "b"}}}
	ctx := eval.AcquireCtx()
	ctx.Evt = &event.Event{PS: ps}
	assert.Equal(t, 2, mmapIterator.Len(ctx))
	m, ok := mmapIterator.At(ctx, 1)
	require.True(t, ok)
	assert.Equal(t, "b", m.File)
}

func TestProcessAttributesOfTheCollection(t *testing.T) {
	attrs := newProcessAttrs()
	ps := &pstypes.PS{PID: 700, Name: "services.exe", Exe: "C:\\Windows\\services.exe", Cmdline: "services.exe", Cwd: "C:\\", Username: "SYSTEM"}
	ctx := eval.AcquireCtx()
	for seg, want := range map[fields.Segment]any{
		fields.PIDSegment:      uint32(700),
		fields.NameSegment:     "services.exe",
		fields.ExeSegment:      "C:\\Windows\\services.exe",
		fields.CmdlineSegment:  "services.exe",
		fields.CwdSegment:      "C:\\",
		fields.UsernameSegment: "SYSTEM",
	} {
		get, ok := attrs[seg]
		require.True(t, ok, seg)
		assert.Equal(t, want, get(ctx, ps), seg)
	}
}
