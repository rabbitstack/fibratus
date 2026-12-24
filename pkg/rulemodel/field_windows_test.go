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

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	fileScoped = `evt.name = 'CreateFile'`
	fileEvt    = "CreateFile"
	netEvt     = "Recv"
)

func TestFieldWarningsFileFieldsOfSectionViews(t *testing.T) {
	// the section view events are in the memory category, but they carry the mapped file
	for _, evt := range []string{"MapViewOfSection", "UnmapViewOfSection"} {
		t.Run(evt, func(t *testing.T) {
			p, err := eval.NewProgram("t", `evt.name = '`+evt+`' and file.path imatches '?:\\Windows\\*' and file.view.type = 'IMAGE'`, eval.WithModel(New()))
			require.NoError(t, err)
			assert.Empty(t, FieldWarnings(p, nil))
		})
	}

	// the file fields stay unavailable for the other memory events
	p, err := eval.NewProgram("t", `evt.name = 'VirtualAlloc' and file.path = 'x'`, eval.WithModel(New()))
	require.NoError(t, err)
	assert.Equal(t, []string{"file.path"}, warnedFields(FieldWarnings(p, nil)))
}

func TestFieldWarningsTargetProcess(t *testing.T) {
	for evt, want := range map[string][]string{
		"OpenProcess":      nil,
		"MapViewOfSection": nil,
		"LoadModule":       nil,
		"CreateProcess":    {"ps.target.name"},
		"CreateFile":       {"ps.target.name"},
	} {
		t.Run(evt, func(t *testing.T) {
			p, err := eval.NewProgram("t", `evt.name = '`+evt+`' and ps.target.name = 'lsass.exe'`, eval.WithModel(New()))
			require.NoError(t, err)
			assert.Equal(t, want, warnedFields(FieldWarnings(p, nil)))
		})
	}
}

func TestFieldWarningsMmaps(t *testing.T) {
	p, err := eval.NewProgram("t", `evt.name = 'MapViewOfSection' and foreach(ps._mmaps, $mmap, $mmap.protection = 'RWX')`, eval.WithModel(New()))
	require.NoError(t, err)

	// the mappings are empty unless they are tracked
	c := &config.EventSourceConfig{}
	assert.Equal(t, []string{"ps._mmaps"}, warnedFields(FieldWarnings(p, c.IsFieldEnabled)))
	c.TrackMmaps = true
	assert.Empty(t, FieldWarnings(p, c.IsFieldEnabled))
}
