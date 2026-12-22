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

package pipeline

import (
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStage(t *testing.T) {
	var (
		s      stage
		closed atomic.Bool
	)
	e1, e2, e3 := &event.Event{}, &event.Event{}, &event.Event{}
	require.True(t, s.add(e1, 1, 10, &closed))
	require.True(t, s.add(e2, 2, 20, &closed))

	spare := make([]staged, 0, 4)
	got := s.swap(spare)
	assert.Equal(t, []staged{{e1, 1, 10}, {e2, 2, 20}}, got)

	require.True(t, s.add(e3, 3, 30, &closed))
	got = s.swap(nil)
	assert.Equal(t, []staged{{e3, 3, 30}}, got)
	assert.Same(t, &spare[:1][0], &got[0], "the spare was not reused")

	closed.Store(true)
	assert.False(t, s.add(e1, 4, 40, &closed))
	assert.Empty(t, s.swap(nil), "a closed stage kept an event")
}

func TestCollectDropsOversizedSpares(t *testing.T) {
	tests := []struct {
		n    int
		kept bool
	}{
		{n: 100, kept: true},
		{n: maxSpare + 1, kept: false},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("events=%d", tt.n), func(t *testing.T) {
			c := &collector{t: t}
			p := newTestPipeline(t, 1, c, nil)
			for ts := 1; ts <= tt.n; ts++ {
				require.NoError(t, put(t, p, 0, int64(ts), 0))
			}
			p.mu.Lock()
			p.collect()
			p.mu.Unlock()
			assert.Equal(t, tt.kept, p.spare[0] != nil)
			p.Close()
			assert.EqualValues(t, tt.n, c.n.Load())
		})
	}
}
