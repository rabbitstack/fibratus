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

package probe

import (
	"encoding/json"
	"expvar"
	"fmt"
	"testing"

	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/pipeline"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/probehandlers"
	"github.com/rabbitstack/fibratus/pkg/rules"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// routed is an ordinary event type on every platform: CreateProcess on
// Windows and Execve on Linux.
const routed = event.Type(1)

// consumerStub subscribes to one event type and never reads its queue.
type consumerStub struct{ size int }

func (consumerStub) ID() probehandlers.ID           { return 0 }
func (c consumerStub) ChanSize() int                { return c.size }
func (consumerStub) HandleEvent(*event.Event) error { return nil }
func (consumerStub) EventTypes() []event.Type       { return []event.Type{routed} }

// The consumer load feeds the pressure monitor of the pipeline watchdog.
func TestConsumerLoadCountsDropsAndSends(t *testing.T) {
	require.False(t, routed.OnlyState(), "state-only types are not routed to consumers")
	p := PlatformProbe{config: &config.Config{}}
	require.NoError(t, p.AddEventConsumer(consumerStub{size: 2}))
	require.NoError(t, p.AddEventConsumer(consumerStub{size: 1}))

	for i := 0; i < 3; i++ {
		require.NoError(t, p.sendEventToConsumers(&event.Event{Type: routed}))
	}

	dropped, offered := p.consumerLoad()
	// the first queue takes two of the three events and the second one takes one
	assert.Equal(t, uint64(3), dropped)
	assert.Equal(t, uint64(6), offered)
}

func TestSinkPanicLogIsRateLimited(t *testing.T) {
	logger := log.StandardLogger()
	hooks := logger.ReplaceHooks(make(log.LevelHooks))
	defer logger.ReplaceHooks(hooks)
	hook := logtest.NewLocal(logger)

	var p PlatformProbe
	evt := &event.Event{Type: routed}
	p.onSinkPanic(evt, "boom")
	p.onSinkPanic(evt, "boom")
	require.Len(t, hook.AllEntries(), 1, "a second panic within the interval is logged")
	assert.Contains(t, hook.LastEntry().Message, "boom")

	p.lastPanicLog = p.lastPanicLog.Add(-panicLogInterval)
	p.onSinkPanic(evt, "boom")
	assert.Len(t, hook.AllEntries(), 2, "a panic after the interval is not logged")
}

// A consumer that can't keep up must not cost a clone per dropped event.
func TestFullConsumerQueueIsNotOfferedAClone(t *testing.T) {
	p := PlatformProbe{config: &config.Config{}}
	require.NoError(t, p.AddEventConsumer(consumerStub{size: 1}))
	evt := &event.Event{Type: routed}
	require.NoError(t, p.sendEventToConsumers(evt)) // fills the queue

	allocs := testing.AllocsPerRun(100, func() { _ = p.sendEventToConsumers(evt) })
	assert.Zero(t, allocs)
	dropped, _ := p.consumerLoad()
	assert.Equal(t, uint64(101), dropped)
}

func TestPipelineStatsArePublished(t *testing.T) {
	cfg := pipeline.DefaultConfig(2)
	cfg.Sink = pipeline.SinkFunc(func(*event.Event) {})
	pl, err := pipeline.New(cfg)
	require.NoError(t, err)
	defer pl.Close()
	pl.ExpvarPublish()

	v := expvar.Get("pipeline")
	require.NotNil(t, v)
	var stats map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(v.String()), &stats))
	for _, key := range []string{"sources", "reorder", "pending.high", "panics"} {
		assert.Contains(t, stats, key)
	}
	var sources []map[string]any
	require.NoError(t, json.Unmarshal(stats["sources"], &sources))
	require.Len(t, sources, 2)
	assert.Contains(t, sources[1], "blocked.ns")
}

// applyRules applies the rule set built from the rule conditions to the probe.
func applyRules(t testing.TB, p *Probe, conditions ...string) {
	t.Helper()
	rs := rules.NewRuleSet(nil)
	for i, cond := range conditions {
		id := fmt.Sprintf("r%d", i)
		require.NoError(t, rs.AddRule(&policy.RuleDef{ID: policy.RuleID(id), Name: id, Condition: cond}, nil))
	}
	require.NoError(t, p.ApplyRuleSet(rs))
}
