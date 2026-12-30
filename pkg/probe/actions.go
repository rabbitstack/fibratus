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
	"expvar"
	"fmt"
	"strings"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/policy"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/rules"
	log "github.com/sirupsen/logrus"
)

// actionStats counts the outcomes of the rule actions, e.g. kill.performed.
var actionStats = expvar.NewMap("probe.actions")

// KillActionStatus defines the status of the kill action.
type KillActionStatus string

const (
	// KillActionStatusPerformed indicates all the processes were killed.
	KillActionStatusPerformed KillActionStatus = "performed"
	// KillActionStatusPartiallyPerformed indicates some processes were killed, but not all.
	KillActionStatusPartiallyPerformed KillActionStatus = "partially_performed"
	// KillActionStatusError indicates no process could be killed.
	KillActionStatusError KillActionStatus = "error"
	// KillActionStatusRuleDisarmed indicates the kill was skipped, since the
	// killer disarmed itself after too many kills in a short period.
	KillActionStatusRuleDisarmed KillActionStatus = "rule_disarmed"
)

// KillActionReport describes the outcome of the kill action.
type KillActionReport struct {
	// Rule is the name of the rule that requested the kill.
	Rule string
	// Status is the outcome of the kill.
	Status KillActionStatus
	// CreatedAt is the time the kill was requested.
	CreatedAt time.Time
	// KilledAt is the time the processes were killed. It is zero if no kill was attempted.
	KilledAt time.Time
	// KilledPids are the processes that were killed or that already exited.
	KilledPids []uint32
	// FailedPids are the processes that couldn't be killed.
	FailedPids []uint32
}

// String returns the summary of the report.
func (r *KillActionReport) String() string {
	return fmt.Sprintf("rule=%s status=%s killed=%v failed=%v", r.Rule, r.Status, r.KilledPids, r.FailedPids)
}

// recordKill logs and counts the outcome. There is no report if no process
// had to be killed.
func recordKill(report *KillActionReport) {
	if report == nil {
		return
	}
	actionStats.Add("kill."+string(report.Status), 1)
	switch report.Status {
	case KillActionStatusPerformed:
		log.Infof("kill action performed: %s", report)
	default:
		log.Warnf("kill action not fully performed: %s", report)
	}
}

// KillProcess kills the process because of the given rule, which isn't one of
// the rule engine. It returns nil if the process doesn't run anymore.
func (p *Probe) KillProcess(rule string, proc *pstypes.PS) error {
	if p.processKiller == nil {
		return ErrKillUnavailable
	}
	report, err := p.processKiller.KillProcess(rule, proc)
	recordKill(report)
	return err
}

// handleLogAction writes the match at the level of the action.
func handleLogAction(rule *rules.Rule, action *policy.LogAction, events []*event.Event) {
	level := log.InfoLevel
	if l, err := log.ParseLevel(action.Level); err == nil && l >= log.ErrorLevel {
		level = l
	}
	if !log.IsLevelEnabled(level) {
		return
	}
	msg := action.Message
	if msg == "" {
		var b strings.Builder
		for _, evt := range events {
			b.WriteString(evt.LogString())
			b.WriteByte('\n')
		}
		text := rule.Program().InterpolateFields(events)
		if text != "" {
			msg = fmt.Sprintf("rule fired=[%s] text=%s event(s)=%s", rule.Name, text, b.String())
		} else {
			msg = fmt.Sprintf("rule fired=[%s] event(s)=%s", rule.Name, b.String())
		}
	}
	log.StandardLogger().Log(level, msg)
}
