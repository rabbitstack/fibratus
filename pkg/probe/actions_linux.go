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
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/rules"
	log "github.com/sirupsen/logrus"
)

// HandleActions runs the actions the rule declares when it matches. It is
// called by the rule engine on the event dispatch goroutine, before the alert
// is sent. The action failures are logged, so a failing action doesn't prevent
// the others from running. Only the kill and log actions are supported on Linux.
func (p *Probe) HandleActions(rule *rules.Rule, events []*event.Event) {
	for _, action := range rule.Action {
		switch {
		case action.Kill != nil:
			if p.processKiller == nil {
				continue
			}
			report := p.processKiller.KillAndReport(rule, events)
			if report == nil {
				continue
			}
			actionStats.Add("kill."+string(report.Status), 1)
			switch report.Status {
			case KillActionStatusPerformed:
				log.Infof("kill action performed: %s", report)
			default:
				log.Warnf("kill action not fully performed: %s", report)
			}
		case action.Log != nil && p.config.Rules.Log:
			handleLogAction(rule, action.Log, events)
		}
	}
}
