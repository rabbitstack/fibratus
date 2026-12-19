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
	"net"
	"sync"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/rabbitstack/fibratus/pkg/util/firewall"
	log "github.com/sirupsen/logrus"
)

// NetworkFirewall cuts the host off the network through the Windows Filtering
// Platform. The firewall session is opened on the first isolation. Its filters
// are dynamic, so the isolation is lifted when the probe is closed or the
// process exits, and the host can't stay isolated without the sensor.
type NetworkFirewall struct {
	mu       sync.Mutex
	firewall *firewall.Firewall
}

// NewNetworkFirewall creates the network firewall. No session is opened until
// the first isolation.
func NewNetworkFirewall() *NetworkFirewall { return &NetworkFirewall{} }

// Isolate blocks all inbound and outbound traffic except loopback and the
// whitelisted addresses. The whitelist is additive. Isolating the host
// again only permits the addresses that weren't permitted before.
func (n *NetworkFirewall) Isolate(whitelist []net.IP) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.firewall == nil {
		fw, err := firewall.Open()
		if err != nil {
			return err
		}
		n.firewall = fw
	}
	return n.firewall.Isolate(whitelist)
}

// Close lifts the isolation.
func (n *NetworkFirewall) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.firewall == nil {
		return nil
	}
	err := n.firewall.Close()
	n.firewall = nil
	return err
}

// HandleActions runs the actions the rule declares when it matches. It is
// called by the rule engine on the event dispatch goroutine, before the alert
// is sent. The action failures are logged, so a failing action doesn't prevent
// the others from running.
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
		case action.Isolate != nil:
			if p.firewall == nil {
				continue
			}
			log.Infof("executing isolate action: rule=%s", rule.Name)
			if err := p.firewall.Isolate(action.Isolate.Whitelist); err != nil {
				actionStats.Add("isolate.error", 1)
				log.Errorf("unable to isolate the host for rule %s: %v", rule.Name, err)
				continue
			}
			actionStats.Add("isolate.performed", 1)
		case action.Log != nil && p.config.Rules.Log:
			handleLogAction(rule, action.Log, events)
		}
	}
}
