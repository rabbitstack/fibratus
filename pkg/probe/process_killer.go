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
	"slices"
	"sync"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/rules"
	log "github.com/sirupsen/logrus"
)

const (
	// defaultKillTTL is the time during which the process that was killed
	// isn't killed again, since the same match can be reported by many events
	defaultKillTTL = time.Minute
	// defaultRetryInterval is the time that has to pass before the kill that
	// failed is retried. The same match can be reported by many events, and
	// some processes can't be killed at all
	defaultRetryInterval = time.Second
	// defaultMaxKills is the maximum number of kills within the kill window
	defaultMaxKills = 30
	// defaultKillWindow is the time window the kill limit is applied to
	defaultKillWindow = time.Minute
)

// killContext identifies the process instance selected for termination.
type killContext struct {
	pid  uint32
	name string
	// createdAt is the process start time in nanoseconds, in the clock the
	// platform reports it in. The killer verifies it before terminating the
	// process, so a recycled pid is never killed. It is zero if unknown.
	createdAt uint64
	// protected tells that the process is critical for the system.
	protected bool
}

// ProcessKillerOS is the platform specific part of the process killer.
type ProcessKillerOS interface {
	// Kill terminates the processes, and returns the pids that couldn't be
	// killed and the ones that were. The process that already exited counts
	// as killed.
	Kill(kcs []killContext) (failedPids []uint32, killedPids []uint32)
	// getProcesses selects the unique processes the matched events originate from.
	getProcesses(events []*event.Event) []killContext
}

type killKey struct {
	pid       uint32
	createdAt uint64
}

// ProcessKiller terminates the processes that participated in the rule match.
// Since killing processes is a destructive action that is driven by the
// detection logic, the killer is conservative:
//
//   - it never kills itself, the init or system processes, and the
//     critical processes of the platform
//   - the platform killer verifies the process start time before terminating
//     it, so a recycled pid can't result in an innocent process being killed
//   - the process that was recently killed is not killed again, and the kill
//     that failed is not retried at once
//   - it disarms itself when too many processes are killed in a short period,
//     which prevents the buggy or too broad rule from taking the host down
type ProcessKiller struct {
	mu sync.Mutex

	os   ProcessKillerOS
	now  func() time.Time
	self func() uint32

	ttl      time.Duration
	retry    time.Duration
	maxKills int
	window   time.Duration
	// recent holds the time until which a process is left alone
	recent    map[killKey]time.Time
	killTimes []time.Time
}

// ProcessKillerOption customizes the process killer.
type ProcessKillerOption func(*ProcessKiller)

// WithKillLimit sets the maximum number of kills allowed in the time window.
func WithKillLimit(max int, window time.Duration) ProcessKillerOption {
	return func(k *ProcessKiller) { k.maxKills, k.window = max, window }
}

// NewProcessKiller creates the process killer on top of the platform killer.
func NewProcessKiller(pkos ProcessKillerOS, opts ...ProcessKillerOption) *ProcessKiller {
	k := &ProcessKiller{
		os:       pkos,
		now:      time.Now,
		self:     sensorPID,
		ttl:      defaultKillTTL,
		retry:    defaultRetryInterval,
		maxKills: defaultMaxKills,
		window:   defaultKillWindow,
		recent:   make(map[killKey]time.Time),
	}
	for _, opt := range opts {
		opt(k)
	}
	return k
}

// KillAndReport kills the processes the matched events originate from, and
// reports the outcome. It returns nil if there is no process to kill. The
// kills are serialized, so the same process is never killed twice by the
// concurrent matches, and the kill limit is exact.
func (k *ProcessKiller) KillAndReport(rule *rules.Rule, events []*event.Event) *KillActionReport {
	kcs := k.os.getProcesses(events)

	k.mu.Lock()
	defer k.mu.Unlock()

	now := k.now()
	k.expire(now)

	targets := kcs[:0]
	for _, kc := range kcs {
		if !k.isKillAllowed(kc) {
			log.Warnf("[%s] refusing to kill protected process %s (pid %d)", rule.Name, kc.name, kc.pid)
			continue
		}
		if _, ok := k.recent[killKey{kc.pid, kc.createdAt}]; ok {
			log.Debugf("[%s] process %s (pid %d) was dealt with a moment ago", rule.Name, kc.name, kc.pid)
			continue
		}
		targets = append(targets, kc)
	}
	if len(targets) == 0 {
		return nil
	}

	report := &KillActionReport{Rule: rule.Name, CreatedAt: now}
	// the processes of a single match are killed together, so the limit
	// can be exceeded by the number of the events in the match
	if len(k.killTimes) >= k.maxKills {
		report.Status = KillActionStatusRuleDisarmed
		for _, kc := range targets {
			report.FailedPids = append(report.FailedPids, kc.pid)
		}
		return report
	}

	report.KilledAt = k.now()
	report.FailedPids, report.KilledPids = k.os.Kill(targets)

	for _, kc := range targets {
		pause := k.retry
		if slices.Contains(report.KilledPids, kc.pid) {
			pause = k.ttl
			k.killTimes = append(k.killTimes, now)
		}
		k.recent[killKey{kc.pid, kc.createdAt}] = now.Add(pause)
	}

	switch {
	case len(report.FailedPids) == 0:
		report.Status = KillActionStatusPerformed
	case len(report.KilledPids) == 0:
		report.Status = KillActionStatusError
	default:
		report.Status = KillActionStatusPartiallyPerformed
	}
	return report
}

// isKillAllowed determines if the process can be killed.
func (k *ProcessKiller) isKillAllowed(kc killContext) bool {
	return kc.pid > 1 && kc.pid != k.self() && !kc.protected
}

func containsPid(kcs []killContext, pid uint32) bool {
	for _, kc := range kcs {
		if kc.pid == pid {
			return true
		}
	}
	return false
}

// expire forgets about the kills that fell out of the time windows.
func (k *ProcessKiller) expire(now time.Time) {
	for key, until := range k.recent {
		if now.After(until) {
			delete(k.recent, key)
		}
	}
	i := 0
	for i < len(k.killTimes) && now.Sub(k.killTimes[i]) > k.window {
		i++
	}
	k.killTimes = k.killTimes[i:]
}
