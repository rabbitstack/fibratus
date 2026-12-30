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
	"errors"
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/rabbitstack/fibratus/pkg/event"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/rules"
	log "github.com/sirupsen/logrus"
)

const (
	// defaultKillTTL is the time during which the process that was killed
	// isn't killed again, since the same match can be reported by many events
	defaultKillTTL = time.Minute
	// defaultMaxKills is the maximum number of kills within the kill window
	defaultMaxKills = 30
	// defaultKillWindow is the time window the kill limit is applied to
	defaultKillWindow = time.Minute
)

var (
	// ErrKillUnavailable signals that the probe doesn't kill processes.
	ErrKillUnavailable = errors.New("the process killer is unavailable")
	// ErrKillProtected signals that the process must not be killed.
	ErrKillProtected = errors.New("the process is protected")
	// ErrKillUnidentified signals that the start time of the process is unknown,
	// so another process could be killed by mistake.
	ErrKillUnidentified = errors.New("the start time of the process is unknown")
	// ErrKillDisarmed signals that too many processes were killed recently.
	ErrKillDisarmed = errors.New("too many processes were killed in a short period")
)

// killContext identifies the process instance selected for termination.
type killContext struct {
	pid  uint32
	name string
	// exe is the full image path. It is empty if unknown.
	exe string
	// createdAt is the process start time in nanoseconds, in the clock the
	// platform reports it in. The killer verifies it before terminating the
	// process, so a recycled pid is never killed. It is zero if unknown.
	createdAt uint64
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
//   - the process that was recently killed is not killed again
//   - it disarms itself when too many processes are killed in a short period,
//     which prevents the buggy or too broad rule from taking the host down
type ProcessKiller struct {
	mu sync.Mutex

	os   ProcessKillerOS
	now  func() time.Time
	self uint32

	ttl       time.Duration
	maxKills  int
	window    time.Duration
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
		self:     uint32(os.Getpid()),
		ttl:      defaultKillTTL,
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
	return k.kill(rule.Name, k.os.getProcesses(events))
}

// KillProcess kills the process that is known to be malicious. It is meant for
// detections that don't stem from the events of the process. The safeguards and
// the kill limit are shared with the rule matches. The report is nil if the
// process was killed recently.
func (k *ProcessKiller) KillProcess(rule string, proc *pstypes.PS) (*KillActionReport, error) {
	kc := newKillContext(proc)
	switch {
	case kc.createdAt == 0:
		return nil, ErrKillUnidentified
	case !k.isKillAllowed(kc):
		return nil, ErrKillProtected
	}
	report := k.kill(rule, []killContext{kc})
	if report == nil {
		return nil, nil
	}
	switch report.Status {
	case KillActionStatusPerformed:
		return report, nil
	case KillActionStatusRuleDisarmed:
		return report, ErrKillDisarmed
	default:
		return report, fmt.Errorf("process %s (pid %d) couldn't be killed", kc.name, kc.pid)
	}
}

func (k *ProcessKiller) kill(rule string, kcs []killContext) *KillActionReport {
	k.mu.Lock()
	defer k.mu.Unlock()

	now := k.now()
	k.expire(now)

	targets := kcs[:0]
	for _, kc := range kcs {
		if !k.isKillAllowed(kc) {
			log.Warnf("[%s] refusing to kill protected process %s (pid %d)", rule, kc.name, kc.pid)
			continue
		}
		if _, ok := k.recent[killKey{kc.pid, kc.createdAt}]; ok {
			log.Debugf("[%s] process %s (pid %d) was already killed", rule, kc.name, kc.pid)
			continue
		}
		targets = append(targets, kc)
	}
	if len(targets) == 0 {
		return nil
	}

	report := &KillActionReport{Rule: rule, CreatedAt: now}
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
		for _, pid := range report.KilledPids {
			if pid == kc.pid {
				k.recent[killKey{kc.pid, kc.createdAt}] = now
				k.killTimes = append(k.killTimes, now)
				break
			}
		}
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
	if kc.pid <= 1 || kc.pid == k.self {
		return false
	}
	return !kc.isProtected()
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
	for key, at := range k.recent {
		if now.Sub(at) > k.ttl {
			delete(k.recent, key)
		}
	}
	i := 0
	for i < len(k.killTimes) && now.Sub(k.killTimes[i]) > k.window {
		i++
	}
	k.killTimes = k.killTimes[i:]
}
