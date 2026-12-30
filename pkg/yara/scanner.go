/*
 * Copyright 2021-present by Nedim Sabic Sabic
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

package yara

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"github.com/google/uuid"
	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/probehandlers"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
	"github.com/rabbitstack/fibratus/pkg/yara/client"
	"github.com/rabbitstack/fibratus/pkg/yara/config"
	ytypes "github.com/rabbitstack/fibratus/pkg/yara/types"
	log "github.com/sirupsen/logrus"
)

var (
	// ruleMatches computes all the rule matches
	ruleMatches = expvar.NewInt("yara.rule.matches")
	// totalScans computes the number of process/file scans
	totalScans = expvar.NewInt("yara.total.scans")

	procScans     = expvar.NewInt("yara.proc.spawned.scans")
	moduleScans   = expvar.NewInt("yara.module.loaded.scans")
	fileScans     = expvar.NewInt("yara.file.created.scans")
	streamScans   = expvar.NewInt("yara.ads.created.scans")
	allocScans    = expvar.NewInt("yara.alloc.scans")
	mmapScans     = expvar.NewInt("yara.mmap.scans")
	registryScans = expvar.NewInt("yara.registry.value.set.scans")
)

// consumerChannelSize is the channel size of the scanner event consumer
const consumerChannelSize = 250

// ScannerUnstableTitle is the title of the alerts about the scanner itself.
const ScannerUnstableTitle = "YARA Scanner Ended Unexpectedly"

// remediationLabel is the alert label that tells what happened to the process.
const remediationLabel = "remediation"

// AlertSender delivers the alerts.
type AlertSender interface {
	SendAlert(alertsender.Alert)
}

// ProcessKiller ends processes and spares the ones the host needs. It is
// implemented by the probe, which shares the limit with the behaviour rules.
type ProcessKiller interface {
	KillProcess(rule string, proc *pstypes.PS) error
}

// submitter queues the scans. It is implemented by the client of the scanner.
type submitter interface {
	Submit(*client.Scan) bool
}

// signal is an event that calls for a scan.
type signal struct {
	target client.Target
	// pid is the process that caused the scan or is scanned
	pid uint32
	// scans counts the signals of this kind
	scans *expvar.Int
	// once is set if a process isn't scanned again after such a signal led to
	// a match. It remembers the matched processes.
	once matchedProcesses
}

// matchedProcesses contains the processes with a match.
type matchedProcesses map[uint32]struct{}

// Scanner looks for suspicious events, such as process creation or image
// loading, and has the scanner process scan the memory of the process or the
// file on disk. It sends an alert for each rule that matches.
type Scanner struct {
	config config.Config
	psnap  ps.Snapshotter
	alerts AlertSender
	killer ProcessKiller
	self   uint32

	loader *policy.Loader
	client *client.Client
	scans  submitter

	mu    sync.Mutex
	rwxs  matchedProcesses // processes with a match after a RWX allocation
	mmaps matchedProcesses // processes with a match after a suspicious memory mapping

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewScanner creates a new YARA scanner. Call Start to run it.
func NewScanner(psnap ps.Snapshotter, alerts AlertSender, killer ProcessKiller, config config.Config) (*Scanner, error) {
	path, err := programPath()
	if err != nil {
		return nil, err
	}
	return newScanner(path, psnap, alerts, killer, config)
}

func newScanner(path string, psnap ps.Snapshotter, alerts AlertSender, killer ProcessKiller, config config.Config) (*Scanner, error) {
	if err := config.Scanner.Validate(); err != nil {
		return nil, err
	}
	s := &Scanner{
		config: config,
		psnap:  psnap,
		alerts: alerts,
		killer: killer,
		self:   uint32(os.Getpid()),
		loader: policy.NewLoader(signatureProvider(config.Rule)),
		rwxs:   make(matchedProcesses),
		mmaps:  make(matchedProcesses),
	}
	s.client = client.New(client.Config{
		Path:        path,
		MemoryLimit: config.Scanner.MemoryLimit,
		CPULimit:    config.Scanner.CPULimit,
		ScanTimeout: config.ScanTimeout,
		FastScan:    config.FastScanMode,
		OnUnstable:  s.onUnstable,
	})
	s.scans = s.client
	return s, nil
}

// programPath returns the location of the scanner, which is installed next to
// the sensor.
func programPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(exe), programName), nil
}

func signatureProvider(rule config.Rule) *policy.SignatureDirProvider {
	var dirs []policy.SignatureDir
	for _, p := range rule.Paths {
		if p.Path != "" {
			dirs = append(dirs, policy.SignatureDir{Path: p.Path, Namespace: p.Namespace})
		}
	}
	var inline []policy.InlineSignature
	for _, s := range rule.Strings {
		if s.String != "" {
			inline = append(inline, policy.InlineSignature{Content: s.String, Namespace: s.Namespace})
		}
	}
	return policy.NewSignatureDirProvider(dirs, inline)
}

// ID returns the identifier of the event consumer.
func (*Scanner) ID() probehandlers.ID { return probehandlers.Yara }

// ChanSize returns the number of events that can wait for the scanner.
func (*Scanner) ChanSize() int { return consumerChannelSize }

// Watchdog reports whether the scanner process runs.
func (s *Scanner) Watchdog() health.Watchdog { return s.client }

// Start loads the rules and starts the scanner process. The rules are loaded
// again when their files change.
func (s *Scanner) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel

	s.loadRules()
	s.client.Start()
	s.wg.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.loader.NewPolicyReady():
				s.loadRules()
			}
		}
	})
	for _, provider := range s.loader.Providers() {
		if err := provider.Start(); err != nil {
			log.Errorf("changes of the YARA rules are only noticed after a restart: %v", err)
		}
	}
}

// Close ends the scanner process.
func (s *Scanner) Close() error {
	if s.cancel != nil {
		s.cancel()
	}
	s.wg.Wait()
	return errors.Join(s.loader.Close(), s.client.Close())
}

func (s *Scanner) loadRules() {
	policies, err := s.loader.LoadPolicies(policy.LoadOptions{})
	if err != nil {
		log.Warnf("some YARA rules couldn't be read: %v", err)
	}
	var signatures []*policy.SignatureDef
	for _, p := range policies {
		for _, sig := range p.Signatures {
			if sig.Kind == policy.YARASignature {
				signatures = append(signatures, sig)
			}
		}
	}
	// the current rules stay if the new ones can't be read
	if err != nil && len(signatures) == 0 {
		return
	}
	s.client.Load(signatures)
}

// HandleEvent submits a scan if the event calls for one. The event is a copy
// for this consumer, so it can be kept until the scan is done.
func (s *Scanner) HandleEvent(e *event.Event) error {
	if e.IsTerminateProcess() {
		s.forget(e.Params.GetPid())
		return nil
	}
	sig, ok := s.signal(e)
	if !ok {
		return nil
	}
	if sig.target.PID != 0 && !s.resolveProcess(&sig) {
		return nil
	}
	submitted := s.scans.Submit(&client.Scan{
		Target: sig.target,
		Done:   func(result client.Result, err error) { s.onResult(e, sig, result, err) },
	})
	if submitted {
		sig.scans.Add(1)
		log.Debugf("scanning %s after %s", sig.target, e.Name())
	}
	return nil
}

// onResult is called on the goroutine of the client.
func (s *Scanner) onResult(e *event.Event, sig signal, result client.Result, err error) {
	if err != nil {
		if errors.Is(err, client.ErrScannerEnded) {
			s.onCrash(e, sig.target, err)
			return
		}
		// processes that ended and files that were removed are common
		log.Debugf("YARA scan failed: %v", err)
		return
	}
	totalScans.Add(1)
	if len(result.Matches) == 0 {
		return
	}
	ruleMatches.Add(int64(len(result.Matches)))
	s.remember(sig)
	// the damage goes on until the process ends, so the alerts have to wait
	outcome := s.remediate(sig.target, result.Matches)
	for _, match := range result.Matches {
		if err := s.emit(match, e, outcome); err != nil {
			log.Errorf("unable to send the alert for YARA rule %s: %v", match.Rule, err)
		}
	}
}

// remediate ends the scanned process if a critical rule matched in its memory.
// It returns what happened, or nothing if there was no reason to act. A file or
// a registry value says little about the process that wrote it.
func (s *Scanner) remediate(target client.Target, matches []ytypes.MatchRule) string {
	if !s.config.Remediation.Enabled || target.PID == 0 {
		return ""
	}
	i := slices.IndexFunc(matches, isCritical)
	if i < 0 {
		return ""
	}
	// the scan didn't check which process it is either
	if target.StartTime.IsZero() {
		return fmt.Sprintf("Process %d was not ended: its start time is unknown", target.PID)
	}
	proc, ok := s.psnap.Find(target.PID)
	if !ok || !proc.StartTime.Equal(target.StartTime) {
		return fmt.Sprintf("Process %d had already ended", target.PID)
	}
	if err := s.killer.KillProcess(matches[i].Rule, proc); err != nil {
		return fmt.Sprintf("Process %s (%d) was not ended: %v", proc.Name, proc.PID, err)
	}
	return fmt.Sprintf("Process %s (%d) was ended", proc.Name, proc.PID)
}

func isCritical(match ytypes.MatchRule) bool {
	return match.SeverityFromScore() == alertsender.Critical
}

func (s *Scanner) isMatched(matched matchedProcesses, pid uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := matched[pid]
	return ok
}

// remember keeps the process of the signal from being scanned again. The
// process can end during the scan. It is removed from the snapshot before the
// consumer gets that event, so checking it under the lock leaves none behind.
func (s *Scanner) remember(sig signal) {
	if sig.once == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.isAlive(sig.pid) {
		sig.once[sig.pid] = struct{}{}
	}
}

func (s *Scanner) forget(pid uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.rwxs, pid)
	delete(s.mmaps, pid)
}

// onCrash reports the content the scanner ended with. It can be made for that.
func (s *Scanner) onCrash(e *event.Event, target client.Target, err error) {
	text := fmt.Sprintf("The scan of %s was not completed: %v", target, err)
	alert := alertsender.NewAlertWithEvents(ScannerUnstableTitle, text, nil, alertsender.Medium, []*event.Event{e})
	alert.ID = uuid.New().String()
	s.alerts.SendAlert(alert)
}

// onUnstable reports that nothing is scanned for longer periods.
func (s *Scanner) onUnstable(err error) {
	text := fmt.Sprintf("The YARA scanner ends repeatedly, so scans are missing: %v", err)
	alert := alertsender.NewAlert(ScannerUnstableTitle, text, nil, alertsender.Medium)
	alert.ID = uuid.New().String()
	s.alerts.SendAlert(alert)
}

func (s *Scanner) emit(match ytypes.MatchRule, e *event.Event, outcome string) error {
	title := s.config.AlertTitle(e)
	text, err := s.config.AlertText(e, match)
	if err != nil {
		return err
	}
	labels := match.Labels()
	if outcome != "" && isCritical(match) {
		labels[remediationLabel] = outcome
		// the text of a template can have any format
		if s.config.AlertTemplate == "" {
			text += ". " + outcome
		}
	}
	log.Infof("sending alert: [%s]. Text: %s Event: %s", title, text, e.LogString())

	alert := alertsender.NewAlertWithEvents(title, text, match.Tags, match.SeverityFromScore(), []*event.Event{e})
	alert.ID = match.ID()
	if alert.ID == "" {
		alert.ID = uuid.New().String()
	}
	alert.Labels = labels
	alert.Description = match.Description()
	s.alerts.SendAlert(alert)
	return nil
}
