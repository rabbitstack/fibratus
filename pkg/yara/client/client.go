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

// Package client runs the YARA scanner program and gives it scans to do. The
// scanner parses hostile content, so it can crash, hang or be taken over. The
// client limits what each of these can lead to and starts the scanner again.
package client

import (
	"context"
	"errors"
	"expvar"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/policy"
	log "github.com/sirupsen/logrus"
)

const (
	// queueSize is the number of scans that can wait in each of the queues.
	queueSize = 250
	// A process isn't scanned again for restFactor times the duration of the
	// last scan, within these limits. Programs that generate code would
	// otherwise be scanned all the time.
	restFactor = 10
	minRest    = 2 * time.Second
	maxRest    = 10 * time.Second
	// maxFileSize is the size of the largest file that is scanned.
	maxFileSize = 100 << 20
	// maxRestarts is how often the scanner is started again at once within
	// restartWindow. Past it, each restart waits for restartDelay.
	maxRestarts   = 5
	restartWindow = 10 * time.Minute
	// closeTimeout bounds the wait for the scanner to end.
	closeTimeout = 5 * time.Second
)

var (
	restarts        = expvar.NewInt("yara.scanner.restarts")
	timeouts        = expvar.NewInt("yara.scanner.timeouts")
	droppedSignals  = expvar.NewInt("yara.scanner.signals.dropped")
	queuedSignals   = expvar.NewInt("yara.scanner.queue")
	failedRules     = expvar.NewInt("yara.scanner.rules.failed")
	loadedRules     = expvar.NewInt("yara.rules.in.compiler")
	failedScans     = expvar.NewInt("yara.scanner.scan.errors")
	scanDuration    = expvar.NewInt("yara.scanner.scan.duration")
	scannerVersion  = expvar.NewString("yara.scanner.version")
	scannerPID      = expvar.NewInt("yara.scanner.pid")
	errStillRunning = errors.New("the scanner doesn't end")
)

var (
	// ErrUnavailable signals that the scanner can't be used at all, because its
	// program is missing or doesn't belong to this version of the sensor.
	ErrUnavailable = errors.New("YARA scanner is unavailable")
	// ErrScannerEnded signals that the scanner crashed or was ended because it
	// didn't answer in time. The content of the scan can be the reason.
	ErrScannerEnded = errors.New("YARA scanner ended during the scan")
)

// Config contains the settings of the scanner.
type Config struct {
	// Path is the location of the scanner program.
	Path string
	// MemoryLimit is the maximum memory of the scanner in bytes.
	MemoryLimit uint64
	// CPULimit is the maximum share of the CPU time of the host in percent.
	CPULimit uint32
	// ScanTimeout is the time after which the scanner gives up on a scan.
	ScanTimeout time.Duration
	// FastScan stops looking for a string once further matches can't change
	// the result.
	FastScan bool
	// OnUnstable is called once the scanner ended so often that the restarts
	// are delayed. It is called again after the scanner was stable for a while.
	OnUnstable func(reason error)
}

// timing contains the time limits. The tests use shorter ones.
type timing struct {
	hello        time.Duration
	rules        time.Duration
	ping         time.Duration
	scanGrace    time.Duration
	restartDelay time.Duration
}

var defaultTiming = timing{
	hello:        10 * time.Second,
	rules:        time.Minute,
	ping:         10 * time.Second,
	scanGrace:    5 * time.Second,
	restartDelay: 30 * time.Second,
}

// Scan is a single target for the scanner.
type Scan struct {
	Target Target
	// Done gets the result. It is called once on the goroutine of the client,
	// unless the client is closed before.
	Done func(Result, error)
}

// ruleSet is a set of rule files. The generation tells the sets apart.
type ruleSet struct {
	generation uint64
	signatures []*policy.SignatureDef
}

// Client keeps the scanner running and hands it one scan after the other. Only
// one scan runs at a time, so it is always clear which content made it crash.
type Client struct {
	health.Heartbeater

	config Config
	timing timing
	start  func(Config) (worker, error)

	// processes and contents are the queues. A flood of new files can't push
	// the processes out, since they have their own.
	processes chan *Scan
	contents  chan *Scan

	reload chan struct{}
	cancel context.CancelFunc
	done   chan struct{}

	mu sync.Mutex
	// pending are the processes and files with a scan that waits
	pending map[targetKey]struct{}
	// resting are the processes that were just scanned, with the time from
	// which on they can be scanned again
	resting map[targetKey]time.Time
	// wanted is the latest rule set, and accepted the last one that worked
	wanted, accepted *ruleSet
	generation       uint64
	// failure is why the scanner doesn't run
	failure error
	pid     uint32
}

// New creates the client. Call Load to give it the rules and Start to run the scanner.
func New(config Config) *Client {
	c := &Client{
		config:    config,
		timing:    defaultTiming,
		start:     startWorker,
		processes: make(chan *Scan, queueSize),
		contents:  make(chan *Scan, queueSize),
		reload:    make(chan struct{}, 1),
		done:      make(chan struct{}),
		pending:   make(map[targetKey]struct{}),
		resting:   make(map[targetKey]time.Time),
		failure:   errors.New("starting"),
	}
	c.InitHeartbeat(health.YARAScanner)
	return c
}

// Start runs the scanner until Close is called. It doesn't wait for it, since
// the scans can be submitted before the scanner is ready.
func (c *Client) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	go c.run(ctx)
}

// Close ends the scanner. The scans that still wait are dropped.
func (c *Client) Close() error {
	if c.cancel == nil {
		return nil
	}
	c.MarkTerminated()
	c.cancel()
	select {
	case <-c.done:
		return nil
	case <-time.After(closeTimeout):
		return errStillRunning
	}
}

// Load replaces the rules. The scanner gets them between two scans.
func (c *Client) Load(signatures []*policy.SignatureDef) {
	c.mu.Lock()
	c.generation++
	c.wanted = &ruleSet{generation: c.generation, signatures: signatures}
	c.mu.Unlock()
	c.requestReload()
}

func (c *Client) requestReload() {
	select {
	case c.reload <- struct{}{}:
	default:
	}
}

// Submit queues the scan and reports whether it was accepted. A process or file
// that already waits isn't queued again, since one scan covers both signals.
func (c *Client) Submit(scan *Scan) bool {
	c.mu.Lock()
	defer c.mu.Unlock()

	key, ok := scan.Target.key()
	if _, waits := c.pending[key]; waits {
		return false
	}
	if !c.enqueue(scan) {
		return false
	}
	if ok {
		c.pending[key] = struct{}{}
	}
	return true
}

// enqueue adds the scan to its queue unless that is full. The caller holds the lock.
func (c *Client) enqueue(scan *Scan) bool {
	if errors.Is(c.failure, ErrUnavailable) || c.IsTerminated() {
		return false
	}
	queue := c.contents
	if scan.Target.PID != 0 {
		queue = c.processes
	}
	select {
	case queue <- scan:
		queuedSignals.Add(1)
		return true
	default:
		droppedSignals.Add(1)
		return false
	}
}

// PID returns the process identifier of the scanner, or zero if it doesn't run.
func (c *Client) PID() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pid
}

// IsHealthy reports whether the scanner runs.
func (c *Client) IsHealthy(int64) (health.HealthReason, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.failure != nil {
		return health.ReasonSourceStopped.With("%v", c.failure), false
	}
	return health.ReasonNone, true
}

// IsTimeoutEnabled keeps the supervisor from restarting the scanner. It would
// end the whole sensor once too many restarts didn't help.
func (c *Client) IsTimeoutEnabled() bool { return false }

// dequeue makes room for another scan of the same target. It has to precede
// the scan, which can miss what happens in the meantime. It returns false if
// the process was just scanned. The scan is then queued again later instead of
// dropped, or a process could hide by causing a scan first.
func (c *Client) dequeue(scan *Scan) bool {
	queuedSignals.Add(-1)
	key, ok := scan.Target.key()
	if !ok {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if rest := time.Until(c.resting[key]); rest > 0 {
		time.AfterFunc(rest, func() { c.requeue(key, scan) })
		return false
	}
	delete(c.pending, key)
	return true
}

func (c *Client) requeue(key targetKey, scan *Scan) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.enqueue(scan) {
		delete(c.pending, key)
	}
}

// rest delays the next scan of the process. The processes whose time is over
// are removed, so only those of the last seconds are kept.
func (c *Client) rest(target Target, duration time.Duration) {
	if target.PID == 0 {
		return
	}
	key, _ := target.key()
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	maps.DeleteFunc(c.resting, func(_ targetKey, until time.Time) bool { return !until.After(now) })
	c.resting[key] = now.Add(min(max(restFactor*duration, minRest), maxRest))
}

func (c *Client) setState(pid uint32, failure error) {
	scannerPID.Set(int64(pid))
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pid, c.failure = pid, failure
}

func (c *Client) run(ctx context.Context) {
	defer close(c.done)
	var history restartHistory
	for {
		err := c.runWorker(ctx)
		c.setState(0, err)
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, ErrUnavailable) {
			log.Error(err)
			c.discard(err)
			return
		}
		restarts.Add(1)
		delayed, first := history.add(time.Now())
		if !delayed {
			log.Warnf("restarting YARA scanner: %v", err)
			continue
		}
		log.Warnf("restarting YARA scanner in %s: %v", c.timing.restartDelay, err)
		if first && c.config.OnUnstable != nil {
			c.config.OnUnstable(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(c.timing.restartDelay):
		}
	}
}

// discard answers the queued scans. Submit doesn't accept any new ones.
func (c *Client) discard(err error) {
	for {
		var scan *Scan
		select {
		case scan = <-c.processes:
		case scan = <-c.contents:
		default:
			return
		}
		if c.dequeue(scan) {
			scan.Done(Result{}, err)
		}
	}
}

// runWorker starts the scanner and serves it until it ends.
func (c *Client) runWorker(ctx context.Context) error {
	w, err := c.start(c.config)
	if err != nil {
		return err
	}
	defer w.Close()
	defer context.AfterFunc(ctx, w.Kill)()

	s := &session{worker: w}
	version, err := s.hello(c.config, c.timing.hello)
	if err != nil {
		return err
	}
	log.Infof("YARA scanner is running. PID: %d YARA-X version: %s", w.PID(), version)
	scannerVersion.Set(version)
	c.setState(w.PID(), nil)

	if c.rules() != nil {
		c.requestReload()
	}

	ping := time.NewTicker(c.timing.ping)
	defer ping.Stop()
	for {
		c.Heartbeat()
		// the scans wait for the first rules
		processes, contents := c.processes, c.contents
		if !s.loaded {
			processes, contents = nil, nil
		}
		var scan *Scan
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-w.Done():
			return s.failure(errors.New("the output was closed"))
		case <-c.reload:
			err = c.loadRules(s)
		case scan = <-processes:
		case scan = <-contents:
		case <-ping.C:
			err = s.ping(c.timing.ping)
		}
		if scan != nil && c.dequeue(scan) {
			err = c.scan(ctx, s, scan)
		}
		if err != nil {
			return err
		}
	}
}

func (c *Client) scan(ctx context.Context, s *session, scan *Scan) error {
	// the memory of the scanner contains all the strings it looks for
	if s.rules == 0 || scan.Target.PID == s.worker.PID() {
		scan.Done(Result{}, nil)
		return nil
	}
	result, err := s.scan(scan.Target, c.config.ScanTimeout, c.timing.scanGrace)
	if err != nil && errors.Is(err, ErrScannerEnded) {
		// the scan isn't to blame if the client ended the scanner
		if ctx.Err() == nil {
			scan.Done(Result{}, err)
		}
		return err
	}
	if err != nil {
		failedScans.Add(1)
	} else {
		c.rest(scan.Target, result.Duration)
	}
	scanDuration.Add(result.Duration.Milliseconds())
	if result.TimedOut {
		timeouts.Add(1)
		log.Warnf("the scan of %s took longer than %s", scan.Target, c.config.ScanTimeout)
	}
	scan.Done(result, err)
	return nil
}

func (c *Client) rules() *ruleSet {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.wanted
}

// sourceName leaves out the separator that follows an empty namespace.
func sourceName(id string) string { return strings.TrimPrefix(id, ":") }

// loadRules gives the latest rules to the scanner. If they are of no use, it
// goes back to the last ones that worked.
func (c *Client) loadRules(s *session) error {
	for {
		set := c.rules()
		loaded, err := s.loadRules(set, c.timing.rules)
		if err != nil {
			c.rejectRules(set)
			return fmt.Errorf("couldn't load the YARA rules: %w", err)
		}
		for _, e := range loaded.Errors {
			log.Errorf("couldn't load a YARA rule from %s, line %d: %s", sourceName(e.GetSourceId()), e.GetLine(), e.GetMessage())
		}
		failedRules.Set(int64(len(loaded.Errors)))
		loadedRules.Set(int64(loaded.Rules))

		if loaded.Generation == set.generation && (loaded.Rules > 0 || len(loaded.Errors) == 0) {
			log.Infof("loaded %d YARA rules from %d sources", loaded.Rules, len(set.signatures))
			c.mu.Lock()
			c.accepted = set
			c.mu.Unlock()
			return nil
		}
		log.Error("none of the new YARA rules can be used")
		// a scanner that just started doesn't have the old rules
		if !c.rejectRules(set) || loaded.Rules > 0 {
			return nil
		}
	}
}

// rejectRules returns to the last rule set that worked. It reports whether
// there is another set to load.
func (c *Client) rejectRules(set *ruleSet) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.wanted == set && c.accepted != nil {
		c.wanted = c.accepted
	}
	return c.wanted != set
}

// restartHistory decides whether a restart has to wait.
type restartHistory struct {
	times   []time.Time
	delayed bool
}

// add records a restart. It returns whether it has to be delayed, and whether
// it is the first one of a series.
func (h *restartHistory) add(now time.Time) (delayed, first bool) {
	i := 0
	for i < len(h.times) && now.Sub(h.times[i]) > restartWindow {
		i++
	}
	h.times = append(h.times[i:], now)
	delayed = len(h.times) > maxRestarts
	first = delayed && !h.delayed
	h.delayed = delayed
	return delayed, first
}
