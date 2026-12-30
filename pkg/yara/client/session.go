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

package client

import (
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	scannerv1 "github.com/rabbitstack/fibratus/api/scanner/v1"
)

// protocolVersion has to be the one of the scanner.
const protocolVersion = 1

// endTimeout is how long to wait for the exit code after the pipes were closed.
const endTimeout = time.Second

// worker is a running scanner process. The implementations differ in the
// sandbox and in how a target gets into it.
type worker interface {
	// Reader returns the responses, and Writer takes the requests.
	io.Reader
	io.Writer
	PID() uint32
	// Attach opens the target and adds it to the request.
	Attach(target Target, req *scannerv1.ScanRequest) error
	// Kill ends the process, which also interrupts a pending read or write. It
	// can be called at any time and from any goroutine.
	Kill()
	// Done is closed when the process ended. ExitReason is available then.
	Done() <-chan struct{}
	ExitReason() string
	Close()
}

// session is the conversation with one scanner process. It isn't safe for
// concurrent use.
type session struct {
	worker worker
	id     uint64
	// loaded is set once the scanner got its first rules
	loaded bool
	rules  uint32
}

// rulesLoaded is the outcome of loading the rules.
type rulesLoaded struct {
	Generation uint64
	Rules      uint32
	Errors     []*scannerv1.RuleError
}

func (s *session) hello(config Config, timeout time.Duration) (string, error) {
	resp, err := s.exchange(&scannerv1.Request{Kind: &scannerv1.Request_Hello{Hello: &scannerv1.HelloRequest{
		ProtocolVersion: protocolVersion,
		MaxFileSize:     maxFileSize,
		MaxResponseSize: maxResponseSize,
		FastScan:        config.FastScan,
	}}}, timeout)
	if err != nil {
		return "", err
	}
	hello := resp.GetHello()
	if hello == nil {
		return "", errUnexpectedResponse
	}
	if hello.GetProtocolVersion() != protocolVersion {
		return "", fmt.Errorf("%w: its protocol has version %d instead of %d", ErrUnavailable, hello.GetProtocolVersion(), protocolVersion)
	}
	return hello.GetEngineVersion(), nil
}

func (s *session) loadRules(set *ruleSet, timeout time.Duration) (rulesLoaded, error) {
	req := &scannerv1.LoadRulesRequest{Generation: set.generation, Sources: make([]*scannerv1.RuleSource, len(set.signatures))}
	for i, sig := range set.signatures {
		req.Sources[i] = &scannerv1.RuleSource{Id: string(sig.ID), Namespace: sig.Namespace, Content: sig.Content}
	}
	resp, err := s.exchange(&scannerv1.Request{Kind: &scannerv1.Request_LoadRules{LoadRules: req}}, timeout)
	if err != nil {
		return rulesLoaded{}, err
	}
	loaded := resp.GetLoadRules()
	if loaded == nil {
		return rulesLoaded{}, errUnexpectedResponse
	}
	s.loaded, s.rules = true, loaded.GetRules()
	return rulesLoaded{Generation: loaded.GetGeneration(), Rules: loaded.GetRules(), Errors: loaded.GetErrors()}, nil
}

// scan returns an error that wraps ErrScannerEnded if the scanner can't be
// used anymore. All other errors only concern the target.
func (s *session) scan(target Target, timeout, grace time.Duration) (Result, error) {
	req := &scannerv1.ScanRequest{TimeoutMs: uint32(timeout.Milliseconds())}
	if err := s.worker.Attach(target, req); err != nil {
		return Result{}, fmt.Errorf("couldn't open %s: %w", target, err)
	}
	resp, err := s.exchange(&scannerv1.Request{Kind: &scannerv1.Request_Scan{Scan: req}}, timeout+grace)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrScannerEnded, err)
	}
	scan := resp.GetScan()
	if scan == nil {
		return Result{}, fmt.Errorf("%w: %w", ErrScannerEnded, errUnexpectedResponse)
	}
	if scan.GetStatus() == scannerv1.ScanStatus_SCAN_STATUS_FAILED {
		return Result{}, fmt.Errorf("couldn't scan %s: %s", target, scan.GetError())
	}
	return newResult(scan), nil
}

func (s *session) ping(timeout time.Duration) error {
	resp, err := s.exchange(&scannerv1.Request{Kind: &scannerv1.Request_Ping{Ping: &scannerv1.PingRequest{}}}, timeout)
	if err != nil {
		return err
	}
	if resp.GetPing() == nil {
		return errUnexpectedResponse
	}
	return nil
}

var errUnexpectedResponse = errors.New("the scanner sent an unexpected response")

// exchange sends the request and waits for its response. The scanner is ended
// if it takes longer than the timeout. After an error, the session is over.
func (s *session) exchange(req *scannerv1.Request, timeout time.Duration) (*scannerv1.Response, error) {
	s.id++
	req.Id = s.id

	// a scanner that is frozen doesn't read its input either
	var expired atomic.Bool
	timer := time.AfterFunc(timeout, func() {
		expired.Store(true)
		s.worker.Kill()
	})
	defer timer.Stop()

	resp, err := s.roundTrip(req)
	if expired.Load() {
		return nil, fmt.Errorf("the scanner didn't answer within %s", timeout)
	}
	if err != nil {
		return nil, s.failure(err)
	}
	if resp.GetId() != req.GetId() {
		return nil, errUnexpectedResponse
	}
	return resp, nil
}

func (s *session) roundTrip(req *scannerv1.Request) (*scannerv1.Response, error) {
	if err := writeRequest(s.worker, req); err != nil {
		return nil, err
	}
	return readResponse(s.worker)
}

// failure explains an error of the pipes with the end of the process.
func (s *session) failure(err error) error {
	select {
	case <-s.worker.Done():
		return fmt.Errorf("the scanner ended with %s", s.worker.ExitReason())
	case <-time.After(endTimeout):
		return err
	}
}
