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
	"io"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	scannerv1 "github.com/rabbitstack/fibratus/api/scanner/v1"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// fakeWorker answers the requests with handle on a goroutine of its own. It
// ends when handle returns nil, like a crash would.
type fakeWorker struct {
	*io.PipeReader
	*io.PipeWriter
	pid    uint32
	attach func(Target) error
	once   sync.Once
	end    chan struct{}
	done   chan struct{}
}

// hang makes the fake worker stop answering without ending.
var hang = new(scannerv1.Response)

func newFakeWorker(pid uint32, handle func(*scannerv1.Request) *scannerv1.Response) *fakeWorker {
	requests, stdin := io.Pipe()
	stdout, responses := io.Pipe()
	w := &fakeWorker{PipeReader: stdout, PipeWriter: stdin, pid: pid, end: make(chan struct{}), done: make(chan struct{})}
	go func() {
		<-w.end
		_ = requests.CloseWithError(io.ErrClosedPipe)
		_ = responses.CloseWithError(io.EOF)
		close(w.done)
	}()
	go func() {
		defer w.Kill()
		for {
			req, err := readRequest(requests)
			if err != nil {
				return
			}
			resp := handle(req)
			switch resp {
			case nil:
				return
			case hang:
				<-w.end
				return
			}
			if resp.Id == 0 {
				resp.Id = req.GetId()
			}
			if err := writeResponse(responses, resp); err != nil {
				return
			}
		}
	}()
	return w
}

func (w *fakeWorker) PID() uint32           { return w.pid }
func (w *fakeWorker) Kill()                 { w.once.Do(func() { close(w.end) }) }
func (w *fakeWorker) Done() <-chan struct{} { return w.done }
func (w *fakeWorker) ExitReason() string    { return "exit code 0x1" }
func (w *fakeWorker) Close() {
	w.Kill()
	<-w.done
}

func (w *fakeWorker) Attach(target Target, req *scannerv1.ScanRequest) error {
	if w.attach != nil {
		if err := w.attach(target); err != nil {
			return err
		}
	}
	req.Target = &scannerv1.ScanRequest_Data{Data: []byte(target.String())}
	return nil
}

func readRequest(r io.Reader) (*scannerv1.Request, error) {
	req := new(scannerv1.Request)
	return req, readMessage(r, req)
}

func readMessage(r io.Reader, m proto.Message) error {
	var header [headerSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	body := make([]byte, int(header[0])|int(header[1])<<8|int(header[2])<<16|int(header[3])<<24)
	if _, err := io.ReadFull(r, body); err != nil {
		return err
	}
	return proto.Unmarshal(body, m)
}

func writeResponse(w io.Writer, resp *scannerv1.Response) error {
	_, err := w.Write(frame(resp))
	return err
}

func frame(m proto.Message) []byte {
	body, err := proto.Marshal(m)
	if err != nil {
		panic(err)
	}
	n := len(body)
	return append([]byte{byte(n), byte(n >> 8), byte(n >> 16), byte(n >> 24)}, body...)
}

// scanner answers like the real program. The hooks replace single answers.
type scanner struct {
	version uint32
	load    func(*scannerv1.LoadRulesRequest) *scannerv1.Response
	scan    func(target string) *scannerv1.Response
	ping    func() *scannerv1.Response
}

func (s *scanner) handle(req *scannerv1.Request) *scannerv1.Response {
	switch kind := req.GetKind().(type) {
	case *scannerv1.Request_Hello:
		version := s.version
		if version == 0 {
			version = protocolVersion
		}
		return &scannerv1.Response{Kind: &scannerv1.Response_Hello{Hello: &scannerv1.HelloResponse{ProtocolVersion: version, EngineVersion: "1.2.3"}}}
	case *scannerv1.Request_LoadRules:
		if s.load != nil {
			return s.load(kind.LoadRules)
		}
		return rulesResponse(kind.LoadRules.GetGeneration(), len(kind.LoadRules.GetSources()))
	case *scannerv1.Request_Scan:
		if s.scan != nil {
			return s.scan(string(kind.Scan.GetData()))
		}
		return scanResponse(string(kind.Scan.GetData()))
	case *scannerv1.Request_Ping:
		if s.ping != nil {
			return s.ping()
		}
		return &scannerv1.Response{Kind: &scannerv1.Response_Ping{Ping: &scannerv1.PingResponse{}}}
	}
	return nil
}

func rulesResponse(generation uint64, rules int, errs ...*scannerv1.RuleError) *scannerv1.Response {
	return &scannerv1.Response{Kind: &scannerv1.Response_LoadRules{LoadRules: &scannerv1.LoadRulesResponse{
		Generation: generation, Rules: uint32(rules), Errors: errs,
	}}}
}

func scanResponse(rules ...string) *scannerv1.Response {
	scan := &scannerv1.ScanResponse{Status: scannerv1.ScanStatus_SCAN_STATUS_COMPLETED}
	for _, rule := range rules {
		scan.Matches = append(scan.Matches, &scannerv1.RuleMatch{Rule: rule})
	}
	return &scannerv1.Response{Kind: &scannerv1.Response_Scan{Scan: scan}}
}

// The first heartbeat clock runs forever, so it can't start inside of a bubble.
var _ = New(Config{})

// harness runs a client whose scanners are fakes. The tests run in a synctest
// bubble, so the time limits pass at once.
type harness struct {
	*Client
	starts   atomic.Int32
	unstable atomic.Int32
	mu       sync.Mutex
	workers  []*fakeWorker
}

func newHarness(t *testing.T, scanners ...*scanner) *harness {
	t.Helper()
	h := new(harness)
	h.Client = New(Config{ScanTimeout: 10 * time.Second, OnUnstable: func(error) { h.unstable.Add(1) }})
	h.Client.start = func(Config) (worker, error) {
		// the last scanner is used for all further starts
		n := int(h.starts.Add(1))
		w := newFakeWorker(uint32(n), scanners[min(n, len(scanners))-1].handle)
		h.mu.Lock()
		h.workers = append(h.workers, w)
		h.mu.Unlock()
		return w, nil
	}
	t.Cleanup(func() { require.NoError(t, h.Close()) })
	return h
}

func (h *harness) worker(i int) *fakeWorker {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.workers[i]
}

func signatures(sources ...string) []*policy.SignatureDef {
	defs := make([]*policy.SignatureDef, len(sources))
	for i, source := range sources {
		defs[i] = policy.NewSignatureDef(policy.YARASignature, "default", source, []byte("rule "+source))
	}
	return defs
}

type outcome struct {
	result Result
	err    error
}

func (h *harness) submit(t *testing.T, target Target) <-chan outcome {
	t.Helper()
	done := make(chan outcome, 1)
	require.True(t, h.Submit(&Scan{Target: target, Done: func(r Result, err error) { done <- outcome{r, err} }}))
	return done
}

func (h *harness) isRunning() bool {
	_, ok := h.IsHealthy(0)
	return ok
}

func TestClientScansInOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, &scanner{})
		// the signals before the start wait for the rules
		first := h.submit(t, Target{Path: "a"})
		second := h.submit(t, Target{PID: 7})
		h.Start()
		synctest.Wait()
		assert.Empty(t, first)

		h.Load(signatures("rules.yar"))
		o := <-first
		require.NoError(t, o.err)
		require.Len(t, o.result.Matches, 1)
		assert.Equal(t, "file a", o.result.Matches[0].Rule)
		o = <-second
		require.NoError(t, o.err)
		assert.Equal(t, "process 7", o.result.Matches[0].Rule)
		assert.True(t, h.isRunning())
		assert.EqualValues(t, 1, h.PID())
		assert.Equal(t, "1.2.3", scannerVersion.Value())
	})
}

func TestClientSkipsScannerProcess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, &scanner{})
		h.Load(signatures("rules.yar"))
		h.Start()
		synctest.Wait()

		o := <-h.submit(t, Target{PID: h.PID()})
		require.NoError(t, o.err)
		assert.Empty(t, o.result.Matches, "its memory contains the rules")
	})
}

func TestClientSubmit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, &scanner{})
		scan := func(target Target) bool { return h.Submit(&Scan{Target: target, Done: func(Result, error) {}}) }
		start := time.Now()

		assert.True(t, scan(Target{PID: 7, StartTime: start}))
		assert.False(t, scan(Target{PID: 7, StartTime: start}), "one scan covers both signals")
		assert.True(t, scan(Target{PID: 7, StartTime: start.Add(time.Hour)}), "another process")
		assert.True(t, scan(Target{Path: "a"}))
		assert.False(t, scan(Target{Path: "a"}), "one scan covers both writes")

		dropped := droppedSignals.Value()
		for range queueSize - 1 {
			require.True(t, scan(Target{Data: []byte("x")}), "contents are never the same")
		}
		assert.False(t, scan(Target{Data: []byte("x")}), "the queue is full")
		assert.False(t, scan(Target{Path: "b"}))
		assert.True(t, scan(Target{PID: 8}), "many files don't keep processes from being scanned")
		assert.Equal(t, dropped+2, droppedSignals.Value())

		h.Load(signatures("rules.yar"))
		h.Start()
		synctest.Wait()
		assert.True(t, scan(Target{PID: 7, StartTime: start}), "the process was scanned")
		assert.True(t, scan(Target{Path: "a"}), "the file was scanned")
		assert.True(t, scan(Target{Path: "b"}), "a dropped signal doesn't count as waiting")
	})
}

func TestClientPacesProcessScans(t *testing.T) {
	var tests = []struct {
		name     string
		target   Target
		duration time.Duration
		fails    bool
		rest     time.Duration
	}{
		{"short scan", Target{PID: 7}, time.Millisecond, false, minRest},
		{"longer scan", Target{PID: 7}, 500 * time.Millisecond, false, 5 * time.Second},
		{"very long scan", Target{PID: 7}, 9 * time.Second, false, maxRest},
		{"failed scan", Target{PID: 7}, 0, true, 0},
		{"file", Target{Path: "a"}, 500 * time.Millisecond, false, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness(t, &scanner{scan: func(string) *scannerv1.Response {
					resp := scanResponse()
					resp.GetScan().DurationMs = uint32(tt.duration.Milliseconds())
					return resp
				}})
				h.Load(signatures("rules.yar"))
				h.Start()
				synctest.Wait()
				if tt.fails {
					h.worker(0).attach = func(Target) error { return errors.New("access denied") }
				}

				<-h.submit(t, tt.target)
				synctest.Wait()
				start := time.Now()
				second := h.submit(t, tt.target)
				synctest.Wait()
				if tt.rest > 0 {
					require.Empty(t, second, "the process was just scanned")
					assert.False(t, h.Submit(&Scan{Target: tt.target}), "the scan that waits covers this signal")
					other := h.submit(t, Target{PID: 8})
					synctest.Wait()
					assert.Len(t, other, 1, "other processes don't wait")
				}
				<-second
				assert.Equal(t, tt.rest, time.Since(start))
			})
		})
	}
}

func TestClientForgetsRestingProcesses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, &scanner{})
		h.Load(signatures("rules.yar"))
		h.Start()
		for pid := range uint32(10) {
			<-h.submit(t, Target{PID: 100 + pid})
		}
		time.Sleep(maxRest)
		<-h.submit(t, Target{PID: 200})
		synctest.Wait()
		h.mu.Lock()
		defer h.mu.Unlock()
		assert.Len(t, h.resting, 1)
	})
}

func TestClientSurvivesScanner(t *testing.T) {
	crash := func(string) *scannerv1.Response { return nil }
	var tests = []struct {
		name    string
		scanner *scanner
		err     string
		after   time.Duration
	}{
		{"crash", &scanner{scan: crash}, "exit code 0x1", 0},
		{"no answer", &scanner{scan: func(string) *scannerv1.Response { return hang }}, "didn't answer within 15s", 15 * time.Second},
		{"response to another request", &scanner{scan: func(string) *scannerv1.Response {
			resp := scanResponse("a")
			resp.Id = 99
			return resp
		}}, "unexpected response", 0},
		{"response of another kind", &scanner{scan: func(string) *scannerv1.Response {
			return rulesResponse(1, 1)
		}}, "unexpected response", 0},
		{"empty response", &scanner{scan: func(string) *scannerv1.Response { return &scannerv1.Response{} }}, "unexpected response", 0},
		{"response that is too large", &scanner{scan: func(string) *scannerv1.Response {
			return scanResponse(slices.Repeat([]string{"rule"}, maxResponseSize)...)
		}}, "the limit is 262144", time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness(t, tt.scanner, &scanner{})
				h.Load(signatures("rules.yar"))
				h.Start()

				start := time.Now()
				bad := h.submit(t, Target{Path: "bad"})
				good := h.submit(t, Target{Path: "good"})
				o := <-bad
				require.ErrorIs(t, o.err, ErrScannerEnded)
				require.ErrorContains(t, o.err, tt.err)
				assert.Equal(t, tt.after, time.Since(start))
				assert.Empty(t, o.result)

				// the other signal survives, and the bad one isn't repeated
				o = <-good
				require.NoError(t, o.err)
				assert.Equal(t, "file good", o.result.Matches[0].Rule)
				assert.EqualValues(t, 2, h.starts.Load())
				assert.EqualValues(t, 2, h.PID())
			})
		})
	}
}

func TestClientNoticesIdleScanner(t *testing.T) {
	var tests = []struct {
		name    string
		scanner *scanner
		end     func(h *harness)
		after   time.Duration
	}{
		{"killed", &scanner{}, func(h *harness) { h.worker(0).Kill() }, 0},
		{"frozen", &scanner{ping: func() *scannerv1.Response { return hang }}, func(*harness) {}, 20 * time.Second},
		{"wrong answer", &scanner{ping: func() *scannerv1.Response { return scanResponse() }}, func(*harness) {}, 10 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := newHarness(t, tt.scanner, &scanner{})
				h.Load(signatures("rules.yar"))
				h.Start()
				synctest.Wait()
				tt.end(h)

				time.Sleep(tt.after)
				synctest.Wait()
				assert.EqualValues(t, 2, h.starts.Load())
				o := <-h.submit(t, Target{Path: "a"})
				require.NoError(t, o.err)
				assert.Len(t, o.result.Matches, 1)
			})
		})
	}
}

func TestClientReportsFailedTargets(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, &scanner{scan: func(target string) *scannerv1.Response {
			resp := scanResponse()
			resp.GetScan().Status = scannerv1.ScanStatus_SCAN_STATUS_FAILED
			resp.GetScan().Error = "it is locked"
			return resp
		}})
		h.Load(signatures("rules.yar"))
		h.Start()

		o := <-h.submit(t, Target{Path: "a"})
		require.ErrorContains(t, o.err, "couldn't scan file a: it is locked")
		require.NotErrorIs(t, o.err, ErrScannerEnded)

		h.worker(0).attach = func(Target) error { return errors.New("it is gone") }
		o = <-h.submit(t, Target{PID: 7})
		require.ErrorContains(t, o.err, "couldn't open process 7: it is gone")
		require.NotErrorIs(t, o.err, ErrScannerEnded)
		assert.EqualValues(t, 1, h.starts.Load())
	})
}

func TestClientCountsTimeouts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, &scanner{scan: func(target string) *scannerv1.Response {
			resp := scanResponse("found in time")
			resp.GetScan().Status = scannerv1.ScanStatus_SCAN_STATUS_TIMED_OUT
			return resp
		}})
		h.Load(signatures("rules.yar"))
		h.Start()

		before := timeouts.Value()
		o := <-h.submit(t, Target{Path: "a"})
		require.NoError(t, o.err)
		assert.True(t, o.result.TimedOut)
		assert.Len(t, o.result.Matches, 1)
		assert.Equal(t, before+1, timeouts.Value())
	})
}

func TestClientDelaysRestarts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, &scanner{version: protocolVersion, load: func(*scannerv1.LoadRulesRequest) *scannerv1.Response { return nil }})
		h.Load(signatures("rules.yar"))
		h.Start()
		synctest.Wait()

		// the first start, and as many restarts as are allowed at once
		assert.EqualValues(t, 1+maxRestarts, h.starts.Load())
		assert.EqualValues(t, 1, h.unstable.Load())
		reason, healthy := h.IsHealthy(0)
		assert.False(t, healthy)
		assert.Contains(t, reason, "exit code 0x1")
		assert.Zero(t, h.PID())

		time.Sleep(3 * defaultTiming.restartDelay)
		synctest.Wait()
		assert.EqualValues(t, 1+maxRestarts+3, h.starts.Load())
		assert.EqualValues(t, 1, h.unstable.Load(), "one report for all of them")
	})
}

func TestRestartHistory(t *testing.T) {
	var h restartHistory
	now := time.Now()
	for range maxRestarts {
		delayed, first := h.add(now)
		assert.False(t, delayed)
		assert.False(t, first)
	}
	delayed, first := h.add(now.Add(time.Minute))
	assert.True(t, delayed)
	assert.True(t, first)
	delayed, first = h.add(now.Add(2 * time.Minute))
	assert.True(t, delayed)
	assert.False(t, first)

	// the first restarts are too old to count
	delayed, _ = h.add(now.Add(restartWindow + time.Second))
	assert.False(t, delayed)
	assert.Len(t, h.times, 3)
}

func TestClientUnavailable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, &scanner{version: protocolVersion + 1})
		h.Load(signatures("rules.yar"))
		waiting := h.submit(t, Target{Path: "a"})
		h.Start()

		o := <-waiting
		require.ErrorIs(t, o.err, ErrUnavailable)
		assert.False(t, h.Submit(&Scan{Target: Target{Path: "b"}}))
		time.Sleep(time.Hour)
		assert.EqualValues(t, 1, h.starts.Load(), "another start can't help")
		assert.False(t, h.isRunning())
	})
}

func TestClientReloadsRules(t *testing.T) {
	broken := &scannerv1.RuleError{SourceId: "b.yar", Line: 3, Message: "syntax error"}

	t.Run("new rules", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var loads []uint64
			h := newHarness(t, &scanner{load: func(req *scannerv1.LoadRulesRequest) *scannerv1.Response {
				loads = append(loads, req.GetGeneration())
				return rulesResponse(req.GetGeneration(), 1, broken)
			}})
			h.Load(signatures("a.yar"))
			h.Start()
			synctest.Wait()
			h.Load(signatures("a.yar", "b.yar"))
			synctest.Wait()
			assert.Equal(t, []uint64{1, 2}, loads)
			assert.EqualValues(t, 1, failedRules.Value())
			assert.EqualValues(t, 1, loadedRules.Value())
		})
	})

	t.Run("all rules removed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newHarness(t, &scanner{})
			h.Load(signatures("a.yar"))
			h.Start()
			synctest.Wait()
			h.Load(nil)
			synctest.Wait()
			// nothing can match, so the scan is skipped
			o := <-h.submit(t, Target{Path: "a"})
			require.NoError(t, o.err)
			assert.Empty(t, o.result.Matches)
		})
	})

	t.Run("no new rule compiles", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var loads []uint64
			var inUse uint64
			load := func(req *scannerv1.LoadRulesRequest) *scannerv1.Response {
				loads = append(loads, req.GetGeneration())
				if req.GetGeneration() == 1 {
					inUse = 1
					return rulesResponse(1, 1)
				}
				if inUse == 1 {
					return rulesResponse(1, 1, broken)
				}
				return rulesResponse(req.GetGeneration(), 0, broken)
			}
			h := newHarness(t, &scanner{load: load})
			h.Load(signatures("a.yar"))
			h.Start()
			synctest.Wait()
			h.Load(signatures("b.yar"))
			synctest.Wait()
			assert.Equal(t, []uint64{1, 2}, loads)

			// a new scanner gets the rules that worked
			inUse = 0
			h.worker(0).Kill()
			synctest.Wait()
			assert.Equal(t, []uint64{1, 2, 1}, loads)
			o := <-h.submit(t, Target{Path: "a"})
			assert.Len(t, o.result.Matches, 1)
		})
	})

	t.Run("new rules end the scanner", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			h := newHarness(t, &scanner{load: func(req *scannerv1.LoadRulesRequest) *scannerv1.Response {
				if req.GetGeneration() == 2 {
					return nil
				}
				return rulesResponse(req.GetGeneration(), 1)
			}})
			h.Load(signatures("a.yar"))
			h.Start()
			synctest.Wait()
			h.Load(signatures("b.yar"))
			synctest.Wait()
			assert.EqualValues(t, 2, h.starts.Load())
			o := <-h.submit(t, Target{Path: "a"})
			assert.Len(t, o.result.Matches, 1)
		})
	})
}

func TestClientClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHarness(t, &scanner{scan: func(string) *scannerv1.Response { return hang }})
		h.Load(signatures("rules.yar"))
		h.Start()
		running := h.submit(t, Target{Path: "a"})
		synctest.Wait()

		start := time.Now()
		require.NoError(t, h.Close())
		assert.Zero(t, time.Since(start))
		assert.Empty(t, running, "the scan isn't to blame")
		assert.True(t, h.IsTerminated())
		assert.False(t, h.Submit(&Scan{Target: Target{Path: "b"}}))
		assert.EqualValues(t, 1, h.starts.Load())
	})
	t.Run("without start", func(t *testing.T) {
		require.NoError(t, New(Config{}).Close())
	})
}

func TestClientIsNeverRestartedBySupervisor(t *testing.T) {
	c := New(Config{})
	assert.False(t, c.IsTimeoutEnabled())
	assert.Equal(t, health.YARAScanner, c.WatchdogID())
	require.NoError(t, health.NewSupervisor(health.Config{}).Register(c, health.Options{}))
}
