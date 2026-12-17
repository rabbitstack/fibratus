//go:build windows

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

package ruleengine

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/util/testutil"
	"github.com/stretchr/testify/require"
)

// countingAlerts counts the alerts and drops them, so the benchmarks
// don't measure the alert sender.
type countingAlerts struct{ n atomic.Int64 }

func (a *countingAlerts) SendAlert(alertsender.Alert) { a.n.Add(1) }

func benchEngine(b *testing.B, p policy.Provider) (*RuleEngine, *countingAlerts) {
	b.Helper()
	alerts := &countingAlerts{}
	e := NewRuleEngine(config.RulesConfig{Enabled: true}, nil, WithProviders(p), WithAlertSender(alerts))
	b.Cleanup(e.Stop)
	require.NoError(b, e.Start(context.Background(), make(chan struct{})))
	return e, alerts
}

// BenchmarkEngineShippedRules runs the events that none of the shipped rules match,
// which is by far the most common outcome on a live host.
func BenchmarkEngineShippedRules(b *testing.B) {
	b.ReportAllocs()
	p := policy.NewDirProvider([]string{"../../rules/*.yml"}, []string{"../../rules/macros/macros.yml"})
	e, alerts := benchEngine(b, p)
	require.Greater(b, e.GetRuleSet().Len(), 100)

	ps := func(name string) testutil.EventOption {
		return testutil.WithPS(testutil.MakePS(859, name))
	}
	evts := []*event.Event{
		makeEvent(event.Connect, 859, ps("cmd.exe"), testutil.WithParams(
			event.NewParam(params.NetDport, params.Uint16, params.U16(443)),
			event.NewParam(params.NetSport, params.Uint16, params.U16(43123)),
			event.NewParam(params.NetSIP, params.IPv4, params.IPAddr(net.ParseIP("127.0.0.1"))),
			event.NewParam(params.NetDIP, params.IPv4, params.IPAddr(net.ParseIP("216.58.201.174"))))),
		makeEvent(event.CreateProcess, 859, ps("powershell.exe"), testutil.WithParams(
			event.NewParam(params.ProcessID, params.PID, params.U32(2323)),
			event.NewParam(params.ProcessParentID, params.PID, params.U32(8390)),
			event.NewParam(params.ProcessName, params.String, params.Str("spotify.exe")),
			event.NewParam(params.Cmdline, params.String, params.Str(`C:\Users\admin\AppData\Roaming\Spotify\Spotify.exe --type=crashpad-handler /prefetch:7`)),
			event.NewParam(params.Exe, params.String, params.Str(`C:\Users\admin\AppData\Roaming\Spotify\Spotify.exe`)))),
		makeEvent(event.CreateFile, 859, ps("powershell.exe"), testutil.WithParams(
			event.NewParam(params.FilePath, params.Path, params.Str(`C:\Users\admin\Documents\report.docx`)))),
		makeEvent(event.WriteFile, 859, ps("chrome.exe"), testutil.WithParams(
			event.NewParam(params.FilePath, params.Path, params.Str(`C:\Users\admin\AppData\Local\Temp\a.tmp`)))),
		makeEvent(event.RegSetValue, 859, ps("svchost.exe"), testutil.WithParams(
			event.NewParam(params.RegPath, params.Key, params.Str(`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\x`)))),
		makeEvent(event.LoadModule, 859, ps("explorer.exe"), testutil.WithParams(
			event.NewParam(params.ModulePath, params.Path, params.Str(`C:\Windows\System32\kernel32.dll`)))),
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = e.HandleEvent(evts[i%len(evts)])
	}
	b.StopTimer()
	require.Zero(b, alerts.n.Load())
}

// BenchmarkEngineMatch measures the rule match path including the alert
// construction and the rule set listener notification.
func BenchmarkEngineMatch(b *testing.B) {
	b.ReportAllocs()
	p := &fakeProvider{policies: []*policy.Policy{behaviour("p",
		def("bait", "evt.name = 'CreateProcess' and ps.name = 'evil.exe'"),
		def("other", "evt.name = 'CreateFile' and file.extension = '.locked'"),
	)}}
	e, alerts := benchEngine(b, p)
	evt := makeEvent(event.CreateProcess, 7, testutil.WithPS(testutil.MakePS(7, "evil.exe")))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = e.HandleEvent(evt)
	}
	b.StopTimer()
	require.EqualValues(b, b.N, alerts.n.Load())
}

// BenchmarkEngineSequence drives sequence rules through the engine, so the cost
// includes the rule dispatch, the sequence state machine and the alert on a match.
func BenchmarkEngineSequence(b *testing.B) {
	const pairs = 1024
	seq := `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| by ps.pid
		  |evt.name = 'CreateFile'| by ps.pid`

	b.Run("match", func(b *testing.B) {
		b.ReportAllocs()
		e, alerts := benchEngine(b, &fakeProvider{policies: []*policy.Policy{behaviour("p", def("seq", seq))}})
		seeds := make([]*event.Event, pairs)
		ends := make([]*event.Event, pairs)
		for i := range seeds {
			pid := uint32(i + 1)
			seeds[i] = makeEvent(event.CreateProcess, pid)
			ends[i] = makeEvent(event.CreateFile, pid, testutil.WithOffset(time.Millisecond))
		}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			j := i % pairs
			_ = e.HandleEvent(seeds[j])
			_ = e.HandleEvent(ends[j])
		}
		b.StopTimer()
		require.EqualValues(b, b.N, alerts.n.Load())
	})

	b.Run("no match", func(b *testing.B) {
		b.ReportAllocs()
		e, alerts := benchEngine(b, &fakeProvider{policies: []*policy.Policy{behaviour("p", def("seq", seq))}})
		evts := []*event.Event{makeEvent(event.RegSetValue, 1), makeEvent(event.LoadModule, 1), makeEvent(event.CreateFile, 1)}
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = e.HandleEvent(evts[i%len(evts)])
		}
		b.StopTimer()
		require.Zero(b, alerts.n.Load())
	})
}

// BenchmarkEngineSequenceBound drives sequences whose steps reference the fields
// of the previously matched events through aliases.
func BenchmarkEngineSequenceBound(b *testing.B) {
	const (
		pairs = 1024
		sid   = "S-1-5-21"
		two   = `
			sequence
			  maxspan 1m
			  |evt.name = 'CreateProcess'| as e1
			  |evt.name = 'CreateFile' and ps.sid = $e1.ps.sid|`
		three = `
			sequence
			  maxspan 1m
			  |evt.name = 'CreateProcess'| as e1
			  |evt.name = 'CreateFile' and ps.sid = $e1.ps.sid| as e2
			  |evt.name = 'Connect' and ps.sid = $e2.ps.sid and ps.name = $e1.ps.name|`
	)

	// chain builds the pid-distinct events with the given sid on the last step.
	chain := func(types []event.Type, lastSID string) [][]*event.Event {
		chains := make([][]*event.Event, pairs)
		for i := range chains {
			pid := uint32(i + 1)
			for k, typ := range types {
				s := sid
				if k == len(types)-1 {
					s = lastSID
				}
				opts := []testutil.EventOption{
					testutil.WithOffset(time.Duration(k) * time.Millisecond),
					testutil.WithPS(testutil.MakePS(pid, "p.exe", testutil.PSSID(s))),
				}
				if typ == event.Connect {
					opts = append(opts, testutil.WithParams(
						event.NewParam(params.NetDIP, params.IPv4, params.IPAddr(net.ParseIP("10.0.0.1"))),
						event.NewParam(params.NetDport, params.Uint16, params.U16(443))))
				}
				chains[i] = append(chains[i], testutil.MakeEvent(typ, append(opts, testutil.WithPID(pid))...))
			}
		}
		return chains
	}

	complete := func(b *testing.B, cond string, types []event.Type) {
		b.ReportAllocs()
		e, alerts := benchEngine(b, &fakeProvider{policies: []*policy.Policy{behaviour("p", def("seq", cond))}})
		chains := chain(types, sid)
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			for _, evt := range chains[i%pairs] {
				_ = e.HandleEvent(evt)
			}
		}
		b.StopTimer()
		require.EqualValues(b, b.N, alerts.n.Load())
	}

	b.Run("match", func(b *testing.B) {
		complete(b, two, []event.Type{event.CreateProcess, event.CreateFile})
	})

	b.Run("three steps", func(b *testing.B) {
		complete(b, three, []event.Type{event.CreateProcess, event.CreateFile, event.Connect})
	})

	// the pending chain stays, since the bound condition never holds
	b.Run("mismatch", func(b *testing.B) {
		b.ReportAllocs()
		e, alerts := benchEngine(b, &fakeProvider{policies: []*policy.Policy{behaviour("p", def("seq", two))}})
		chains := chain([]event.Type{event.CreateProcess, event.CreateFile}, "S-1-5-99")
		_ = e.HandleEvent(chains[0][0])
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_ = e.HandleEvent(chains[i%pairs][1])
		}
		b.StopTimer()
		require.Zero(b, alerts.n.Load())
	})
}
