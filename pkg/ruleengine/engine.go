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
	"expvar"
	"fmt"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	semver "github.com/hashicorp/go-version"
	"github.com/rabbitstack/fibratus/pkg/alertsender"
	"github.com/rabbitstack/fibratus/pkg/config"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/health"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/probe"
	"github.com/rabbitstack/fibratus/pkg/probehandlers"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/rabbitstack/fibratus/pkg/util/hostname"
	"github.com/rabbitstack/fibratus/pkg/util/version"
	log "github.com/sirupsen/logrus"
)

const (
	// heartbeatFastInterval is the heartbeat period after the engine
	// starts or the rules are reloaded
	heartbeatFastInterval = time.Minute
	// heartbeatSlowInterval is the heartbeat period once the fast beats are sent
	heartbeatSlowInterval = 10 * time.Minute
	// heartbeatFastBeats is the number of heartbeats sent at the fast period
	heartbeatFastBeats = 5
)

var (
	ruleMatches   = expvar.NewMap("rules.matches")
	eventsMatched = expvar.NewInt("rules.events.matched")
	reloads       = expvar.NewInt("rules.reloads")
	reloadFails   = expvar.NewInt("rules.reload.errors")
	heartbeatsOut = expvar.NewInt("rules.heartbeats")
)

// AlertSender delivers the alerts of the matched rules. It must not block,
// and it must copy the events if it keeps them past the call.
type AlertSender interface {
	SendAlert(alert alertsender.Alert)
}

// Heartbeat describes the state of the rule engine. It is sent periodically
// to tell that the engine is alive and which rules it is running.
type Heartbeat struct {
	// Time is the heartbeat time.
	Time time.Time
	// Hostname is the name of the host the engine runs on.
	Hostname string
	// NumberRules is the number of the rules in the current rule set.
	NumberRules int
	// NumberFailedRules is the number of the rules that couldn't be added to
	// the current rule set, such as those that don't compile.
	NumberFailedRules int
	// Policies describes the policies of the current rule set.
	Policies []HeartbeatPolicy
}

// HeartbeatPolicy summarizes the policy in the heartbeat.
type HeartbeatPolicy struct {
	Name    string
	Source  string
	Version string
	// Rules is the number of the active rules coming from the policy.
	Rules int
}

// HeartbeatSender delivers the engine heartbeats.
type HeartbeatSender interface {
	SendHeartbeat(h *Heartbeat) error
}

// logHeartbeatSender is the default heartbeat sender, which only logs the heartbeat.
type logHeartbeatSender struct{}

func (logHeartbeatSender) SendHeartbeat(h *Heartbeat) error {
	log.Debugf("rule engine heartbeat: rules=%d failed=%d policies=%d",
		h.NumberRules, h.NumberFailedRules, len(h.Policies))
	return nil
}

// RulesetLoadedFunc is invoked each time the engine loads the rule set. The
// error describes the macros and rules that failed to load, and are missing
// from the rule set.
type RulesetLoadedFunc func(rs *rules.RuleSet, err error)

// EngineOption customizes the engine.
type EngineOption func(*RuleEngine)

// WithProviders sets the providers that supply the policies. By default,
// the policies are loaded from the rule and macro paths from the configuration.
func WithProviders(providers ...policy.Provider) EngineOption {
	return func(e *RuleEngine) { e.policyProviders = providers }
}

// WithModel sets the model that creates the evaluators of the fields
// the rules reference. By default, it is the model of the rules.
func WithModel(model eval.Model) EngineOption {
	return func(e *RuleEngine) { e.model = model }
}

// WithAlertSender sets the sender of the rule alerts.
func WithAlertSender(sender AlertSender) EngineOption {
	return func(e *RuleEngine) { e.alertSender = sender }
}

// WithRuleSetOptions sets the options for the rule sets the engine builds.
func WithRuleSetOptions(opts ...rules.Option) EngineOption {
	return func(e *RuleEngine) { e.rsOpts = append(e.rsOpts, opts...) }
}

// WithRuleFilters adds the filters the rules have to pass to be loaded, in
// addition to the enabled and the engine version filters.
func WithRuleFilters(filters ...policy.RuleFilter) EngineOption {
	return func(e *RuleEngine) { e.ruleFilters = append(e.ruleFilters, filters...) }
}

// WithMacroFilters adds the filters the macros have to pass to be loaded.
func WithMacroFilters(filters ...policy.MacroFilter) EngineOption {
	return func(e *RuleEngine) { e.macroFilters = append(e.macroFilters, filters...) }
}

// WithRuleSetListeners adds the listeners notified of the matches of
// every rule set the engine loads.
func WithRuleSetListeners(listeners ...rules.RuleSetListener) EngineOption {
	return func(e *RuleEngine) { e.rulesetListeners = append(e.rulesetListeners, listeners...) }
}

// WithSupervisor has the supervisor watch the policy reloads. It is optional.
func WithSupervisor(s *health.Supervisor) EngineOption {
	return func(e *RuleEngine) { e.supervisor = s }
}

// WithHeartbeatSender sets the heartbeat sender.
func WithHeartbeatSender(sender HeartbeatSender) EngineOption {
	return func(e *RuleEngine) { e.heartbeat = sender }
}

// WithHeartbeatIntervals sets the heartbeat periods. The fast period is used
// for the first beats after the engine starts or the rules are reloaded.
func WithHeartbeatIntervals(fast, slow time.Duration) EngineOption {
	return func(e *RuleEngine) { e.heartbeatFast, e.heartbeatSlow = fast, slow }
}

// RuleEngine owns the lifecycle of the rule set. The rule set is built from the
// policies the providers supply, applied to the event source, and replaced as a
// whole each time the policies change. The macros and rules that fail to load
// are reported and left out, so a single broken rule doesn't disable the others.
// A rule set the event source rejects never replaces the working one.
//
// The engine listens to the matches of the rule sets it builds. On a match, it
// tags the events of the match, has the probe run the actions that the rule
// declares and sends the alert. While it runs, the engine reloads the policies in a goroutine
// when the providers report changes, or when it is asked to, and periodically
// sends the heartbeats.
type RuleEngine struct {
	// RWMutex guards the rule set loaded callback
	sync.RWMutex
	// reloadMu serializes the rule set replacements
	reloadMu sync.Mutex

	cfg         config.RulesConfig
	probe       *probe.Probe
	model       eval.Model
	rsOpts      []rules.Option
	alertSender AlertSender

	policyProviders []policy.Provider
	policyLoader    *policy.Loader
	policyOpts      policy.LoadOptions
	ruleFilters     []policy.RuleFilter
	macroFilters    []policy.MacroFilter

	currentRuleSet   atomic.Pointer[rules.RuleSet]
	rulesLoaded      RulesetLoadedFunc
	rulesetListeners []rules.RuleSetListener

	heartbeat      HeartbeatSender
	heartbeatFast  time.Duration
	heartbeatSlow  time.Duration
	heartbeatReset chan struct{}
	hostname       string

	supervisor *health.Supervisor
	watchdog   reloadWatchdog

	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewRuleEngine creates the rule engine that applies the rule sets to the
// given event source, which may be nil. Call Start to load the rules and
// begin watching the policy providers.
func NewRuleEngine(cfg config.RulesConfig, p *probe.Probe, opts ...EngineOption) *RuleEngine {
	engine := &RuleEngine{
		cfg:            cfg,
		probe:          p,
		heartbeat:      logHeartbeatSender{},
		heartbeatFast:  heartbeatFastInterval,
		heartbeatSlow:  heartbeatSlowInterval,
		heartbeatReset: make(chan struct{}, 1),
	}
	engine.hostname = hostname.Get()
	engine.watchdog.InitHeartbeat(health.RulePolicy)
	for _, opt := range opts {
		opt(engine)
	}
	if len(engine.policyProviders) == 0 {
		engine.policyProviders = []policy.Provider{policy.NewDirProvider(cfg.RulePaths, cfg.MacroPaths)}
	}
	engine.policyLoader = policy.NewLoader(engine.policyProviders...)
	return engine
}

// Start sets up the rule and macro filters, loads the policies, and spins up
// the goroutines that reload the policies and send the heartbeats. Finally, it
// starts the policy providers, so the changes they report are handled by the
// reload goroutine. The policies are also reloaded when a signal arrives on
// the reload channel, which may be nil. The engine stops when the context is
// cancelled or Stop is called. If the rule set can't be applied to the event
// source, the engine doesn't start.
func (e *RuleEngine) Start(ctx context.Context, reloadChan <-chan struct{}) error {
	var engineVersion *semver.Version
	if !version.IsDev() {
		engineVersion = version.Sem()
	}

	ruleFilters := []policy.RuleFilter{policy.EnabledRuleFilter, rules.NewEngineVersionFilter(engineVersion)}
	e.policyOpts = policy.LoadOptions{
		RuleFilters:  append(ruleFilters, e.ruleFilters...),
		MacroFilters: e.macroFilters,
	}

	if err := e.LoadPolicies(true); err != nil {
		return fmt.Errorf("failed to load policies: %w", err)
	}

	if e.supervisor != nil {
		if err := e.supervisor.Register(&e.watchdog, health.Options{}); err != nil {
			return fmt.Errorf("unable to register the reload watchdog: %w", err)
		}
	}

	ctx, e.cancel = context.WithCancel(ctx)

	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		e.reloadLoop(ctx, reloadChan)
	}()

	e.startSendHeartbeats(ctx)

	// a provider that can't watch for changes still served the policies,
	// so the engine keeps running with the rules it loaded
	for _, provider := range e.policyProviders {
		if err := provider.Start(); err != nil {
			log.Errorf("unable to start %s policy provider: %v", provider.Type(), err)
		}
	}

	return nil
}

// Stop stops the goroutines and closes the policy providers.
func (e *RuleEngine) Stop() {
	e.watchdog.MarkTerminated()
	if e.cancel != nil {
		e.cancel()
	}
	if err := e.policyLoader.Close(); err != nil {
		log.Errorf("unable to close policy providers: %v", err)
	}
	e.wg.Wait()
}

// reloadLoop reloads the policies when the providers report new policies
// or when the reload signal arrives. A panic while reloading is logged,
// and doesn't stop the loop.
func (e *RuleEngine) reloadLoop(ctx context.Context, reloadChan <-chan struct{}) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-reloadChan:
			log.Info("reload signal received")
		case <-e.policyLoader.NewPolicyReady():
			log.Info("new policies are ready")
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Errorf("panic while trying to reload policies: %v\n%s", r, debug.Stack())
				}
			}()
			if err := e.ReloadPolicies(true); err != nil {
				log.Errorf("failed to reload policies: %v", err)
			}
		}()
	}
}

// ReloadPolicies reloads the policies from the providers and replaces the
// rule set. The engine keeps the current rule set if reloading fails.
func (e *RuleEngine) ReloadPolicies(sendLoadedReport bool) error {
	log.Info("reloading policies")
	return e.LoadPolicies(sendLoadedReport)
}

// LoadPolicies loads the policies from all providers, builds the rule set,
// applies it to the event source and replaces the current one. The macros and
// rules that fail to load are logged and left out of the rule set. If the event
// source rejects the rule set, the current one stays in place. If
// sendLoadedReport is set, the heartbeat is sent right away, and the heartbeat
// period restarts.
func (e *RuleEngine) LoadPolicies(sendLoadedReport bool) error {
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()
	e.watchdog.begin()
	defer e.watchdog.end()

	opts := []rules.Option{rules.WithMatchAll(e.cfg.MatchAll)}
	rs := rules.NewRuleSet(e.model, append(opts, e.rsOpts...)...)

	err := rs.LoadPolicies(e.policyLoader, e.policyOpts)
	if err != nil {
		log.Errorf("error while loading policies: %v", err)
	}

	e.RLock()
	loaded := e.rulesLoaded
	e.RUnlock()
	if loaded != nil {
		loaded(rs, err)
	}

	for _, listener := range e.rulesetListeners {
		rs.AddListener(listener)
	}
	// the engine is notified about every rule that matches
	rs.AddListener(e)

	// the event source narrows down the events to those the rules need
	if e.probe != nil {
		if err := e.probe.ApplyRuleSet(rs); err != nil {
			reloadFails.Add(1)
			return fmt.Errorf("unable to apply the rule set: %w", err)
		}
	}

	e.currentRuleSet.Store(rs)
	reloads.Add(1)
	log.Infof("rule set loaded: %s", rs)

	if sendLoadedReport {
		select {
		case e.heartbeatReset <- struct{}{}:
		default:
		}
	}

	return nil
}

// startSendHeartbeats sends the heartbeats. The first beats are sent at the fast
// period, and the following at the slow one. The load of the rule set sends the
// heartbeat immediately, and restarts the fast period.
func (e *RuleEngine) startSendHeartbeats(ctx context.Context) {
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()

		beats := heartbeatFastBeats
		ticker := time.NewTicker(e.heartbeatFast)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-e.heartbeatReset:
				beats = heartbeatFastBeats
				ticker.Reset(e.heartbeatFast)
				e.sendHeartbeat()
			case <-ticker.C:
				e.sendHeartbeat()
				if beats > 0 {
					beats--
					if beats == 0 {
						ticker.Reset(e.heartbeatSlow)
					}
				}
			}
		}
	}()
}

// sendHeartbeat sends the heartbeat about the current rule set. A panic is logged,
// so it doesn't stop the loop.
func (e *RuleEngine) sendHeartbeat() {
	defer func() {
		if r := recover(); r != nil {
			log.Errorf("panic while trying to send heartbeat: %v\n%s", r, debug.Stack())
		}
	}()
	rs := e.GetRuleSet()

	hb := &Heartbeat{
		Time:              time.Now(),
		Hostname:          e.hostname,
		NumberRules:       rs.Len(),
		NumberFailedRules: rs.NumFailed(),
	}
	for _, p := range rs.GetPolicies() {
		hp := HeartbeatPolicy{Name: p.Name, Source: p.Source, Version: p.Version}
		for _, r := range rs.GetRules() {
			if r.Policy == p {
				hp.Rules++
			}
		}
		hb.Policies = append(hb.Policies, hp)
	}

	if err := e.heartbeat.SendHeartbeat(hb); err != nil {
		log.Errorf("unable to send heartbeat: %v", err)
		return
	}
	heartbeatsOut.Add(1)
}

// SetRulesetLoadedCallback sets the function called each time the engine
// loads the rule set.
func (e *RuleEngine) SetRulesetLoadedCallback(cb RulesetLoadedFunc) {
	e.Lock()
	defer e.Unlock()
	e.rulesLoaded = cb
}

// GetRuleSet returns the current rule set. Since the rule set is replaced
// when the rules change, the consumers should never hold on to it.
func (e *RuleEngine) GetRuleSet() *rules.RuleSet { return e.currentRuleSet.Load() }

// ID returns the rule engine handler identifier.
func (e *RuleEngine) ID() probehandlers.ID { return probehandlers.RuleEngine }

// HandleEvent evaluates the event against the current rule set.
func (e *RuleEngine) HandleEvent(evt *event.Event) error {
	rs := e.GetRuleSet()
	if rs.Len() == 0 {
		return nil
	}
	if rs.Evaluate(evt) {
		eventsMatched.Add(1)
	}
	return nil
}

// RuleMatch implements the rules.RuleSetListener interface. It has the probe
// run the actions of the rule, and sends the alert. The actions run first, so
// the response isn't delayed by the alert. It always returns true, so the other
// listeners are notified as well.
func (e *RuleEngine) RuleMatch(rule *rules.Rule, events []*event.Event) bool {
	name := rule.Name
	ruleMatches.Add(name, 1)
	log.Debugf("[%s] rule matched", name)

	// the probe runs the built-in actions even if the rule declares none
	if e.probe != nil {
		e.probe.HandleActions(rule, events)
	}

	newAlert := func() alertsender.Alert {
		text := rule.Program().InterpolateFields(events)
		return alertsender.NewAlertWithOps(
			rule.Name,
			text,
			string(rule.ID),
			alertsender.WithSeverity(alertsender.ParseSeverityFromString(rule.Severity)),
			alertsender.WithTags(rule.Tags),
			alertsender.WithLabels(rule.Labels),
			alertsender.WithDescription(rule.Description),
			alertsender.WithEvents(events),
		)
	}

	if e.alertSender != nil {
		e.alertSender.SendAlert(newAlert())
	}

	return true
}
