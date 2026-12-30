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
package rules

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/policy"
	"github.com/rabbitstack/fibratus/pkg/util/testutil"
	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// def builds the rule definition. The identifier is derived from the name.
func def(name, condition string) *policy.RuleDef {
	return &policy.RuleDef{ID: policy.RuleID("id-" + name), Name: name, Condition: condition}
}

func behaviour(source string, rules ...*policy.RuleDef) *policy.Policy {
	return &policy.Policy{ID: policy.ID(source), Name: source, Source: source, Type: policy.Behaviour, Rules: rules}
}

// collector is the rule set listener that records the matches.
type collector struct {
	mu      sync.Mutex
	matches []RuleMatch
	// stop makes the collector stop the notification of the other listeners
	stop bool
}

func (c *collector) RuleMatch(rule *Rule, events []*event.Event) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.matches = append(c.matches, RuleMatch{Rule: rule, Events: events})
	return !c.stop
}

func (c *collector) take() []RuleMatch {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := c.matches
	c.matches = nil
	return m
}

var collectors sync.Map // *RuleSet -> *collector

// newRuleSet builds the rule set from the policies. The rule set is returned
// even if some rules fail to load.
func newRuleSet(policies []*policy.Policy, opts ...Option) (*RuleSet, error) {
	rs := NewRuleSet(nil, opts...)
	return rs, rs.AddPolicies(policies)
}

func mustRuleSet(t *testing.T, matchAll bool, policies ...*policy.Policy) *RuleSet {
	t.Helper()
	rs, err := newRuleSet(policies, WithMatchAll(matchAll))
	require.NoError(t, err)
	c := &collector{}
	rs.AddListener(c)
	collectors.Store(rs, c)
	return rs
}

// evaluate evaluates the event and returns the matches the listener has recorded.
func evaluate(rs *RuleSet, evt *event.Event) []RuleMatch {
	if rs == nil {
		return nil
	}
	c, ok := collectors.Load(rs)
	if !ok {
		c = &collector{}
		rs.AddListener(c.(*collector))
		collectors.Store(rs, c)
	}
	rs.Evaluate(evt)
	return c.(*collector).take()
}

func names(matches []RuleMatch) []string {
	var out []string
	for _, m := range matches {
		out = append(out, m.Rule.Name)
	}
	return out
}

func TestRuleSetEvaluate(t *testing.T) {
	rs := mustRuleSet(t, true, behaviour("p",
		def("cmd", "evt.name = 'CreateProcess' and ps.name = 'cmd.exe'"),
		def("create_file", "evt.name = 'CreateFile'"),
		def("write_or_create", "evt.name in ('WriteFile', 'CreateFile')"),
	))
	require.Equal(t, 3, rs.Len())

	var tests = []struct {
		name     string
		evt      *event.Event
		expected []string
	}{
		{
			"simple rule matches",
			testutil.MakeEvent(event.CreateProcess, testutil.WithPS(testutil.MakePS(1, "cmd.exe"))),
			[]string{"cmd"},
		},
		{
			"simple rule doesn't match the condition",
			testutil.MakeEvent(event.CreateProcess, testutil.WithPS(testutil.MakePS(1, "pwsh.exe"))),
			nil,
		},
		{
			"rules are returned in the load order",
			testutil.MakeEvent(event.CreateFile),
			[]string{"create_file", "write_or_create"},
		},
		{
			"rule scoped by multiple types",
			testutil.MakeEvent(event.WriteFile),
			[]string{"write_or_create"},
		},
		{
			"event type with no rules",
			testutil.MakeEvent(event.DeleteFile),
			nil,
		},
		{
			"event nobody is interested in",
			testutil.MakeEvent(event.RegSetValue),
			nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matches := evaluate(rs, tt.evt)
			assert.Equal(t, tt.expected, names(matches))
			for _, m := range matches {
				// simple rules match with the evaluated event
				require.Len(t, m.Events, 1)
				assert.Same(t, tt.evt, m.Events[0])
			}
		})
	}
}

func TestRuleSetMatchAllStrategy(t *testing.T) {
	policies := []*policy.Policy{behaviour("p",
		def("first", "evt.name = 'CreateFile'"),
		def("second", "evt.name = 'CreateFile'"),
		def("third", "evt.name = 'CreateFile' and evt.category = 'file'"),
	)}

	rs := mustRuleSet(t, true, policies...)
	assert.True(t, rs.MatchAll())
	assert.Equal(t, []string{"first", "second", "third"}, names(evaluate(rs, testutil.MakeEvent(event.CreateFile))))

	rs = mustRuleSet(t, false, policies...)
	assert.False(t, rs.MatchAll())
	assert.Equal(t, []string{"first"}, names(evaluate(rs, testutil.MakeEvent(event.CreateFile))))
}

func TestRuleSetIndexing(t *testing.T) {
	rs := mustRuleSet(t, true, behaviour("p",
		def("by_type", "evt.name = 'CreateFile'"),
		def("by_types", "evt.name in ('CreateFile', 'WriteFile')"),
		def("by_category_condition", "evt.name = 'RegSetValue' and evt.category = 'registry'"),
	))

	assert.Equal(t, 2, rs.GetBucket(event.CreateFile).Len())
	assert.Equal(t, 1, rs.GetBucket(event.WriteFile).Len())
	assert.Equal(t, 0, rs.GetBucket(event.CreateProcess).Len())
	// the category condition doesn't index the rule
	assert.Equal(t, 1, rs.GetBucket(event.RegSetValue).Len())
	assert.Equal(t, 0, rs.GetBucket(event.RegCreateKey).Len())

	assert.NotNil(t, rs.GetRuleByID("id-by_type"))
	assert.Nil(t, rs.GetRuleByID("id-unknown"))
	assert.Len(t, rs.GetRules(), 3)
	assert.Len(t, rs.GetPolicies(), 1)
	//assert.False(t, rs.HasSequences())
}

func TestRuleSetDiscardsUnscopedRules(t *testing.T) {
	rs := mustRuleSet(t, true, behaviour("p",
		def("unscoped", "ps.name = 'cmd.exe'"),
		def("not_equal", "evt.name != 'CreateFile'"),
		def("category_only", "evt.category = 'file'"),
		def("contradicting", "evt.name = 'CreateFile' and evt.name = 'WriteFile'"),
		def("scoped", "evt.name = 'CreateFile'"),
	))
	assert.Equal(t, 1, rs.Len())
	assert.Equal(t, []string{"scoped"}, names(evaluate(rs, testutil.MakeEvent(event.CreateFile))))
	assert.Nil(t, evaluate(rs, testutil.MakeEvent(event.DeleteFile)))

	discarded := rs.GetDiscarded()
	require.Len(t, discarded, 4)
	var got []string
	for _, d := range discarded {
		got = append(got, d.Name)
		assert.Equal(t, "p", d.Source)
		assert.NotEmpty(t, d.Reason)
	}
	assert.Equal(t, []string{"unscoped", "not_equal", "category_only", "contradicting"}, got)
	assert.Contains(t, discarded[2].Reason, "not scoped by the event type")
	assert.Contains(t, discarded[3].Reason, "not scoped by the event type")
	assert.Nil(t, evaluate(rs, testutil.MakeEvent(event.CreateProcess, testutil.WithPS(testutil.MakePS(1, "cmd.exe")))))
}

func TestRuleSetSkipsSignatureRules(t *testing.T) {
	sig := behaviour("sig", def("signature_rule", "evt.name = 'CreateFile'"))
	sig.Type = policy.Signature

	rs := mustRuleSet(t, true, behaviour("p", def("on", "evt.name = 'WriteFile'")), sig)
	assert.Equal(t, 1, rs.Len())
	assert.Equal(t, "on", rs.GetRules()[0].Name)
}

func TestRuleSetMacrosAreSharedAcrossPolicies(t *testing.T) {
	macros := &policy.Policy{
		Name: "macros", Source: "macros.yml", Type: policy.Behaviour,
		Macros: []*policy.MacroDef{
			{ID: "spawn_process", Expression: "evt.name = 'CreateProcess'"},
			{ID: "shells", Values: []string{"cmd.exe", "pwsh.exe"}},
		},
	}
	rs := mustRuleSet(t, true, macros, behaviour("rule.yml", def("shell", "spawn_process and ps.name in shells")))

	assert.Equal(t, 2, rs.GetMacros().Len())
	assert.Equal(t, []string{"shell"}, names(evaluate(rs,
		testutil.MakeEvent(event.CreateProcess, testutil.WithPS(testutil.MakePS(1, "pwsh.exe"))))))
	assert.Nil(t, evaluate(rs, testutil.MakeEvent(event.CreateProcess, testutil.WithPS(testutil.MakePS(1, "notepad.exe")))))
}

func TestRuleSetErrors(t *testing.T) {
	var tests = []struct {
		name     string
		policies []*policy.Policy
		errs     []string
	}{
		{
			"syntax error",
			[]*policy.Policy{behaviour("p", def("bad", "evt.nnname = 'CreateFile'"))},
			[]string{`syntax error in rule "bad"`},
		},
		{
			"unknown macro",
			[]*policy.Policy{behaviour("p", def("bad", "no_such_macro and evt.name = 'CreateFile'"))},
			[]string{`syntax error in rule "bad"`},
		},
		{
			"unknown event name",
			[]*policy.Policy{behaviour("p", def("bad", "evt.name = 'CreateFyle'"))},
			[]string{`invalid event name "CreateFyle"`},
		},
		{
			"unknown event name in a list",
			[]*policy.Policy{behaviour("p", def("bad", "evt.name in ('CreateFile', 'Nope')"))},
			[]string{`invalid event name "Nope"`},
		},
		{
			"unknown category",
			[]*policy.Policy{behaviour("p", def("bad", "evt.name = 'CreateFile' and evt.category = 'filez'"))},
			[]string{`invalid event category "filez"`},
		},
		{
			"duplicate id",
			[]*policy.Policy{behaviour("p", def("a", "evt.name = 'CreateFile'"), &policy.RuleDef{
				ID: "id-a", Name: "b", Condition: "evt.name = 'CreateFile'",
			})},
			[]string{"uses duplicate id id-a"},
		},
		{
			"all invalid rules are reported",
			[]*policy.Policy{behaviour("p",
				def("one", "evt.name = 'Nope'"),
				def("good", "evt.name = 'CreateFile'"),
				def("two", "evt.name = 'CreateFile' and evt.category = 'nope'"),
			)},
			[]string{`invalid event name "Nope"`, `invalid event category "nope"`},
		},
		{
			"macro cycle",
			[]*policy.Policy{{
				Name: "m", Type: policy.Behaviour,
				Macros: []*policy.MacroDef{{ID: "a", Expression: "b"}, {ID: "b", Expression: "a"}},
			}},
			[]string{"macro cycle detected"},
		},
		{
			"malformed minimum engine version is ignored in dev builds",
			[]*policy.Policy{behaviour("p", &policy.RuleDef{
				ID: "x", Name: "x", Condition: "evt.name = 'CreateFile'", MinEngineVersion: "not-a-version",
			})},
			nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rs, err := newRuleSet(tt.policies)
			// the rule set is usable even if some rules fail to load
			require.NotNil(t, rs)
			if len(tt.errs) == 0 {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			for _, e := range tt.errs {
				assert.Contains(t, err.Error(), e)
			}
		})
	}
}

func TestEmptyRuleSet(t *testing.T) {
	rs := NewRuleSet(nil)
	assert.Equal(t, 0, rs.Len())
	assert.Nil(t, evaluate(rs, testutil.MakeEvent(event.CreateFile)))
	assert.Empty(t, rs.GetEventTypes())

	var nilRS *RuleSet
	assert.Nil(t, evaluate(nilRS, testutil.MakeEvent(event.CreateFile)))
	assert.Equal(t, 0, nilRS.Len())
	assert.Empty(t, nilRS.GetEventTypes())
	assert.Empty(t, nilRS.GetDiscarded())
	assert.False(t, nilRS.ContainsCategory(event.File))
	assert.False(t, nilRS.ContainsSubcategory(event.DNS))
	// the nil approvers approve everything
	assert.Nil(t, nilRS.GetApprovers())
	assert.True(t, nilRS.GetApprovers().Approve(Scope{Type: event.RegOpenKey}, nil))
}

func TestRuleSetKeepsRulesIsolated(t *testing.T) {
	// rules from different policy sources keep their source
	rs := mustRuleSet(t, true,
		behaviour("a.yml", def("a", "evt.name = 'CreateFile'")),
		behaviour("b.yml", def("b", "evt.name = 'CreateFile'")),
	)
	assert.Equal(t, "a.yml", rs.GetRuleByID("id-a").Policy.Source)
	assert.Equal(t, "b.yml", rs.GetRuleByID("id-b").Policy.Source)
}

func TestRuleSetManyRulesKeepLoadOrder(t *testing.T) {
	var rules []*policy.RuleDef
	for i := 0; i < 20; i++ {
		cond := "evt.name = 'CreateFile'"
		if i%2 == 1 {
			cond = "evt.name in ('CreateFile', 'WriteFile')"
		}
		rules = append(rules, def(fmt.Sprintf("r%02d", i), cond))
	}
	rs := mustRuleSet(t, true, behaviour("p", rules...))

	matches := evaluate(rs, testutil.MakeEvent(event.CreateFile))
	require.Len(t, matches, 20)
	for i, m := range matches {
		assert.Equal(t, fmt.Sprintf("r%02d", i), m.Rule.Name)
	}
}

func TestRuleSetEventTypes(t *testing.T) {
	rs := mustRuleSet(t, true, behaviour("p",
		def("proc", "evt.name = 'CreateProcess'"),
		def("file", "evt.name in ('CreateFile', 'WriteFile')"),
		def("net", "evt.name = 'Connect'"),
		def("registry", "evt.name in ('RegSetValue', 'RegOpenKey')"),
		def("dns", "evt.name = 'QueryDns'"),
		def("audit", "evt.name = 'OpenProcess'"),
		def("vamap", "evt.name = 'MapViewOfSection'"),
	))

	assert.Equal(t, 7, rs.Len())
	assert.Empty(t, rs.GetDiscarded())

	types := rs.GetEventTypes()
	assert.True(t, slices.IsSorted(types))
	assert.Len(t, types, 9)
	for _, typ := range types {
		assert.True(t, rs.ContainsEventType(typ), typ.String())
	}
	assert.False(t, rs.ContainsEventType(event.CreateThread))

	var tests = []struct {
		category event.Category
		want     bool
	}{
		{event.Process, true},
		{event.File, true},
		{event.Network, true},
		{event.Registry, true},
		{event.Memory, true},
		{event.Thread, false},
		{event.Module, false},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, rs.ContainsCategory(tt.category), tt.category.String())
	}

	assert.True(t, rs.ContainsSubcategory(event.DNS))
	assert.False(t, mustRuleSet(t, true, behaviour("p", def("file", "evt.name = 'CreateFile'"))).ContainsSubcategory(event.DNS))

	assert.Contains(t, rs.String(), "rules=7 discarded=0")
	assert.Contains(t, rs.String(), "CreateProcess")
}

func TestEventTypesIgnoreCategoryConditions(t *testing.T) {
	rs := mustRuleSet(t, true, behaviour("p", def("r", "evt.category = 'file' and evt.name in ('CreateFile', 'CreateProcess')")))
	// the category condition doesn't narrow the event types down
	assert.True(t, rs.ContainsEventType(event.CreateFile))
	assert.True(t, rs.ContainsEventType(event.CreateProcess))
	assert.True(t, rs.ContainsCategory(event.Process))
	// but it still has to be satisfied by the evaluated event
	assert.Nil(t, evaluate(rs, testutil.MakeEvent(event.CreateProcess)))
}

type listenerFunc func(rule *Rule, events []*event.Event) bool

func (f listenerFunc) RuleMatch(rule *Rule, events []*event.Event) bool { return f(rule, events) }

func TestRuleSetListeners(t *testing.T) {
	rs, err := newRuleSet([]*policy.Policy{behaviour("p",
		def("a", "evt.name = 'CreateFile'"),
		def("b", "evt.name = 'CreateFile' and file.name = 'x'"),
	)}, WithMatchAll(true))
	require.NoError(t, err)

	var calls []string
	rs.AddListener(listenerFunc(func(r *Rule, evts []*event.Event) bool {
		calls = append(calls, "first:"+r.Name)
		return true
	}))
	// the listener that returns false stops the notification of the next listeners
	rs.AddListener(listenerFunc(func(r *Rule, evts []*event.Event) bool {
		calls = append(calls, "second:"+r.Name)
		return false
	}))
	rs.AddListener(listenerFunc(func(r *Rule, evts []*event.Event) bool {
		calls = append(calls, "third:"+r.Name)
		return true
	}))

	evt := testutil.MakeEvent(event.CreateFile)
	assert.True(t, rs.Evaluate(evt))
	// the rule `b` doesn't match, since the event has no file name
	assert.Equal(t, []string{"first:a", "second:a"}, calls)

	// no match, no notification
	calls = nil
	assert.False(t, rs.Evaluate(testutil.MakeEvent(event.WriteFile)))
	assert.Empty(t, calls)
}

func TestRuleSetEvaluateWithoutListeners(t *testing.T) {
	rs, err := newRuleSet([]*policy.Policy{behaviour("p", def("a", "evt.name = 'CreateFile'"))})
	require.NoError(t, err)
	assert.True(t, rs.Evaluate(testutil.MakeEvent(event.CreateFile)))
	assert.False(t, rs.Evaluate(testutil.MakeEvent(event.WriteFile)))
}

func TestRuleSetNotifiesAllMatchesOnlyWithMatchAll(t *testing.T) {
	for _, matchAll := range []bool{true, false} {
		rs, err := newRuleSet([]*policy.Policy{behaviour("p",
			def("a", "evt.name = 'CreateFile'"), def("b", "evt.name = 'CreateFile'"))}, WithMatchAll(matchAll))
		require.NoError(t, err)
		var n int
		rs.AddListener(listenerFunc(func(*Rule, []*event.Event) bool { n++; return true }))
		assert.True(t, rs.Evaluate(testutil.MakeEvent(event.CreateFile)))
		if matchAll {
			assert.Equal(t, 2, n)
		} else {
			assert.Equal(t, 1, n)
		}
	}
}

func TestRuleSetAccessors(t *testing.T) {
	macros := &policy.Policy{
		Name: "macros", Source: "m.yml", Type: policy.Behaviour,
		Macros: []*policy.MacroDef{{ID: "spawn", Expression: "evt.name = 'CreateProcess'"}},
	}
	rs := mustRuleSet(t, true, macros, behaviour("p",
		def("proc", "spawn and ps.name = 'cmd.exe'"),
		def("file", "evt.name in ('CreateFile', 'WriteFile') and file.path imatches ('a*')"),
	))

	assert.Equal(t, []policy.RuleID{"id-proc", "id-file"}, rs.ListRuleIDs())
	assert.Equal(t, []policy.MacroID{"spawn"}, rs.ListMacroIDs())
	require.Len(t, rs.GetRules(), 2)
	assert.Equal(t, "proc", rs.GetRules()[0].Name)
	assert.Equal(t, "file", rs.GetRuleByID("id-file").Name)
	assert.Nil(t, rs.GetRuleByID("nope"))
	assert.Len(t, rs.GetPolicies(), 2)

	assert.True(t, rs.ContainsEventType(event.CreateProcess))
	assert.True(t, rs.ContainsEventType(event.WriteFile))
	assert.False(t, rs.ContainsEventType(event.RegSetValue))
	assert.Equal(t, 1, rs.GetBucket(event.CreateProcess).Len())

	assert.Equal(t, []string{"evt.name", "file.path", "ps.name"}, rs.ListFields())

	// the approvers are computed for the capabilities of the event source
	caps := ApproverCaps{Events: map[event.Type]EventCaps{event.CreateFile: unscoped(field(fields.FilePath, ""))}}
	rs, err := newRuleSet(rs.GetPolicies(), WithApproverCaps(caps))
	require.NoError(t, err)
	assert.Equal(t, []Scope{{Type: event.CreateFile}}, rs.GetApprovers().Scopes())

	// nil rule set is safe to use
	var nilRS *RuleSet
	assert.Empty(t, nilRS.ListRuleIDs())
	assert.Empty(t, nilRS.GetRules())
	assert.Nil(t, nilRS.GetRuleByID("x"))
	assert.False(t, nilRS.ContainsEventType(event.CreateFile))
	assert.Nil(t, nilRS.GetBucket(event.CreateFile))
	assert.Empty(t, nilRS.ListFields())
	assert.Contains(t, nilRS.String(), "rules=0 discarded=0")
}

func TestRuleSetIncrementalConstruction(t *testing.T) {
	rs := NewRuleSet(nil, WithMatchAll(true))
	assert.Equal(t, 0, rs.Len())
	assert.False(t, rs.Evaluate(testutil.MakeEvent(event.CreateFile)))

	p := behaviour("x.yml")
	require.NoError(t, rs.AddMacros([]*policy.MacroDef{{ID: "files", Values: []string{"a.exe", "b.exe"}}}))
	require.NoError(t, rs.AddRule(def("a", "evt.name = 'CreateFile' and file.name in files"), p))
	require.NoError(t, rs.AddRule(def("b", "evt.name = 'WriteFile'"), p))
	assert.Equal(t, 2, rs.Len())
	assert.Equal(t, "x.yml", rs.GetRuleByID("id-a").Policy.Source)
	assert.False(t, rs.ContainsCategory(event.Process))

	// the event types follow the rules added later
	require.NoError(t, rs.AddRule(def("c", "evt.name = 'CreateProcess'"), p))
	assert.Equal(t, 3, rs.Len())
	assert.True(t, rs.ContainsCategory(event.Process))

	// the duplicate rule doesn't replace the existing one
	err := rs.AddRule(def("a", "evt.name = 'RegSetValue'"), p)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "duplicate id")
	assert.Equal(t, 3, rs.Len())
	assert.False(t, rs.ContainsEventType(event.RegSetValue))

	// invalid macros leave the macro store untouched
	err = rs.AddMacros([]*policy.MacroDef{{ID: "xx", Expression: "yy"}, {ID: "yy", Expression: "xx"}})
	require.Error(t, err)
	assert.Equal(t, []policy.MacroID{"files"}, rs.ListMacroIDs())
}

// staticProvider serves the fixed policies, or the error.
type staticProvider struct {
	policies []*policy.Policy
	err      error
}

func (p *staticProvider) Type() string                            { return "static" }
func (p *staticProvider) LoadPolicies() ([]*policy.Policy, error) { return p.policies, p.err }
func (p *staticProvider) SetOnPoliciesChanged(func())             {}
func (p *staticProvider) Start() error                            { return nil }
func (p *staticProvider) Close() error                            { return nil }

func TestRuleSetLoadPolicies(t *testing.T) {
	disabled := false
	off := def("off", "evt.name = 'CreateFile'")
	off.Enabled = &disabled
	p := &staticProvider{policies: []*policy.Policy{behaviour("p",
		off,
		def("on", "evt.name = 'WriteFile'"),
		def("bad", "evt.nnname = 'x'"),
	)}}
	loader := policy.NewLoader(p)
	defer loader.Close()

	rs := NewRuleSet(nil)
	err := rs.LoadPolicies(loader, policy.DefaultLoadOptions())
	// the invalid rule is reported, but the valid ones are loaded
	require.Error(t, err)
	assert.Contains(t, err.Error(), `"bad"`)
	assert.Equal(t, []policy.RuleID{"id-on"}, rs.ListRuleIDs())

	// the rules rejected by the filters are listed as discarded
	discarded := rs.GetDiscarded()
	require.Len(t, discarded, 1)
	assert.Equal(t, "off", discarded[0].Name)
	assert.Contains(t, discarded[0].Reason, "rule filters")
	assert.Contains(t, rs.String(), "rules=1 discarded=1 failed=1 ")

	// the provider failure
	p.err = errors.New("unreachable")
	rs = NewRuleSet(nil)
	require.ErrorContains(t, rs.LoadPolicies(loader, policy.DefaultLoadOptions()), "unreachable")
}

func TestValidateFieldsLogsSingleWarning(t *testing.T) {
	hook := logtest.NewGlobal()
	t.Cleanup(hook.Reset)

	rs := NewRuleSet(nil)
	require.NoError(t, rs.AddRule(def("expensive first", `evt.name = 'LoadModule' and module.is_dll = true and dll.name = 'a.dll'`), nil))

	var warnings []string
	for _, e := range hook.AllEntries() {
		if e.Level == log.WarnLevel {
			warnings = append(warnings, e.Message)
		}
	}
	require.Len(t, warnings, 1)
	assert.Contains(t, warnings[0], `"expensive first" rule has`)
	assert.Contains(t, warnings[0], "\n  - the expensive [module.is_dll] field is read before the cheap [dll.name] field")
}

func TestValidateFieldsKeepsEventMacroFirst(t *testing.T) {
	hook := logtest.NewGlobal()
	t.Cleanup(hook.Reset)

	rs := NewRuleSet(nil)
	require.NoError(t, rs.AddMacros([]*policy.MacroDef{
		{ID: "load_module", Expression: `evt.name = 'LoadModule'`},
		{ID: "load_dll", Expression: `load_module and (module.name iendswith '.dll' or module.is_dll)`},
	}))
	require.NoError(t, rs.AddRule(def("macro first", `load_dll and dll.name = 'a.dll'`), nil))

	for _, e := range hook.AllEntries() {
		assert.NotContains(t, e.Message, "is read before")
	}
}

func TestRuleSetExpiresSequencesOnProcessExit(t *testing.T) {
	rs := mustRuleSet(t, true, behaviour("p", def("seq", `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| by ps.pid
		  |evt.name = 'CreateFile'| by ps.pid
	`)))
	pid := func(n uint32) testutil.EventOption {
		return testutil.WithParams(event.NewParam(params.ProcessID, params.PID, params.U32(n)))
	}
	ps := func(n uint32) testutil.EventOption { return testutil.WithPS(testutil.MakePS(n, "p.exe")) }

	evaluate(rs, testutil.MakeEvent(event.CreateProcess, testutil.WithPID(10), pid(10), ps(10)))
	evaluate(rs, testutil.MakeEvent(event.CreateProcess, testutil.WithPID(20), pid(20), ps(20)))
	require.Equal(t, 2, rs.sequences[0].Len())

	// the sequence isn't scoped to the process exits, but its chains end with the process
	evaluate(rs, testutil.MakeEvent(event.TerminateProcess, pid(10)))
	assert.Equal(t, 1, rs.sequences[0].Len())
	assert.Empty(t, evaluate(rs, testutil.MakeEvent(event.CreateFile, testutil.WithPID(10), ps(10))))
	assert.Equal(t, []string{"seq"}, names(evaluate(rs, testutil.MakeEvent(event.CreateFile, testutil.WithPID(20), ps(20)))))
}

func TestRuleSetSweepsIdleSequences(t *testing.T) {
	rs := mustRuleSet(t, true, behaviour("p", def("seq", `
		sequence
		  maxspan 1m
		  |evt.name = 'CreateProcess'| by ps.pid
		  |evt.name = 'CreateFile'| by ps.pid
	`)))
	now := time.Now()
	ps := testutil.WithPS(testutil.MakePS(10, "p.exe"))
	evaluate(rs, testutil.MakeEvent(event.CreateProcess, testutil.WithPID(10), ps, testutil.WithTimestamp(now)))
	require.Equal(t, 1, rs.sequences[0].Len())

	// the events the sequence isn't scoped to sweep the chain past its deadline
	evaluate(rs, testutil.MakeEvent(event.RegSetValue, testutil.WithTimestamp(now.Add(30*time.Second))))
	assert.Equal(t, 1, rs.sequences[0].Len())
	evaluate(rs, testutil.MakeEvent(event.RegSetValue, testutil.WithTimestamp(now.Add(61*time.Second))))
	assert.Equal(t, 0, rs.sequences[0].Len())
}
