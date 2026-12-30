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
package policy

import (
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeProvider is a test provider whose policies can be changed at runtime.
type fakeProvider struct {
	typ      string
	mu       sync.Mutex
	policies []*Policy
	err      error
	cb       func()
	closed   bool
}

func (p *fakeProvider) Type() string {
	if p.typ == "" {
		return "fake"
	}
	return p.typ
}

func (p *fakeProvider) LoadPolicies() ([]*Policy, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.policies, p.err
}

func (p *fakeProvider) SetOnPoliciesChanged(cb func()) { p.cb = cb }
func (p *fakeProvider) Start() error                   { return nil }
func (p *fakeProvider) Close() error                   { p.closed = true; return nil }

func rulePolicy(source string, rules ...*RuleDef) *Policy {
	return &Policy{ID: ID(source), Source: source, Type: Behaviour, Rules: rules}
}

func rule(id, name string) *RuleDef {
	return &RuleDef{ID: RuleID(id), Name: name, Condition: "evt.name = 'x'"}
}

func TestLoaderMergesProviders(t *testing.T) {
	p1 := &fakeProvider{policies: []*Policy{
		{ID: "p1", Source: "p1", Macros: []*MacroDef{{ID: "m1", Expression: "x"}}},
		rulePolicy("p1-rules", rule(id1, "r1")),
	}}
	p2 := &fakeProvider{typ: "other", policies: []*Policy{rulePolicy("p2", rule(id2, "r2"))}}

	policies, err := NewLoader(p1, p2).LoadPolicies(DefaultLoadOptions())
	require.NoError(t, err)
	require.Len(t, policies, 3)
	assert.Equal(t, ID("p1"), policies[0].ID)
	assert.Equal(t, RuleID(id2), policies[2].Rules[0].ID)
}

func TestLoaderFilters(t *testing.T) {
	disabled := false
	off := rule(id2, "disabled")
	off.Enabled = &disabled

	macro := &MacroDef{ID: "internal_macro", Expression: "x"}
	keep := &MacroDef{ID: "keep_macro", Expression: "x"}

	p := &fakeProvider{policies: []*Policy{
		{Source: "p", Macros: []*MacroDef{macro, keep}, Rules: []*RuleDef{rule(id1, "enabled"), off}},
	}}

	opts := DefaultLoadOptions()
	opts.MacroFilters = []MacroFilter{func(m *MacroDef) (bool, error) { return m.ID != "internal_macro", nil }}

	l := NewLoader(p)
	policies, err := l.LoadPolicies(opts)
	require.NoError(t, err)
	require.Len(t, policies, 1)
	require.Len(t, policies[0].Rules, 1)
	assert.Equal(t, "enabled", policies[0].Rules[0].Name)
	require.Len(t, policies[0].FilteredRules, 1)
	assert.Equal(t, "disabled", policies[0].FilteredRules[0].Name)
	require.Len(t, policies[0].Macros, 1)
	assert.Equal(t, "keep_macro", policies[0].Macros[0].ID)

	// the provider-owned policy is not mutated
	assert.Len(t, p.policies[0].Rules, 2)
	assert.Len(t, p.policies[0].Macros, 2)

	// no filters keep the disabled rule
	policies, err = l.LoadPolicies(LoadOptions{})
	require.NoError(t, err)
	assert.Len(t, policies[0].Rules, 2)
	assert.Empty(t, policies[0].FilteredRules)
}

func TestLoaderFilterError(t *testing.T) {
	p := &fakeProvider{policies: []*Policy{rulePolicy("a.yml", rule(id1, "a"), rule(id2, "b"))}}
	opts := LoadOptions{RuleFilters: []RuleFilter{func(r *RuleDef) (bool, error) {
		if r.Name == "a" {
			return false, errors.New("malformed constraint")
		}
		return true, nil
	}}}

	policies, err := NewLoader(p).LoadPolicies(opts)
	require.Error(t, err)
	assert.Contains(t, err.Error(), `rule "a" in a.yml: malformed constraint`)
	require.Len(t, policies[0].Rules, 1)
	assert.Equal(t, "b", policies[0].Rules[0].Name)
}

func TestLoaderDisabledRuleDoesNotCollide(t *testing.T) {
	disabled := false
	off := rule(id1, "disabled copy")
	off.Enabled = &disabled
	p := &fakeProvider{policies: []*Policy{
		rulePolicy("a", off),
		rulePolicy("b", rule(id1, "enabled copy")),
	}}
	_, err := NewLoader(p).LoadPolicies(DefaultLoadOptions())
	require.NoError(t, err)
}

func TestLoaderDuplicateIDs(t *testing.T) {
	p := &fakeProvider{policies: []*Policy{
		{Source: "a.yml", Macros: []*MacroDef{{ID: "m", Expression: "x"}}, Rules: []*RuleDef{rule(id1, "first")}},
		{Source: "b.yml", Macros: []*MacroDef{{ID: "m", Expression: "y"}}, Rules: []*RuleDef{rule(id1, "second")}},
	}}
	policies, err := NewLoader(p).LoadPolicies(DefaultLoadOptions())
	require.Error(t, err)
	assert.Contains(t, err.Error(), `rule "second" uses duplicate id `+id1)
	assert.Contains(t, err.Error(), "a.yml")
	assert.Contains(t, err.Error(), "b.yml")
	assert.Contains(t, err.Error(), `macro "m" in b.yml is already defined in a.yml`)

	// the duplicates are dropped from the partial result
	require.Len(t, policies, 2)
	assert.Empty(t, policies[1].Rules)
	assert.Empty(t, policies[1].Macros)
}

func TestLoaderDuplicateAcrossProviders(t *testing.T) {
	p1 := &fakeProvider{policies: []*Policy{rulePolicy("one", rule(id1, "a"))}}
	p2 := &fakeProvider{typ: "grpc", policies: []*Policy{rulePolicy("two", rule(id1, "b"))}}
	_, err := NewLoader(p1, p2).LoadPolicies(DefaultLoadOptions())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "duplicate id")
}

func TestLoaderDuplicateSignatures(t *testing.T) {
	sig := func(source string) *SignatureDef {
		return NewSignatureDef(YARASignature, "ns", source, nil)
	}
	p1 := &fakeProvider{policies: []*Policy{{Source: "one", Type: Signature, Signatures: []*SignatureDef{sig("a.yar"), sig("b.yar")}}}}
	p2 := &fakeProvider{typ: "grpc", policies: []*Policy{{Source: "two", Type: Signature, Signatures: []*SignatureDef{sig("a.yar"), sig("c.yar")}}}}

	policies, err := NewLoader(p1, p2).LoadPolicies(LoadOptions{})
	require.EqualError(t, err, "signature ns:a.yar in two is defined more than once")
	require.Len(t, policies, 2)
	assert.Len(t, policies[0].Signatures, 2)
	require.Len(t, policies[1].Signatures, 1)
	assert.Equal(t, "c.yar", policies[1].Signatures[0].Source)

	// the provider-owned policy is not mutated
	require.Len(t, p2.policies[0].Signatures, 2)
	assert.Equal(t, "a.yar", p2.policies[0].Signatures[0].Source)
}

func TestLoaderProviderError(t *testing.T) {
	p1 := &fakeProvider{typ: "dir", policies: []*Policy{rulePolicy("ok", rule(id1, "ok"))}, err: errors.New("bad.yml is broken")}
	p2 := &fakeProvider{typ: "grpc", err: errors.New("connection refused")}

	policies, err := NewLoader(p1, p2).LoadPolicies(DefaultLoadOptions())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "dir provider")
	assert.Contains(t, err.Error(), "bad.yml is broken")
	assert.Contains(t, err.Error(), "grpc provider")
	assert.Contains(t, err.Error(), "connection refused")
	// partial results are returned
	assert.Len(t, policies, 1)
}

func TestLoaderSignalsNewPolicies(t *testing.T) {
	p := &fakeProvider{}
	l := NewLoader(p)
	require.NotNil(t, p.cb, "the callback is registered before the provider starts")

	select {
	case <-l.NewPolicyReady():
		t.Fatal("unexpected signal")
	default:
	}

	p.cb()
	select {
	case <-l.NewPolicyReady():
	default:
		t.Fatal("expected the signal")
	}

	// the bursts of changes are coalesced into a single signal
	p.cb()
	p.cb()
	p.cb()
	<-l.NewPolicyReady()
	select {
	case <-l.NewPolicyReady():
		t.Fatal("signals should be coalesced")
	default:
	}
}

func TestLoaderClose(t *testing.T) {
	p1, p2 := &fakeProvider{}, &fakeProvider{}
	l := NewLoader(p1, p2)
	require.NoError(t, l.Close())
	assert.True(t, p1.closed)
	assert.True(t, p2.closed)

	// changes reported after close are ignored
	p1.cb()
	select {
	case <-l.NewPolicyReady():
		t.Fatal("no signal expected after close")
	default:
	}
}
