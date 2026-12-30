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
	"fmt"
	"slices"
	"sync"

	"github.com/rabbitstack/fibratus/pkg/util/multierror"
	log "github.com/sirupsen/logrus"
)

// LoadOptions controls how the loader post-processes provider policies.
type LoadOptions struct {
	RuleFilters  []RuleFilter
	MacroFilters []MacroFilter
}

// DefaultLoadOptions returns the options that drop disabled rules.
func DefaultLoadOptions() LoadOptions {
	return LoadOptions{RuleFilters: []RuleFilter{EnabledRuleFilter}}
}

// Loader aggregates policies from all registered providers and validates them
// as a whole. It signals on the channel returned by NewPolicyReady when any
// provider reports a change, so the consumer reloads the policies on its own
// goroutine. The consumer starts the providers once it is ready to handle
// the reloads, and the loader closes them.
type Loader struct {
	providers []Provider

	mu     sync.Mutex
	closed bool

	// ready signals that the providers have new policies. The channel has
	// room for a single signal, so the bursts of changes are coalesced.
	ready chan struct{}
}

// NewLoader creates the policy loader and registers the change callback on
// every provider, so it is in place before the providers are started.
func NewLoader(providers ...Provider) *Loader {
	l := &Loader{providers: providers, ready: make(chan struct{}, 1)}
	for _, p := range providers {
		p.SetOnPoliciesChanged(l.notify)
	}
	return l
}

// Providers returns the providers of the loader.
func (l *Loader) Providers() []Provider { return l.providers }

// LoadPolicies reads the policies from every provider, applies the filters and
// verifies that rule, macro and signature identifiers are unique across all policies.
// The returned policies contain everything that could be loaded, and the
// error aggregates all failures, so the caller decides whether the partial
// result is usable. The rules the filters reject are kept in the
// FilteredRules of their policy.
func (l *Loader) LoadPolicies(opts LoadOptions) ([]*Policy, error) {
	var (
		policies []*Policy
		errs     []error
	)

	ruleSrc := make(map[RuleID]string)
	macroSrc := make(map[MacroID]string)
	sigs := make(map[SignatureID]struct{})

	for _, provider := range l.providers {
		loaded, err := provider.LoadPolicies()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s provider: %w", provider.Type(), err))
		}
		for _, p := range loaded {
			p, ferrs := filter(p, opts)
			errs = append(errs, ferrs...)

			// the duplicates are dropped, so the partial result is consistent
			p.Macros = slices.DeleteFunc(p.Macros, func(m *MacroDef) bool {
				if src, ok := macroSrc[m.ID]; ok {
					errs = append(errs, fmt.Errorf("macro %q in %s is already defined in %s", m.ID, p.Source, src))
					return true
				}
				macroSrc[m.ID] = p.Source
				return false
			})
			p.Rules = slices.DeleteFunc(p.Rules, func(r *RuleDef) bool {
				if src, ok := ruleSrc[r.ID]; ok {
					errs = append(errs, fmt.Errorf("rule %q uses duplicate id %s (already defined in %s, found in %s)",
						r.Name, r.ID, src, p.Source))
					return true
				}
				ruleSrc[r.ID] = p.Source
				return false
			})
			p.Signatures = slices.DeleteFunc(p.Signatures, func(s *SignatureDef) bool {
				if _, ok := sigs[s.ID]; ok {
					errs = append(errs, fmt.Errorf("signature %s in %s is defined more than once", s.ID, p.Source))
					return true
				}
				sigs[s.ID] = struct{}{}
				return false
			})
			policies = append(policies, p)
		}
	}

	return policies, multierror.Wrap(errs...)
}

// filter returns a copy of the policy with rejected rules/macros removed.
func filter(p *Policy, opts LoadOptions) (*Policy, []error) {
	var errs []error
	cp := *p
	cp.Macros = make([]*MacroDef, 0, len(p.Macros))
	cp.Rules = make([]*RuleDef, 0, len(p.Rules))
	cp.Signatures = slices.Clone(p.Signatures)
	cp.FilteredRules = nil

	for _, m := range p.Macros {
		ok, err := acceptMacro(m, opts.MacroFilters)
		if err != nil {
			errs = append(errs, fmt.Errorf("macro %q in %s: %w", m.ID, p.Source, err))
		}
		if ok {
			cp.Macros = append(cp.Macros, m)
		}
	}
	for _, r := range p.Rules {
		ok, err := acceptRule(r, opts.RuleFilters)
		if err != nil {
			errs = append(errs, fmt.Errorf("rule %q in %s: %w", r.Name, p.Source, err))
		}
		if ok {
			cp.Rules = append(cp.Rules, r)
		} else {
			cp.FilteredRules = append(cp.FilteredRules, r)
		}
	}
	return &cp, errs
}

func acceptRule(r *RuleDef, filters []RuleFilter) (bool, error) {
	for _, f := range filters {
		if ok, err := f(r); !ok || err != nil {
			return false, err
		}
	}
	return true, nil
}

func acceptMacro(m *MacroDef, filters []MacroFilter) (bool, error) {
	for _, f := range filters {
		if ok, err := f(m); !ok || err != nil {
			return false, err
		}
	}
	return true, nil
}

// NewPolicyReady returns the channel that receives a signal each time
// the providers report new policies. Signals are coalesced: if the consumer
// is busy, the pending signal is kept until it reads it.
func (l *Loader) NewPolicyReady() <-chan struct{} { return l.ready }

func (l *Loader) notify() {
	l.mu.Lock()
	closed := l.closed
	l.mu.Unlock()
	if closed {
		return
	}
	select {
	case l.ready <- struct{}{}:
	default:
	}
	log.Debug("policy providers reported new policies")
}

// Close closes all providers. The changes reported afterwards are ignored.
func (l *Loader) Close() error {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()

	var errs []error
	for _, p := range l.providers {
		if err := p.Close(); err != nil {
			errs = append(errs, fmt.Errorf("%s provider: %w", p.Type(), err))
		}
	}
	return multierror.Wrap(errs...)
}
