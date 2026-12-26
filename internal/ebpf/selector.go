//go:build linux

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

package ebpf

import (
	"errors"
	"fmt"
)

// ProbesSelector determines which probes are activated, and which of them the
// instrumentation can do without. The selectors can be nested. For example,
// AllOf may contain a BestEffort selector with the optional probes.
type ProbesSelector interface {
	// Pairs returns the identification pairs of the selected probes.
	Pairs() []ProbeIdentificationPair
	// validate returns an error if the probes that could be attached don't
	// fulfil the goal of the selector.
	validate(m *Manager) error
}

// ProbeSelector selects a single probe, which must be running.
type ProbeSelector struct {
	ProbeIdentificationPair
}

// Pairs returns the identification pair of the probe.
func (s *ProbeSelector) Pairs() []ProbeIdentificationPair {
	return []ProbeIdentificationPair{s.ProbeIdentificationPair}
}

func (s *ProbeSelector) validate(m *Manager) error {
	p, err := m.GetProbe(s.ProbeIdentificationPair)
	if err != nil {
		return err
	}
	if !p.running {
		return fmt.Errorf("probe %s is not running: %w", s.ProbeIdentificationPair, p.lastErr)
	}
	return nil
}

// AllOf requires every selector to be satisfied.
type AllOf struct {
	Selectors []ProbesSelector
}

// Pairs returns the identification pairs of all selectors.
func (s *AllOf) Pairs() []ProbeIdentificationPair { return pairsOf(s.Selectors) }

func (s *AllOf) validate(m *Manager) error { return errors.Join(validateAll(s.Selectors, m)...) }

// OneOf requires at least one selector to be satisfied. It serves the hooks
// that go by a different name depending on the kernel.
type OneOf struct {
	Selectors []ProbesSelector
}

// Pairs returns the identification pairs of all selectors.
func (s *OneOf) Pairs() []ProbeIdentificationPair { return pairsOf(s.Selectors) }

func (s *OneOf) validate(m *Manager) error {
	errs := validateAll(s.Selectors, m)
	if len(errs) < len(s.Selectors) {
		return nil
	}
	return fmt.Errorf("none of the alternative probes is running: %w", errors.Join(errs...))
}

// BestEffort activates the probes that can be attached and tolerates the
// absence of the others.
type BestEffort struct {
	Selectors []ProbesSelector
}

// Pairs returns the identification pairs of all selectors.
func (s *BestEffort) Pairs() []ProbeIdentificationPair { return pairsOf(s.Selectors) }

func (s *BestEffort) validate(*Manager) error { return nil }

func pairsOf(selectors []ProbesSelector) []ProbeIdentificationPair {
	pairs := make([]ProbeIdentificationPair, 0, len(selectors))
	for _, s := range selectors {
		pairs = append(pairs, s.Pairs()...)
	}
	return pairs
}

// validateAll returns the errors of the selectors that are not satisfied.
func validateAll(selectors []ProbesSelector, m *Manager) []error {
	var errs []error
	for _, s := range selectors {
		if err := s.validate(m); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}
