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
	"fmt"

	semver "github.com/hashicorp/go-version"
	"github.com/rabbitstack/fibratus/pkg/policy"
	log "github.com/sirupsen/logrus"
)

// NewEngineVersionFilter returns the rule filter that rejects the rules needing
// a newer engine than the given version. The pre-release and metadata parts of
// the version are ignored, so a release candidate runs the rules of its release.
// A nil version accepts every rule, which is the case of the development builds.
func NewEngineVersionFilter(v *semver.Version) policy.RuleFilter {
	if v == nil {
		return func(*policy.RuleDef) (bool, error) { return true, nil }
	}
	seg := v.Segments64()
	engine, err := semver.NewVersion(fmt.Sprintf("%d.%d.%d", seg[0], seg[1], seg[2]))
	if err != nil {
		engine = v
	}
	return func(r *policy.RuleDef) (bool, error) {
		if r.MinEngineVersion == "" {
			return true, nil
		}
		minVer, err := semver.NewSemver(r.MinEngineVersion)
		if err != nil {
			return false, fmt.Errorf("malformed minimum engine version %s: %w", r.MinEngineVersion, err)
		}
		if minVer.GreaterThan(engine) {
			log.Warnf("%q rule needs engine version [%s] but current version is [%s]. "+
				"The rule is not loaded", r.Name, r.MinEngineVersion, engine)
			return false, nil
		}
		return true, nil
	}
}
