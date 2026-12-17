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

package policy

// RuleFilter decides if the rule is accepted. Rejected rules are dropped by the
// loader. The error tells the rule can't be checked, e.g. it has a malformed
// version constraint, and the rule is rejected too.
type RuleFilter func(*RuleDef) (bool, error)

// MacroFilter decides if the macro is accepted. Rejected macros are dropped
// by the loader.
type MacroFilter func(*MacroDef) (bool, error)

// EnabledRuleFilter accepts rules that are not explicitly disabled.
func EnabledRuleFilter(r *RuleDef) (bool, error) { return !r.IsDisabled(), nil }
