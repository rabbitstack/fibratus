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
	"time"

	scannerv1 "github.com/rabbitstack/fibratus/api/scanner/v1"
	"github.com/rabbitstack/fibratus/pkg/yara/types"
)

// Result is the outcome of a scan. It comes from a process that isn't trusted.
type Result struct {
	Matches []types.MatchRule
	// ScannedBytes is how much of the target was scanned.
	ScannedBytes uint64
	Duration     time.Duration
	// TimedOut is set if the scan was canceled. There can be matches anyway.
	TimedOut bool
	// Truncated is set if there were more matches than fit into the response.
	Truncated bool
}

func newResult(scan *scannerv1.ScanResponse) Result {
	result := Result{
		ScannedBytes: scan.GetScannedBytes(),
		Duration:     time.Duration(scan.GetDurationMs()) * time.Millisecond,
		TimedOut:     scan.GetStatus() == scannerv1.ScanStatus_SCAN_STATUS_TIMED_OUT,
		Truncated:    scan.GetTruncated(),
	}
	if len(scan.GetMatches()) == 0 {
		return result
	}
	result.Matches = make([]types.MatchRule, len(scan.GetMatches()))
	for i, match := range scan.GetMatches() {
		result.Matches[i] = newMatch(match)
	}
	return result
}

func newMatch(match *scannerv1.RuleMatch) types.MatchRule {
	rule := types.MatchRule{
		Rule:      match.GetRule(),
		Namespace: match.GetNamespace(),
		Tags:      match.GetTags(),
		Metas:     make([]types.Meta, len(match.GetMetas())),
		Strings:   make([]types.MatchString, len(match.GetStrings())),
	}
	for i, meta := range match.GetMetas() {
		rule.Metas[i] = types.Meta{Identifier: meta.GetIdentifier(), Value: metaValue(meta)}
	}
	for i, s := range match.GetStrings() {
		rule.Strings[i] = types.MatchString{Name: s.GetIdentifier(), Offset: s.GetOffset(), Data: s.GetData()}
	}
	return rule
}

func metaValue(meta *scannerv1.Meta) any {
	switch v := meta.GetValue().(type) {
	case *scannerv1.Meta_Integer:
		return int(v.Integer)
	case *scannerv1.Meta_Float:
		return v.Float
	case *scannerv1.Meta_Boolean:
		return v.Boolean
	case *scannerv1.Meta_Text:
		return v.Text
	case *scannerv1.Meta_Data:
		return string(v.Data)
	}
	return nil
}
