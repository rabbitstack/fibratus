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

package probe

import (
	"math"
	"math/bits"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/rabbitstack/fibratus/internal/ebpf/approver"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/compiler/lexer"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/rules"
)

// The eBPF programs evaluate the approvers. They see the raw attributes of the event
// instead of what the rule fields make of them, so the comparisons are translated
// into the values the raw attributes must have. The translation may accept more than
// the comparison does, but never less.

// approverStats reads what the programs did to the events of the types that rules may
// narrow down.
func (p *Probe) approverStats() (map[string]ApproverStats, error) {
	approvers := p.approvers.Load()
	if approvers == nil {
		return nil, nil
	}
	stats := make(map[string]ApproverStats, len(*approvers))
	for _, scope := range approvers.Scopes() {
		c, err := p.manager.ApproverStats(uint16(scope.Type))
		if err != nil {
			return nil, err
		}
		// the programs may have rejected events since the first counter was read
		s := ApproverStats{Approvals: c.Checked - min(c.Checked, c.Rejected), Rejections: c.Rejected}
		if r := approvers.AcceptAllRule(scope); r != nil {
			s.AcceptAllRule = r.Name
		}
		stats[scope.Type.String()] = s
	}
	return stats, nil
}

// approverAttribute is the raw attribute behind a rule field.
type approverAttribute struct {
	approver.Attribute
	param string // the event parameter that has names for the values, if any
}

var approverAttributes = map[fields.Field]approverAttribute{
	fields.EvtRetval:       {Attribute: approver.Retval},
	fields.FileFDTarget:    {Attribute: approver.FDTarget},
	fields.NetFamily:       {approver.NetFamily, params.SockFamily},
	fields.NetDport:        {Attribute: approver.NetDport},
	fields.NetSport:        {Attribute: approver.NetSport},
	fields.PsSignal:        {approver.Signal, params.Signal},
	fields.PsPtraceRequest: {approver.PtraceRequest, params.PtraceRequest},
	fields.PsPrctlOption:   {approver.PrctlOption, params.PrctlOption},
	fields.BPFCmd:          {approver.BPFCmd, params.BPFCmd},
	fields.FileFlags:       {approver.FileFlags, params.FileFlags},
	fields.MemProtection:   {approver.MemProtection, params.MemProtect},
	fields.MemMmapFlags:    {approver.MmapFlags, params.MmapFlags},
	fields.FilePath:        {Attribute: approver.FilePath},
	fields.FilePathStem:    {Attribute: approver.FilePath},
	fields.FileName:        {Attribute: approver.FilePath},
	fields.FileExtension:   {Attribute: approver.FilePath},
	fields.FilePathTarget:  {Attribute: approver.FilePathTarget},
	fields.NetUnixPath:     {Attribute: approver.NetUnixPath},
}

// kernelApprovers translates the approvers of the event type for the eBPF programs.
// There are none if the rules are interested in all events of the type.
func kernelApprovers(a rules.Approvers, typ event.Type) []approver.Approver {
	approvers := a.For(rules.Scope{Type: typ})
	out := make([]approver.Approver, len(approvers))
	for i, ap := range approvers {
		for _, m := range ap.Matchers {
			if c, ok := kernelCondition(typ, m); ok {
				out[i] = append(out[i], c)
			}
		}
	}
	return out
}

// kernelCondition translates a comparison. The second return value is false if the
// programs can't check it.
func kernelCondition(typ event.Type, m rules.FieldMatcher) (approver.Condition, bool) {
	attr, ok := approverAttributes[m.Field.Name]
	if !ok {
		return approver.Condition{}, false
	}
	c := approver.Condition{Attribute: attr.Attribute}
	if attr.param == "" {
		if attr.Attribute < approver.FilePath {
			c.Values = numberValues(m)
		} else {
			c.Values = pathPatterns(m)
		}
		return c, true
	}

	schema := event.GetTypeInfo(typ).Params
	i := slices.IndexFunc(schema, func(p params.ParamInfo) bool { return p.Name == attr.param })
	if i < 0 || slices.ContainsFunc(m.Values, matchesNumber) {
		return approver.Condition{}, false
	}
	if p := schema[i]; p.Enum != nil {
		c.Values = enumValues(p, m)
	} else {
		c.Values = flagValues(p, m)
	}
	return c, true
}

// numberValues returns the numbers that satisfy the comparison.
func numberValues(m rules.FieldMatcher) approver.Numbers {
	var out approver.Numbers
	for _, v := range m.Values {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			continue // not a number, so nothing is equal to it
		}
		// if there is nothing below or above, the range overflows and has all numbers
		below := approver.Range{From: math.MinInt64, To: n - 1}
		equal := approver.Range{From: n, To: n}
		above := approver.Range{From: n + 1, To: math.MaxInt64}
		switch m.Op {
		case lexer.Neq:
			out = append(out, below, above)
		case lexer.Lt:
			out = append(out, below)
		case lexer.Lte:
			out = append(out, below, equal)
		case lexer.Gt:
			out = append(out, above)
		case lexer.Gte:
			out = append(out, equal, above)
		default:
			out = append(out, equal)
		}
	}
	return out
}

// matchesNumber tells if the operand can match the values that have no name. The
// fields render them as decimal or hexadecimal numbers.
func matchesNumber(operand string) bool {
	return strings.Trim(strings.ToLower(operand), "0123456789abcdefx-*?") == ""
}

// enumValues returns the numbers whose name satisfies the comparison.
func enumValues(p params.ParamInfo, m rules.FieldMatcher) approver.Numbers {
	var out approver.Numbers
	for v, name := range p.Enum {
		if v == 0 && p.Optional {
			continue // the parameter is absent
		}
		if m.Matcher.Match(name) {
			n := int64(int32(v))
			out = append(out, approver.Range{From: n, To: n})
		}
	}
	return out
}

// flagValues returns the bitmasks that can have the flags the comparison asks for. The
// programs look at the bytes of the bitmask one by one, so a single byte has to do as
// evidence of a flag. If all of the flags are required, the byte that most of them are
// in is decisive.
func flagValues(p params.ParamInfo, m rules.FieldMatcher) approver.Flags {
	found := countFlags(p, m.Matcher)
	var out approver.Flags
	if m.Op != lexer.Intersects && m.Op != lexer.IIntersects {
		for index := range found {
			for b, n := range found[index] {
				if n > 0 {
					out.Accept(index, uint8(b))
				}
			}
		}
		return out
	}

	decisive, most := 0, 0
	for index := range found {
		if n := slices.Max(found[index][:]); n > most {
			decisive, most = index, n
		}
	}
	for b, n := range found[decisive] {
		if n == most {
			out.Accept(decisive, uint8(b))
		}
	}
	return out
}

// countFlags returns the number of flags with a matching name by the index and the value
// of the byte that is evidence of them.
func countFlags(p params.ParamInfo, name rules.Matcher) [4][256]int {
	var found [4][256]int
	for _, f := range p.Flags {
		index := bits.TrailingZeros64(f.Value) / 8
		if index >= len(found) || !name.Match(f.Name) {
			continue
		}
		part := uint8(f.Value >> (8 * index))
		for b := range found[index] {
			if uint8(b)&part == part {
				found[index][b]++
			}
		}
	}

	// The lowest byte may have a name that isn't one of a flag, such as the access mode
	// of a file, or the protection of memory that can't be accessed.
	format := p.Flags.Format
	if p.Format != nil {
		format = p.Format
	}
	for b := range found[0] {
		first, _, _ := strings.Cut(format(uint64(b)), "|")
		isFlag := slices.ContainsFunc(p.Flags, func(f params.Flag) bool { return f.Value != 0 && f.Name == first })
		if !isFlag && name.Match(first) {
			found[0][b]++
		}
	}
	return found
}

// pathPatterns returns the patterns of the paths the comparison holds for. The field may
// only stand for a part of the path.
func pathPatterns(m rules.FieldMatcher) approver.Strings {
	var out approver.Strings
	for _, v := range m.Values {
		p := patternOf(m.Op, v)
		switch m.Field.Name {
		case fields.FileName:
			out = append(out, p, approver.Pattern{Text: "*/" + p.Text, Fold: p.Fold})
		case fields.FileExtension:
			out = append(out, approver.Pattern{Text: "*" + p.Text, Fold: p.Fold})
		case fields.FilePathStem:
			out = append(out, p, approver.Pattern{Text: p.Text + ".*", Fold: p.Fold})
		default:
			out = append(out, p)
		}
	}
	if m.Field.Name == fields.FileName && m.Matcher.Match(path.Base("")) {
		out = append(out, approver.Pattern{}) // the name isn't empty if there is no path
	}
	return out
}

// patternOf returns the pattern of the strings the comparison with the operand holds for.
func patternOf(op lexer.Token, operand string) approver.Pattern {
	text := approver.Quote(operand)
	switch op {
	case lexer.Startswith, lexer.IStartswith:
		text += "*"
	case lexer.Endswith, lexer.IEndswith:
		text = "*" + text
	case lexer.Contains, lexer.IContains:
		text = "*" + text + "*"
	case lexer.Matches, lexer.IMatches:
		text = strings.Map(func(r rune) rune {
			if r == utf8.RuneError {
				return '?' // it matches every malformed character
			}
			return r
		}, strings.ReplaceAll(operand, `\`, `\\`))
	}
	switch op {
	case lexer.IEq, lexer.IIn, lexer.IStartswith, lexer.IEndswith, lexer.IContains, lexer.IMatches:
		return approver.Pattern{Text: text, Fold: true}
	}
	return approver.Pattern{Text: text}
}
