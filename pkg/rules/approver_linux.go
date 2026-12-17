//go:build linux

/*
 * Copyright 2026 by Mostafa Moradian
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
	"slices"
	"strconv"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/compiler/lexer"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
)

// AlwaysAllowed reports event types the process snapshotter consumes. Dropping
// one in the kernel would desynchronize process identity from live tasks, so no
// prefilter is ever installed for them regardless of what the rules ask for.
// Mirrored by the leading check in event_approved in c/common/approvers.h.
func AlwaysAllowed(t event.Type) bool {
	switch t {
	case event.Execve, event.Exit, event.Clone, event.Unknown:
		return true
	default:
		return false
	}
}

// Extraction is the conservative predicate set taken from one compiled
// filter. Unsupported is set when the AST contains a shape that cannot
// be proven as a superset of matches (OR, NOT, inequality, regex, range,
// function, bound field, or sequence).
type Extraction struct {
	Unsupported bool
	Types       []event.Type
	TypesScoped bool
	PIDs        []uint64
	FileExact   []string
	FilePrefix  []string
	Ports       []uint16
}

// TypePolicy is the in-kernel prefilter for one event type. DefaultAllow
// means userspace must see every event of that type. Otherwise an event
// must satisfy every required field, matching the union of allowed values.
type TypePolicy struct {
	DefaultAllow    bool
	RequirePID      bool
	RequireFilename bool
	RequirePort     bool
	PIDs            []uint64
	FileExact       []string
	FilePrefix      []string
	Ports           []uint16
}

// ApproverPlan is a platform-neutral description of per-type prefilters.
// It is derived from the compiled programs of the rules or the CLI filter,
// which remains a usage summary.
type ApproverPlan struct {
	policies map[event.Type]TypePolicy
}

// Sample is the subset of event fields the in-kernel approver can observe.
type Sample struct {
	Type      event.Type
	PID       uint64
	Filename  string
	Port      uint16
	Truncated bool
}

// AllowAllPlan returns a plan that never drops events.
func AllowAllPlan() *ApproverPlan {
	return &ApproverPlan{policies: map[event.Type]TypePolicy{}}
}

// PlanFromProgram builds a plan from a single compiled program, typically the
// CLI filter expression.
func PlanFromProgram(p *eval.Program) *ApproverPlan {
	if p == nil {
		return AllowAllPlan()
	}
	return BuildApproverPlan([]*eval.Program{p})
}

// ApproverPlan builds the in-kernel prefilter from the rules of the rule set.
func (rs *RuleSet) ApproverPlan() *ApproverPlan {
	progs := make([]*eval.Program, 0, rs.Len())
	for _, r := range rs.GetRules() {
		progs = append(progs, r.prog)
	}
	return BuildApproverPlan(progs)
}

// BuildApproverPlan unions extractable predicates across programs. A type is
// default-allow when any applicable program is unextractable, when no program
// applies, or when the applicable programs do not share a required field.
func BuildApproverPlan(progs []*eval.Program) *ApproverPlan {
	plan := AllowAllPlan()
	if len(progs) == 0 {
		return plan
	}

	byType := make(map[event.Type][]Extraction)
	blocked := make(map[event.Type]bool)

	for _, p := range progs {
		ex := ProgramExtraction(p)
		types := scopedTypes(ex)
		if ex.Unsupported {
			for _, typ := range types {
				blocked[typ] = true
			}
			continue
		}
		for _, typ := range types {
			byType[typ] = append(byType[typ], ex)
		}
	}

	for _, typ := range event.AllTypes() {
		if blocked[typ] || len(byType[typ]) == 0 {
			plan.policies[typ] = TypePolicy{DefaultAllow: true}
			continue
		}
		plan.policies[typ] = policyFromClauses(byType[typ])
	}
	return plan
}

// Union combines plans by intersecting required fields and unioning their
// allowed values. Any default-allow policy wins, which is the safe direction.
func Union(plans ...*ApproverPlan) *ApproverPlan {
	var out *ApproverPlan
	for _, p := range plans {
		if p == nil {
			continue
		}
		if out == nil {
			out = clonePlan(p)
			continue
		}
		for _, typ := range event.AllTypes() {
			out.policies[typ] = unionPolicy(out.Policy(typ), p.Policy(typ))
		}
	}
	if out == nil {
		return AllowAllPlan()
	}
	return out
}

// Policy returns the prefilter for an event type. Missing types default-allow.
func (p *ApproverPlan) Policy(t event.Type) TypePolicy {
	if p == nil || p.policies == nil {
		return TypePolicy{DefaultAllow: true}
	}
	pol, ok := p.policies[t]
	if !ok {
		return TypePolicy{DefaultAllow: true}
	}
	return pol
}

// Allows reports whether the kernel prefilter would keep the sample. A true
// userspace match must always produce true here; false positives are allowed.
func (p *ApproverPlan) Allows(s Sample) bool {
	if AlwaysAllowed(s.Type) {
		return true
	}
	pol := p.Policy(s.Type)
	if pol.DefaultAllow {
		return true
	}
	if pol.RequirePID && !slices.Contains(pol.PIDs, s.PID) {
		return false
	}
	if pol.RequireFilename && !s.Truncated && !matchFilename(pol, s.Filename) {
		return false
	}
	if pol.RequirePort && !slices.Contains(pol.Ports, s.Port) {
		return false
	}
	return true
}

// ProgramExtraction takes the conservative predicate set from the program.
func ProgramExtraction(p *eval.Program) Extraction {
	if p.IsConditionSequence() {
		// Sequence matching is stateful: an early stage has to reach userspace
		// for a later one to ever fire, so no stage can be prefiltered. The block
		// is scoped to the event types the rule set indexes the sequence by, so
		// the approver and the rule set cannot disagree about which types can
		// reach the rule.
		return Extraction{Unsupported: true, TypesScoped: true, Types: slices.Clone(p.GetEventTypes())}
	}
	return extractFromExpr(p.GetExpr())
}

func extractFromExpr(root ast.Node) Extraction {
	var ex Extraction
	if root == nil {
		ex.Unsupported = true
		return ex
	}
	ast.WalkFunc(root, func(n ast.Node) {
		switch node := n.(type) {
		case *ast.NotExpr, *ast.Function:
			ex.Unsupported = true
		case *ast.BinaryExpr:
			extractBinary(&ex, node)
		}
	})
	ex.Types = uniqueTypes(ex.Types)
	ex.PIDs = uniqueUint64(ex.PIDs)
	ex.FileExact = uniqueStrings(ex.FileExact)
	ex.FilePrefix = uniqueStrings(ex.FilePrefix)
	ex.Ports = uniqueUint16(ex.Ports)
	return ex
}

func extractBinary(ex *Extraction, expr *ast.BinaryExpr) {
	switch expr.Op {
	case lexer.And:
		return
	case lexer.Or:
		ex.Unsupported = true
		return
	}

	lhs, ok := expr.LHS.(*ast.FieldLiteral)
	if !ok {
		ex.Unsupported = true
		return
	}
	if _, ok := expr.RHS.(*ast.BoundFieldLiteral); ok {
		ex.Unsupported = true
		return
	}

	switch lhs.Field {
	case fields.EvtName:
		extractEventNames(ex, expr)
	case fields.EvtCategory:
		extractCategories(ex, expr)
	case fields.EvtPID, fields.PsPid:
		extractPIDs(ex, expr)
	case fields.FilePath:
		extractFilenames(ex, expr)
	case fields.NetDport:
		extractPorts(ex, expr)
	default:
		// ps.name is deliberately absent. The only process name the kernel can
		// read cheaply is the live task comm, while ps.name is snapshot state
		// captured at execve. They diverge under prctl(PR_SET_NAME) and when
		// the snapshot falls back to an executable basename longer than comm's
		// 16 bytes, either of which would drop a matching event.
		ex.Unsupported = true
	}
}

func extractEventNames(ex *Extraction, expr *ast.BinaryExpr) {
	if expr.Op != lexer.Eq && expr.Op != lexer.In {
		ex.Unsupported = true
		return
	}
	names, ok := rhsStrings(expr.RHS)
	if !ok {
		ex.Unsupported = true
		return
	}
	ex.TypesScoped = true
	for _, name := range names {
		typ, ok := event.ParseType(name)
		if !ok {
			continue
		}
		ex.Types = append(ex.Types, typ)
	}
}

func extractCategories(ex *Extraction, expr *ast.BinaryExpr) {
	if expr.Op != lexer.Eq && expr.Op != lexer.In {
		ex.Unsupported = true
		return
	}
	names, ok := rhsStrings(expr.RHS)
	if !ok {
		ex.Unsupported = true
		return
	}
	ex.TypesScoped = true
	for _, name := range names {
		cat, ok := event.ParseCategory(name)
		if !ok {
			continue
		}
		for _, typ := range event.AllTypes() {
			info := event.GetTypeInfo(typ)
			if info.Category == cat {
				ex.Types = append(ex.Types, typ)
			}
		}
	}
}

func extractPIDs(ex *Extraction, expr *ast.BinaryExpr) {
	if expr.Op != lexer.Eq && expr.Op != lexer.In {
		ex.Unsupported = true
		return
	}
	nums, ok := rhsUint64(expr.RHS)
	if !ok {
		ex.Unsupported = true
		return
	}
	ex.PIDs = append(ex.PIDs, nums...)
}

func extractFilenames(ex *Extraction, expr *ast.BinaryExpr) {
	switch expr.Op {
	case lexer.Eq, lexer.In:
		names, ok := rhsStrings(expr.RHS)
		if !ok {
			ex.Unsupported = true
			return
		}
		ex.FileExact = append(ex.FileExact, names...)
	case lexer.Startswith:
		names, ok := rhsStrings(expr.RHS)
		if !ok {
			ex.Unsupported = true
			return
		}
		for _, name := range names {
			if name == "" {
				continue
			}
			ex.FilePrefix = append(ex.FilePrefix, name)
		}
	case lexer.Matches:
		names, ok := rhsStrings(expr.RHS)
		if !ok {
			ex.Unsupported = true
			return
		}
		for _, name := range names {
			literal, prefix, ok := globAsPrefix(name)
			if !ok {
				ex.Unsupported = true
				return
			}
			switch {
			case literal != "":
				ex.FileExact = append(ex.FileExact, literal)
			case prefix != "":
				ex.FilePrefix = append(ex.FilePrefix, prefix)
			}
		}
	default:
		// imatches stays out: case folding the path in the kernel would have to
		// agree with unicode.ToLower on every rune userspace folds.
		ex.Unsupported = true
	}
}

func extractPorts(ex *Extraction, expr *ast.BinaryExpr) {
	if expr.Op != lexer.Eq && expr.Op != lexer.In {
		ex.Unsupported = true
		return
	}
	nums, ok := rhsUint64(expr.RHS)
	if !ok {
		ex.Unsupported = true
		return
	}
	for _, n := range nums {
		if n > 65535 {
			ex.Unsupported = true
			return
		}
		ex.Ports = append(ex.Ports, uint16(n))
	}
}

// scopedTypes resolves which event types an extraction speaks for. An
// extraction that names no event type at all covers every type, which is right
// for a CLI filter because the source evaluates it against every event. Rules
// are not in that position: rules.Engine discards a rule without an event name
// or category, so the compiler keeps unscoped rules out of the plan entirely
// rather than letting their predicates constrain anything here.
func scopedTypes(ex Extraction) []event.Type {
	if len(ex.Types) > 0 {
		return uniqueTypes(ex.Types)
	}
	if ex.TypesScoped {
		return nil
	}
	return event.AllTypes()
}

func policyFromClauses(clauses []Extraction) TypePolicy {
	reqPID, reqFile, reqPort := true, true, true
	for _, c := range clauses {
		if len(c.PIDs) == 0 {
			reqPID = false
		}
		if len(c.FileExact)+len(c.FilePrefix) == 0 {
			reqFile = false
		}
		if len(c.Ports) == 0 {
			reqPort = false
		}
	}
	if !reqPID && !reqFile && !reqPort {
		return TypePolicy{DefaultAllow: true}
	}
	pol := TypePolicy{
		RequirePID:      reqPID,
		RequireFilename: reqFile,
		RequirePort:     reqPort,
	}
	for _, c := range clauses {
		if reqPID {
			pol.PIDs = append(pol.PIDs, c.PIDs...)
		}
		if reqFile {
			pol.FileExact = append(pol.FileExact, c.FileExact...)
			pol.FilePrefix = append(pol.FilePrefix, c.FilePrefix...)
		}
		if reqPort {
			pol.Ports = append(pol.Ports, c.Ports...)
		}
	}
	pol.PIDs = uniqueUint64(pol.PIDs)
	pol.FileExact = uniqueStrings(pol.FileExact)
	pol.FilePrefix = uniqueStrings(pol.FilePrefix)
	pol.Ports = uniqueUint16(pol.Ports)
	return pol
}

func unionPolicy(a, b TypePolicy) TypePolicy {
	if a.DefaultAllow || b.DefaultAllow {
		return TypePolicy{DefaultAllow: true}
	}
	reqPID := a.RequirePID && b.RequirePID
	reqFile := a.RequireFilename && b.RequireFilename
	reqPort := a.RequirePort && b.RequirePort
	if !reqPID && !reqFile && !reqPort {
		return TypePolicy{DefaultAllow: true}
	}
	pol := TypePolicy{
		RequirePID:      reqPID,
		RequireFilename: reqFile,
		RequirePort:     reqPort,
	}
	if reqPID {
		pol.PIDs = uniqueUint64(append(append([]uint64{}, a.PIDs...), b.PIDs...))
	}
	if reqFile {
		pol.FileExact = uniqueStrings(append(append([]string{}, a.FileExact...), b.FileExact...))
		pol.FilePrefix = uniqueStrings(append(append([]string{}, a.FilePrefix...), b.FilePrefix...))
	}
	if reqPort {
		pol.Ports = uniqueUint16(append(append([]uint16{}, a.Ports...), b.Ports...))
	}
	return pol
}

func clonePlan(p *ApproverPlan) *ApproverPlan {
	out := AllowAllPlan()
	for typ, pol := range p.policies {
		out.policies[typ] = pol
	}
	return out
}

// globAsPrefix rewrites a matches pattern into the exact or prefix form the
// kernel can already evaluate. There is no in-kernel glob matcher because a
// backtracking one is not verifiable, so only patterns provably equivalent to
// one of those two forms are accepted:
//
//	/etc/passwd -> exact, no wildcard at all
//	/tmp/*      -> prefix, since '*' spans every remaining byte including '/'
//	*           -> vacuous, matches everything and constrains nothing
//
// A '*' anywhere but the end, or any '?', reports false and leaves the event
// type default-allow. Callers must pass the pattern through collapseStars so
// /tmp/** reaches here as /tmp/*.
func globAsPrefix(pattern string) (literal, prefix string, ok bool) {
	pattern = collapseStars(pattern)
	if strings.ContainsRune(pattern, '?') {
		return "", "", false
	}
	switch strings.Count(pattern, "*") {
	case 0:
		return pattern, "", true
	case 1:
		if !strings.HasSuffix(pattern, "*") {
			return "", "", false
		}
		return "", strings.TrimSuffix(pattern, "*"), true
	default:
		return "", "", false
	}
}

// collapseStars rewrites runs of '*' as a single '*'. The two are equivalent to
// matchCaseSensitive, which only ever remembers the most recent star position.
func collapseStars(pattern string) string {
	if !strings.Contains(pattern, "**") {
		return pattern
	}
	var b strings.Builder
	b.Grow(len(pattern))
	var prevStar bool
	for i := range len(pattern) {
		c := pattern[i]
		if c == '*' && prevStar {
			continue
		}
		prevStar = c == '*'
		b.WriteByte(c)
	}
	return b.String()
}

func matchFilename(pol TypePolicy, path string) bool {
	if slices.Contains(pol.FileExact, path) {
		return true
	}
	for _, prefix := range pol.FilePrefix {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

func rhsStrings(n ast.Node) ([]string, bool) {
	switch v := n.(type) {
	case *ast.StringLiteral:
		return []string{v.Value}, true
	case *ast.ListLiteral:
		return v.Values, true
	}
	return nil, false
}

func rhsUint64(n ast.Node) ([]uint64, bool) {
	switch v := n.(type) {
	case *ast.IntegerLiteral:
		if v.Value < 0 {
			return nil, false
		}
		return []uint64{uint64(v.Value)}, true
	case *ast.UnsignedLiteral:
		return []uint64{v.Value}, true
	case *ast.StringLiteral:
		n, err := strconv.ParseUint(v.Value, 10, 64)
		if err != nil {
			return nil, false
		}
		return []uint64{n}, true
	case *ast.ListLiteral:
		out := make([]uint64, 0, len(v.Values))
		for _, s := range v.Values {
			n, err := strconv.ParseUint(s, 10, 64)
			if err != nil {
				return nil, false
			}
			out = append(out, n)
		}
		return out, true
	}
	return nil, false
}

func uniqueTypes(in []event.Type) []event.Type {
	return unique(in, func(a, b event.Type) bool { return a == b })
}

func uniqueUint64(in []uint64) []uint64 {
	return unique(in, func(a, b uint64) bool { return a == b })
}

func uniqueUint16(in []uint16) []uint16 {
	return unique(in, func(a, b uint16) bool { return a == b })
}

func uniqueStrings(in []string) []string {
	return unique(in, func(a, b string) bool { return a == b })
}

func unique[T any](in []T, eq func(T, T) bool) []T {
	if len(in) == 0 {
		return nil
	}
	out := make([]T, 0, len(in))
	for _, v := range in {
		if slices.ContainsFunc(out, func(e T) bool { return eq(e, v) }) {
			continue
		}
		out = append(out, v)
	}
	return out
}
