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

package eval

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
	"github.com/rabbitstack/fibratus/pkg/compiler/functions"
	"github.com/rabbitstack/fibratus/pkg/util/entropy"
	"github.com/rabbitstack/fibratus/pkg/util/wildcard"
)

// LowerStringEvaluator evaluates the lower function, which converts the
// string to lower case.
type LowerStringEvaluator struct {
	Str FunctionArgEvaluator
}

func (e *LowerStringEvaluator) Eval(ctx *Context) any {
	return strings.ToLower(e.Str.Str(ctx))
}

// UpperStringEvaluator evaluates the upper function, which converts the
// string to upper case.
type UpperStringEvaluator struct {
	Str FunctionArgEvaluator
}

func (e *UpperStringEvaluator) Eval(ctx *Context) any {
	return strings.ToUpper(e.Str.Str(ctx))
}

// LtrimEvaluator evaluates the ltrim function, which removes the prefix from the string.
type LtrimEvaluator struct {
	Str, Prefix FunctionArgEvaluator
}

func (e *LtrimEvaluator) Eval(ctx *Context) any {
	return strings.TrimPrefix(e.Str.Str(ctx), e.Prefix.Str(ctx))
}

// RtrimEvaluator evaluates the rtrim function, which removes the suffix from the string.
type RtrimEvaluator struct {
	Str, Suffix FunctionArgEvaluator
}

func (e *RtrimEvaluator) Eval(ctx *Context) any {
	return strings.TrimSuffix(e.Str.Str(ctx), e.Suffix.Str(ctx))
}

// ReplaceEvaluator evaluates the replace function. The replacements are the
// pairs of the old and the new string, applied in order. Where there are
// more than one pair, they stop at the first one that isn't made of strings,
// and a trailing old string without the new one is ignored.
type ReplaceEvaluator struct {
	Str          FunctionArgEvaluator
	Replacements []FunctionArgEvaluator
}

func (e *ReplaceEvaluator) Eval(ctx *Context) any {
	s := e.Str.Str(ctx)
	if len(e.Replacements) == 2 {
		return strings.ReplaceAll(s, e.Replacements[0].Str(ctx), e.Replacements[1].Str(ctx))
	}
	for i := 0; i+1 < len(e.Replacements); i += 2 {
		old, ok := e.Replacements[i].Eval(ctx).(string)
		if !ok {
			break
		}
		repl, ok := e.Replacements[i+1].Eval(ctx).(string)
		if !ok {
			break
		}
		s = strings.ReplaceAll(s, old, repl)
	}
	return s
}

// SplitEvaluator evaluates the split function, which splits the string
// by the separator.
type SplitEvaluator struct {
	Str, Sep FunctionArgEvaluator
}

func (e *SplitEvaluator) Eval(ctx *Context) any {
	return strings.Split(e.Str.Str(ctx), e.Sep.Str(ctx))
}

// SubstrEvaluator evaluates the substr function. The string is returned
// as it is if the bounds are out of its range.
type SubstrEvaluator struct {
	Str FunctionArgEvaluator
	// Start is the position of the first byte.
	Start FunctionArgEvaluator
	// End the position that the substring ends before.
	End *FunctionArgEvaluator
}

func newSubstrEvaluator(args []OperandEvaluator) *SubstrEvaluator {
	e := &SubstrEvaluator{
		Str:   FunctionArgEvaluator{args[0]},
		Start: FunctionArgEvaluator{args[1]},
	}
	if len(args) > 2 {
		e.End = &FunctionArgEvaluator{args[2]}
	}
	return e
}

func (e *SubstrEvaluator) Eval(ctx *Context) any {
	s := e.Str.Str(ctx)
	start, ok := e.Start.intVal(ctx)
	if !ok {
		return false
	}
	if e.End == nil {
		if start >= 0 && start < len(s) {
			return s[start:]
		}
		return s
	}
	end, ok := e.End.intVal(ctx)
	if !ok {
		return false
	}
	if start >= 0 && end >= start && end < len(s) {
		return s[start:end]
	}
	return s
}

// IndexOfEvaluator evaluates the indexof function, which returns the position of the
// substring. The order tells which position it is: first, any, last or lastany.
type IndexOfEvaluator struct {
	Str, Substr FunctionArgEvaluator
	// Order is nil for the first position
	Order *FunctionArgEvaluator
}

func newIndexOfEvaluator(args []OperandEvaluator) *IndexOfEvaluator {
	e := &IndexOfEvaluator{
		Str:    FunctionArgEvaluator{args[0]},
		Substr: FunctionArgEvaluator{args[1]},
	}
	if len(args) > 2 {
		e.Order = &FunctionArgEvaluator{args[2]}
	}
	return e
}

func (e *IndexOfEvaluator) Eval(ctx *Context) any {
	s, substr := e.Str.Str(ctx), e.Substr.Str(ctx)
	if e.Order == nil {
		return strings.Index(s, substr)
	}
	switch e.Order.Str(ctx) {
	case "first":
		return strings.Index(s, substr)
	case "any":
		return strings.IndexAny(s, substr)
	case "last":
		return strings.LastIndex(s, substr)
	case "lastany":
		return strings.LastIndexAny(s, substr)
	}
	return false
}

// LengthEvaluator evaluates the length function, which returns the number of
// the characters of the string, or the number of the elements of the slice.
type LengthEvaluator struct {
	Arg FunctionArgEvaluator
}

func (e *LengthEvaluator) Eval(ctx *Context) any {
	switch v := e.Arg.Eval(ctx).(type) {
	case string:
		return len([]rune(v))
	case []string:
		return len(v)
	}
	return -1
}

// ConcatEvaluator evaluates the concat function, which joins the strings and
// the integers. The values of any other type are skipped.
type ConcatEvaluator struct {
	Args []FunctionArgEvaluator
}

func (e *ConcatEvaluator) Eval(ctx *Context) any {
	var sb strings.Builder
	for _, arg := range e.Args {
		switch v := arg.Eval(ctx).(type) {
		case string:
			sb.WriteString(v)
		case int:
			sb.WriteString(strconv.FormatInt(int64(v), 10))
		case uint:
			sb.WriteString(strconv.FormatInt(int64(v), 10))
		case int8:
			sb.WriteString(strconv.FormatInt(int64(v), 10))
		case uint8:
			sb.WriteString(strconv.FormatInt(int64(v), 10))
		case int16:
			sb.WriteString(strconv.FormatInt(int64(v), 10))
		case uint16:
			sb.WriteString(strconv.FormatInt(int64(v), 10))
		case int32:
			sb.WriteString(strconv.FormatInt(int64(v), 10))
		case uint32:
			sb.WriteString(strconv.FormatInt(int64(v), 10))
		case int64:
			sb.WriteString(strconv.FormatInt(v, 10))
		case uint64:
			sb.WriteString(strconv.FormatInt(int64(v), 10))
		}
	}
	return sb.String()
}

// MD5Evaluator evaluates the md5 function, which returns the hex-encoded hash
// of a string or of the bytes.
type MD5Evaluator struct {
	Arg FunctionArgEvaluator
}

func (e *MD5Evaluator) Eval(ctx *Context) any {
	var data []byte
	switch v := e.Arg.Eval(ctx).(type) {
	case []byte:
		data = v
	case string:
		data = []byte(v)
	}
	if data == nil {
		return false
	}
	hash := md5.Sum(data)
	return hex.EncodeToString(hash[:])
}

// EntropyEvaluator evaluates the entropy function, which returns the entropy of
// the string. Shannon is the only algorithm.
type EntropyEvaluator struct {
	Str FunctionArgEvaluator
	// Algo is nil for the default algorithm
	Algo *FunctionArgEvaluator
}

func newEntropyEvaluator(args []OperandEvaluator) *EntropyEvaluator {
	e := &EntropyEvaluator{
		Str: FunctionArgEvaluator{args[0]},
	}
	if len(args) > 1 {
		e.Algo = &FunctionArgEvaluator{args[1]}
	}
	return e
}

func (e *EntropyEvaluator) Eval(ctx *Context) any {
	s := e.Str.Str(ctx)
	if e.Algo == nil {
		return entropy.Shannon(s)
	}
	switch e.Algo.Str(ctx) {
	case "shannon":
		return entropy.Shannon(s)
	}
	return false
}

// CountEvaluator evaluates the count function, which counts the words
// of the string, or the elements of the slice, that match the wildcard pattern.
type CountEvaluator struct {
	Str, Pattern FunctionArgEvaluator
	// CaseInsensitive is nil if the match is case-insensitive
	CaseInsensitive *FunctionArgEvaluator
}

func newCountEvaluator(args []OperandEvaluator) *CountEvaluator {
	e := &CountEvaluator{
		Str:     FunctionArgEvaluator{args[0]},
		Pattern: FunctionArgEvaluator{args[1]},
	}
	if len(args) > 2 {
		e.CaseInsensitive = &FunctionArgEvaluator{args[2]}
	}
	return e
}

func (e *CountEvaluator) Eval(ctx *Context) any {
	pattern := e.Pattern.Str(ctx)
	caseInsensitive := true
	if e.CaseInsensitive != nil {
		caseInsensitive = e.CaseInsensitive.Bool(ctx)
	}
	// the wildcard flag is whether the match is case-sensitive
	matches := func(s string) bool { return wildcard.Match(pattern, s, !caseInsensitive) }

	var count int
	switch v := e.Str.Eval(ctx).(type) {
	case string:
		for _, word := range strings.Fields(v) {
			if matches(word) {
				count++
			}
		}
	case []string:
		for _, s := range v {
			if matches(s) {
				count++
			}
		}
	}
	return count
}

// PathBaseEvaluator evaluates the base function, which returns the last element
// of the path, or of every path of the slice. The extension is removed if the
// optional argument is false.
type PathBaseEvaluator struct {
	Path FunctionArgEvaluator
	// Ext tells whether to keep the extension. It is nil to keep it.
	Ext *FunctionArgEvaluator
}

func newPathBaseEvaluator(args []OperandEvaluator) *PathBaseEvaluator {
	e := &PathBaseEvaluator{
		Path: FunctionArgEvaluator{args[0]},
	}
	if len(args) > 1 {
		e.Ext = &FunctionArgEvaluator{args[1]}
	}
	return e
}

func (e *PathBaseEvaluator) Eval(ctx *Context) any {
	switch p := e.Path.Eval(ctx).(type) {
	case string:
		return e.trimExt(ctx, filepath.Base(p))
	case []string:
		paths := make([]string, len(p))
		for i, path := range p {
			paths[i] = e.trimExt(ctx, filepath.Base(path))
		}
		return paths
	}
	return nil
}

func (e *PathBaseEvaluator) trimExt(ctx *Context, base string) string {
	if e.Ext == nil {
		return base
	}
	if keep := e.Ext.Bool(ctx); !keep {
		if n := strings.LastIndex(base, "."); n > 0 {
			return base[:n]
		}
	}
	return base
}

// DirEvaluator evaluates the dir function, which returns all but the last
// element of the path, or of every path of the slice.
type DirEvaluator struct {
	Path FunctionArgEvaluator
}

func (e *DirEvaluator) Eval(ctx *Context) any {
	switch p := e.Path.Eval(ctx).(type) {
	case string:
		return filepath.Dir(p)
	case []string:
		dirs := make([]string, len(p))
		for i, path := range p {
			dirs[i] = filepath.Dir(path)
		}
		return dirs
	}
	return nil
}

// ExtEvaluator evaluates the ext function, which returns the file extension.
// The leading dot is removed if the optional argument is false.
type ExtEvaluator struct {
	Path FunctionArgEvaluator
	// Dot tells whether to keep the dot. It is nil to keep it.
	Dot *FunctionArgEvaluator
}

func newExtEvaluator(args []OperandEvaluator) *ExtEvaluator {
	e := &ExtEvaluator{
		Path: FunctionArgEvaluator{args[0]},
	}
	if len(args) > 1 {
		e.Dot = &FunctionArgEvaluator{args[1]}
	}
	return e
}

func (e *ExtEvaluator) Eval(ctx *Context) any {
	ext := filepath.Ext(e.Path.Str(ctx))
	if ext != "" && e.Dot != nil && !e.Dot.Bool(ctx) {
		return ext[1:]
	}
	return ext
}

// GlobEvaluator evaluates the glob function, which returns the names of the
// files that match the pattern.
type GlobEvaluator struct {
	Pattern FunctionArgEvaluator
}

func (e *GlobEvaluator) Eval(ctx *Context) any {
	matches, err := filepath.Glob(e.Pattern.Str(ctx))
	if err != nil {
		return nil
	}
	return matches
}

// IsAbsEvaluator evaluates the is_abs function, which tells if the path is absolute.
type IsAbsEvaluator struct {
	Path FunctionArgEvaluator
}

func (e *IsAbsEvaluator) Eval(ctx *Context) any {
	return filepath.IsAbs(e.Path.Str(ctx))
}

// VolumeEvaluator evaluates the volume function, which returns the leading
// volume name of the path.
type VolumeEvaluator struct {
	Path FunctionArgEvaluator
}

func (e *VolumeEvaluator) Eval(ctx *Context) any {
	return filepath.VolumeName(e.Path.Str(ctx))
}

// SymlinkEvaluator evaluates the symlink function, which returns the path
// the symbolic link points to. The path itself is returned if it isn't a link.
type SymlinkEvaluator struct {
	Path FunctionArgEvaluator
}

func (e *SymlinkEvaluator) Eval(ctx *Context) any {
	path := e.Path.Str(ctx)
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return path
	}
	return target
}

// compileFunction compiles the function call into the evaluator of the
// function. The arguments of the call are compiled first, and the foreach
// function takes its arguments apart on its own, since two of them are the
// predicate and the variable that it binds, not the values.
//
// The functions of the rule language are evaluators too. A function is compiled
// into an evaluator in the way a field is, except that the field evaluator reads
// a value from the event, and the function evaluator computes a value from the
// evaluators of its arguments, which are the fields, the literals and other
// function calls. The evaluators of the functions have the type of the
// function, e.g. LowerStringEvaluator, CIDREvaluator, or ForeachEvaluator, and
// are grouped in the files by what they work on:
//
//   - string.go: the string functions, e.g. lower, upper, split or replace
//   - regex.go: the regular expression function
//   - cidr.go: the CIDR function
//   - path.go: the file path functions, e.g. base, dir or ext
//   - sys.go: the functions that query the system, e.g. get_reg_value
//   - yara.go: the YARA function
//   - collection.go: the foreach function
//
// A function that can't compute its value returns the undefined value of the
// call: false for a call that is missing the arguments it needs, and nil if
// there is nothing to return.
func (t *Tree) compileFunction(expr *ast.Function) (FunctionEvaluator, error) {
	fn, ok := functions.Parse(expr.Name)
	if !ok {
		return nil, fmt.Errorf("unknown function: %s", expr.Name)
	}
	var (
		evaluator FunctionEvaluator
		err       error
	)
	if fn == functions.ForeachFn {
		evaluator, err = newForeach(expr, t.model)
	} else {
		args := make([]OperandEvaluator, len(expr.Args))
		for i, arg := range expr.Args {
			args[i], err = t.compileNode(arg)
			if err != nil {
				return nil, err
			}
		}
		evaluator, err = getFunctionEvaluator(fn, args)
	}
	if err != nil {
		return nil, err
	}
	return evaluator, nil
}

// newFunction returns the evaluator of the function that is called with the
// arguments. It is the counterpart of GetEvaluator for the functions.
func newFunction(fn functions.Fn, args []OperandEvaluator) (FunctionEvaluator, error) {
	if desc, ok := functions.Lookup(fn.String()); ok && len(args) < desc.RequiredArgs() {
		return nil, fmt.Errorf("%s function requires %d argument(s) but %d argument(s) given", fn, desc.RequiredArgs(), len(args))
	}
	switch fn {
	// string functions
	case functions.LowerFn:
		return &LowerStringEvaluator{Str: FunctionArgEvaluator{args[0]}}, nil
	case functions.UpperFn:
		return &UpperStringEvaluator{Str: FunctionArgEvaluator{args[0]}}, nil
	case functions.LtrimFn:
		return &LtrimEvaluator{Str: FunctionArgEvaluator{args[0]}, Prefix: FunctionArgEvaluator{args[1]}}, nil
	case functions.RtrimFn:
		return &RtrimEvaluator{Str: FunctionArgEvaluator{args[0]}, Suffix: FunctionArgEvaluator{args[1]}}, nil
	case functions.ReplaceFn:
		repls := make([]FunctionArgEvaluator, len(args)-1)
		for i, arg := range args[1:] {
			repls[i] = FunctionArgEvaluator{arg}
		}
		return &ReplaceEvaluator{Str: FunctionArgEvaluator{args[0]}, Replacements: repls}, nil
	case functions.SplitFn:
		return &SplitEvaluator{Str: FunctionArgEvaluator{args[0]}, Sep: FunctionArgEvaluator{args[1]}}, nil
	case functions.SubstrFn:
		return newSubstrEvaluator(args), nil
	case functions.IndexOfFn:
		return newIndexOfEvaluator(args), nil
	case functions.LengthFn:
		return &LengthEvaluator{Arg: FunctionArgEvaluator{args[0]}}, nil
	case functions.ConcatFn:
		evals := make([]FunctionArgEvaluator, len(args))
		for i, arg := range args {
			evals[i] = FunctionArgEvaluator{arg}
		}
		return &ConcatEvaluator{Args: evals}, nil
	case functions.MD5Fn:
		if len(args) != 1 {
			return &ConstEvaluator{Value: false}, nil
		}
		return &MD5Evaluator{Arg: FunctionArgEvaluator{args[0]}}, nil
	case functions.EntropyFn:
		return newEntropyEvaluator(args), nil
	case functions.CountFn:
		return newCountEvaluator(args), nil
	// regular expressions
	case functions.RegexFn:
		evals := make([]FunctionArgEvaluator, len(args))
		for i, arg := range args {
			evals[i] = FunctionArgEvaluator{arg}
		}
		return newRegexEvaluator(evals), nil
	// networking
	case functions.CIDRContainsFn:
		evals := make([]FunctionArgEvaluator, len(args))
		for i, arg := range args {
			evals[i] = FunctionArgEvaluator{arg}
		}
		return newCIDREvaluator(evals), nil
	// file paths
	case functions.BaseFn:
		return newPathBaseEvaluator(args), nil
	case functions.DirFn:
		return &DirEvaluator{Path: FunctionArgEvaluator{args[0]}}, nil
	case functions.ExtFn:
		return newExtEvaluator(args), nil
	case functions.GlobFn:
		return &GlobEvaluator{Pattern: FunctionArgEvaluator{args[0]}}, nil
	case functions.IsAbsFn:
		return &IsAbsEvaluator{Path: FunctionArgEvaluator{args[0]}}, nil
	case functions.VolumeFn:
		return &VolumeEvaluator{Path: FunctionArgEvaluator{args[0]}}, nil
	case functions.SymlinkFn:
		return &SymlinkEvaluator{Path: FunctionArgEvaluator{args[0]}}, nil
	case functions.YaraFn:
		return newYaraEvaluator(args), nil
	}
	return nil, fmt.Errorf("unsupported function: %s", fn)
}
