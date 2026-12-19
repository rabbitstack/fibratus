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
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
)

// Field contains field meta attributes the evaluators need to extract the value.
type Field struct {
	Name  fields.Field
	Value string
	Arg   string

	// BoundVar determines the bound variable name for the bound field.
	BoundVar string

	// n is the argument parsed as an integer. It is set by NewField if the
	// argument is a number, so the evaluators that index into a collection,
	// e.g. ps.ancestor[1], don't parse it again for every event.
	n    int
	hasN bool
}

// NewField creates the field. A numeric argument is parsed here, once, instead
// of in the evaluator for every event.
func NewField(name fields.Field, value, arg string) Field {
	f := Field{Name: name, Value: value, Arg: arg}
	if arg != "" {
		if n, err := strconv.Atoi(arg); err == nil {
			f.n, f.hasN = n, true
		}
	}
	return f
}

// IntArg returns the argument of the field as an integer. It is the value
// parsed by NewField when available. A field that wasn't made by NewField,
// or whose argument isn't a number, falls back to parsing the argument, so
// the error is the one strconv reports.
func (f Field) IntArg() (int, error) {
	if f.hasN {
		return f.n, nil
	}
	return strconv.Atoi(f.Arg)
}

// IsBound indicates if this is the bound field.
func (f Field) IsBound() bool { return f.BoundVar != "" }

// String returns the field string representation.
func (f *Field) String() string {
	if f.Arg != "" {
		var b strings.Builder
		b.Grow(len(f.Value) + len(f.Arg) + 2)
		b.WriteString(f.Value)
		b.WriteByte('[')
		b.WriteString(f.Arg)
		b.WriteByte(']')
		return b.String()
	}
	return f.Value
}

// Fields is the set of unique fields referenced by an expression.
type Fields []Field

// Add adds a regular field. The field can carry an optional argument.
func (fields *Fields) Add(name fields.Field, val, arg string) {
	fields.add(name, val, arg, "")
}

// AddBound adds a bound field. Bound fields are the fields referenced
// through the bound variables of a sequence, e.g. $e1.ps.name. Their
// values are extracted from the events of the previous steps, never
// from the evaluated event.
func (fields *Fields) AddBound(name fields.Field, val, arg, variable string) {
	fields.add(name, val, arg, variable)
}

// add adds the field to the set. Fields that are already in
// the set, as determined by the field name and argument are
// ignored.
func (fields *Fields) add(name fields.Field, val, arg, variable string) {
	f := NewField(name, val, arg)
	f.BoundVar = variable
	*fields = append(*fields, f)

	slices.SortFunc(*fields, func(a, b Field) int {
		return cmp.Compare(a.String(), b.String())
	})

	*fields = slices.CompactFunc(*fields, func(a, b Field) bool {
		return a.String() == b.String()
	})
}

// Lookup returns the field by the field name or nil if the set doesn't have it.
func (fields Fields) Lookup(f fields.Field) *Field {
	for i := range fields {
		if fields[i].Name == f {
			return &fields[i]
		}
	}
	return nil
}

// Lookup returns the field by comparing its field literal string, or nil if the set doesn't have it.
func (fields Fields) LookupByExpr(expr string) *Field {
	for i := range fields {
		if fields[i].String() == expr {
			return &fields[i]
		}
	}
	return nil
}

// Segment is the attribute of the element that a bound variable stands for,
// e.g. the path in $mod.path.
type Segment struct {
	// BoundVar is the bound variable the segment is read through, e.g. $mod.
	BoundVar string
	// Name is the attribute of the element, e.g. path.
	Name fields.Segment
}

// Segments is the set of unique segments referenced by an expression.
type Segments []Segment

// Add adds the segment of the bound variable. A segment that is already
// in the set is ignored.
func (s *Segments) Add(boundVar string, name fields.Segment) {
	seg := Segment{BoundVar: boundVar, Name: name}
	if slices.Contains(*s, seg) {
		return
	}
	*s = append(*s, seg)
}

// Has tells if some bound variable reads the segment.
func (s Segments) Has(name fields.Segment) bool {
	return slices.ContainsFunc(s, func(seg Segment) bool { return seg.Name == name })
}
