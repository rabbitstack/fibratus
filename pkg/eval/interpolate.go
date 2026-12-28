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
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/event"
)

// modifierRegexp matches the field modifiers in the text to interpolate.
var modifierRegexp = regexp.MustCompile(`%([1-9]?)\.?([a-z0-9A-Z\[\]._]+)`)

// modifier is the field modifier found in the text.
type modifier struct {
	// start and end are the position of the modifier in the text
	start, end int
	// ordinal selects the event of the sequence, counted from one
	ordinal string
	// field is the field as written, e.g. ps.name, or evt.arg[name]
	field string
	name  fields.Field
	arg   string
}

// modifiers returns the field modifiers of the text. The dot that ends a
// sentence, e.g. in `started by %ps.name.`, is not part of the field name.
func modifiers(s string) []modifier {
	var mods []modifier
	for _, m := range modifierRegexp.FindAllStringSubmatchIndex(s, -1) {
		field := strings.TrimRight(s[m[4]:m[5]], ".")
		name, arg := field, ""
		if n, k := strings.Index(field, "["), strings.Index(field, "]"); n >= 0 && k > n {
			name, arg = field[:n], field[n+1:k]
		}
		mods = append(mods, modifier{
			start: m[0], end: m[4] + len(field), ordinal: s[m[2]:m[3]], field: field, name: fields.Field(name), arg: arg,
		})
	}
	return mods
}

// Interpolation is the text with field modifiers and the fields they refer to.
type Interpolation struct {
	text   string
	fields Fields
}

// NewInterpolation creates the interpolation of the text. It is an error if
// a modifier refers to a field that doesn't exist.
func NewInterpolation(text string) (*Interpolation, error) {
	i := &Interpolation{text: text}
	for _, m := range modifiers(text) {
		if _, ok := fields.Lookup(m.name); !ok {
			return nil, fmt.Errorf("unknown field %%%s in the text %q", m.field, text)
		}
		i.fields.Add(m.name, string(m.name), m.arg)
	}
	return i, nil
}

// InterpolateFields replaces all occurrences of field modifiers in the text of the
// program interpolation with values extracted from the events. Field modifiers may
// contain a leading ordinal which refers to the event in particular sequence stage.
// Otherwise, the modifier is a well-known field name prepended with the `%` symbol.
// The modifier that has no value in the event is replaced with N/A. It returns an
// empty string if the program was created without the interpolation, see WithInterpolation.
func (p *Program) InterpolateFields(evts []*event.Event) string {
	if p == nil || p.interpolation == nil {
		return ""
	}
	s := p.interpolation.text
	// Every modifier is replaced where it was found. The name of a field may begin like
	// the one of another field, and a value may look like a modifier.
	var b strings.Builder
	var pos int
	for _, m := range modifiers(s) {
		i := 1
		if m.ordinal != "" {
			var err error
			if i, err = strconv.Atoi(m.ordinal); err != nil {
				continue
			}
		}
		if i-1 > len(evts)-1 {
			continue
		}
		var val any
		if f := p.interpolation.fields.LookupByExpr(m.field); f != nil {
			val = p.valueOf(*f, evts[i-1])
		}
		b.WriteString(s[pos:m.start])
		if !isEmpty(val) {
			fmt.Fprintf(&b, "%v", val)
		} else {
			b.WriteString("N/A")
		}
		pos = m.end
	}
	b.WriteString(s[pos:])
	return b.String()
}

// valueOf reads the field from the event. It returns nil if there is
// no evaluator for the field.
func (p *Program) valueOf(f Field, evt *event.Event) any {
	var evaluator Evaluator
	var err error
	if fields.IsParameterized(f.Name) {
		evaluator, err = p.model.GetEvaluatorWithArg(f.Name, f.Arg)
	} else {
		evaluator, err = p.model.GetEvaluator(f.Name)
	}
	if err != nil || evaluator == nil {
		return nil
	}
	ctx := AcquireCtx()
	defer ctx.Release()
	ctx.Evt, ctx.Resolvers = evt, p.resolvers
	return evaluator.Eval(ctx)
}

// isEmpty tells if the value stands for the absence of the value. The field that
// the event can't serve evaluates to the default value of its type, so the empty
// string, slice and address are treated the same as no value.
func isEmpty(val any) bool {
	switch v := val.(type) {
	case nil:
		return true
	case string:
		return v == ""
	case []string:
		return len(v) == 0
	case net.IP:
		return len(v) == 0
	}
	return false
}
