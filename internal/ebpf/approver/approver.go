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

// Package approver compiles the conditions an event has to meet into the tables that
// the eBPF programs consult before they report it.
//
// Every approver of an event type owns a bit. For each attribute of the event, there is
// a table that turns the value into the bits of the approvers that accept it. The
// programs look up one attribute after the other, the cheapest first, and drop the event
// as soon as no approver is left that has accepted all of them. What an event costs
// therefore doesn't depend on the number of approvers.
//
// The tables may accept more than the approvers do, but never less.
package approver

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
)

// Attribute is a property of an event that the programs can check. It mirrors enum
// approver_attr in the C source.
type Attribute uint8

const (
	// These attributes take Numbers.

	Retval        Attribute = iota // return value of the syscall
	FDTarget                       // descriptor a duplicate ends up with, or zero
	NetFamily                      // address family of the socket, or zero
	NetDport                       // destination port, or zero
	NetSport                       // source port, or zero
	Signal                         // signal sent to a process
	PtraceRequest                  // request made through ptrace
	PrctlOption                    // operation of prctl
	BPFCmd                         // command of bpf

	// These attributes take Flags.

	FileFlags     // flags a file is opened with
	MemProtection // protection of a memory mapping
	MmapFlags     // flags of a memory mapping

	// These attributes take Strings.

	FilePath       // file the event is about
	FilePathTarget // new path of a renamed file, or what a link points to
	NetUnixPath    // name of a UNIX socket

	numAttributes
)

// takes tells whether the values are of the kind the attribute has.
func (a Attribute) takes(v Values) bool {
	switch v.(type) {
	case Numbers:
		return a < FileFlags
	case Flags:
		return a >= FileFlags && a < FilePath
	case Strings:
		return a >= FilePath && a < numAttributes
	}
	return false
}

// Values is a set of attribute values. It is one of Numbers, Flags and Strings.
type Values interface {
	// union returns the values that are part of either set, in order.
	union(Values) Values
	// compare orders the sets.
	compare(Values) int
}

// Condition demands that the attribute has one of the values.
type Condition struct {
	Attribute Attribute
	Values    Values
}

// Approver approves the events that meet all of its conditions.
type Approver []Condition

// Compile builds the tables from the approvers of every event type. An event passes if
// any of them approves it. The events of a type without approvers all pass.
func Compile(approvers map[uint16][]Approver) (*Table, error) {
	c := compiler{table: new(Table), numbers: 1, flags: 1}
	for _, typ := range slices.Sorted(maps.Keys(approvers)) {
		if err := c.addFilter(typ, approvers[typ]); err != nil {
			return nil, fmt.Errorf("approvers of event type %d: %w", typ, err)
		}
	}
	c.addAutomata()
	return c.table, nil
}

// compiler hands out the space in the tables. The first table of every kind stays
// unused, because index zero stands for the absence of a table.
type compiler struct {
	table   *Table
	numbers uint8
	flags   uint8
	strings []*stringTable
}

// addFilter compiles the approvers of an event type.
func (c *compiler) addFilter(typ uint16, approvers []Approver) error {
	if len(approvers) == 0 {
		return nil
	}
	if typ >= maxEventType {
		return fmt.Errorf("the type exceeds %d", maxEventType-1)
	}
	normalized := make([]Approver, len(approvers))
	for i, a := range approvers {
		var err error
		if normalized[i], err = a.normalize(); err != nil {
			return err
		}
	}
	if slices.ContainsFunc(normalized, func(a Approver) bool { return len(a) == 0 }) {
		return nil // it approves everything
	}
	approvers = condense(normalized)

	filter := &c.table.Filters[typ]
	for i := range approvers {
		filter.Approvers |= 1 << i
	}
	for attr := range numAttributes {
		conditions := make([][]Values, len(approvers))
		for i, a := range approvers {
			conditions[i] = a.on(attr)
		}
		c.addTable(&filter.Tables[attr], attr, conditions)
	}
	return nil
}

// addTable compiles what each approver demands of an attribute and stores the index of
// the table. The index stays zero if nobody demands anything, or if the space is used up.
func (c *compiler) addTable(index *uint8, attr Attribute, conditions [][]Values) {
	i := slices.IndexFunc(conditions, func(v []Values) bool { return len(v) > 0 })
	if i < 0 {
		return
	}
	switch conditions[i][0].(type) {
	case Numbers:
		if int(c.numbers) < numberTables {
			c.table.Numbers[c.numbers] = compileNumbers(conditions)
			*index = c.numbers
			c.numbers++
		}
	case Flags:
		if int(c.flags) < flagTables {
			c.table.Flags[c.flags] = compileFlags(conditions)
			*index = c.flags
			c.flags++
		}
	case Strings:
		c.strings = append(c.strings, newStringTable(index, attr, conditions))
	}
}

// on returns what the approver demands of the attribute.
func (a Approver) on(attr Attribute) []Values {
	var values []Values
	for _, c := range a {
		if c.Attribute == attr {
			values = append(values, c.Values)
		}
	}
	return values
}

// normalize puts the conditions and their values in order, and leaves out the conditions
// there is no room for. An approver can put two of them on a string, but not on flags.
func (a Approver) normalize() (Approver, error) {
	out := make(Approver, 0, len(a))
	for _, c := range a {
		if !c.Attribute.takes(c.Values) {
			return nil, fmt.Errorf("attribute %d doesn't take %T", c.Attribute, c.Values)
		}
		c.Values = c.Values.union(c.Values)
		i := slices.IndexFunc(out, func(o Condition) bool { return o.Attribute == c.Attribute })
		switch v := c.Values.(type) {
		case Numbers:
			if i >= 0 {
				out[i].Values = v.intersect(out[i].Values.(Numbers))
				continue
			}
		case Flags:
			if i >= 0 {
				continue
			}
		case Strings:
			if len(out.on(c.Attribute)) == stringSlots {
				continue
			}
		}
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(x, y Condition) int { return cmp.Compare(x.Attribute, y.Attribute) })
	return out, nil
}

// condense merges approvers until there is a bit for each.
func condense(approvers []Approver) []Approver {
	for exact := true; len(approvers) > maxApprovers; {
		n := len(approvers)
		approvers = mergeNeighbours(approvers, exact)
		exact = len(approvers) < n
	}
	return approvers
}

// mergeNeighbours merges the approvers that have much in common. If the merge has to be
// exact, they differ in a single condition, and the result approves nothing else.
// Otherwise, they are merged in pairs, but not more of them than necessary.
func mergeNeighbours(approvers []Approver, exact bool) []Approver {
	slices.SortFunc(approvers, Approver.compare)
	out := approvers[:1]
	merged := false // whether the last one is the result of a merge
	for i, a := range approvers[1:] {
		last := &out[len(out)-1]
		excess := len(out) + len(approvers[1:]) - i - maxApprovers
		if exact && last.differences(a) <= 1 || !exact && !merged && excess > 0 {
			if m := last.merge(a); len(m) > 0 {
				*last, merged = m, true
				continue
			}
		}
		out, merged = append(out, a), false
	}
	return out
}

// merge returns an approver that approves whatever either of the two does. It has no
// conditions if they don't share any attribute.
func (a Approver) merge(b Approver) Approver {
	var out Approver
	for len(a) > 0 && len(b) > 0 {
		switch x, y := a[0], b[0]; {
		case x.Attribute < y.Attribute:
			a = a[1:]
		case x.Attribute > y.Attribute:
			b = b[1:]
		default:
			out = append(out, Condition{Attribute: x.Attribute, Values: x.Values.union(y.Values)})
			a, b = a[1:], b[1:]
		}
	}
	return out
}

// compare makes neighbours of the approvers that have much in common.
func (a Approver) compare(b Approver) int {
	return cmp.Or(
		slices.CompareFunc(a, b, func(x, y Condition) int { return cmp.Compare(x.Attribute, y.Attribute) }),
		slices.CompareFunc(a, b, func(x, y Condition) int { return x.Values.compare(y.Values) }),
	)
}

// differences returns the number of conditions with different values. If the approvers
// don't have the same attributes, it exceeds the number of attributes.
func (a Approver) differences(b Approver) int {
	n := 0
	for i := range a {
		if len(a) != len(b) || a[i].Attribute != b[i].Attribute {
			return int(numAttributes) * stringSlots
		}
		if a[i].Values.compare(b[i].Values) != 0 {
			n++
		}
	}
	return n
}
