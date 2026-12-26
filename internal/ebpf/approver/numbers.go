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

package approver

import (
	"cmp"
	"math"
	"slices"
)

// Range is a range of numbers, including both ends.
type Range struct{ From, To int64 }

// Numbers is a set of numbers.
type Numbers []Range

func (n Numbers) union(v Values) Values {
	ranges := slices.Concat(n, v.(Numbers))
	slices.SortFunc(ranges, func(a, b Range) int { return cmp.Compare(a.From, b.From) })
	var out Numbers
	for _, r := range ranges {
		if last := len(out) - 1; last >= 0 && (out[last].To == math.MaxInt64 || r.From <= out[last].To+1) {
			out[last].To = max(out[last].To, r.To)
			continue
		}
		out = append(out, r)
	}
	return out
}

func (n Numbers) intersect(o Numbers) Numbers {
	out := Numbers{}
	for _, a := range n {
		for _, b := range o {
			if r := (Range{max(a.From, b.From), min(a.To, b.To)}); r.From <= r.To {
				out = append(out, r)
			}
		}
	}
	return out
}

func (n Numbers) contains(v int64) bool {
	return slices.ContainsFunc(n, func(r Range) bool { return r.From <= v && v <= r.To })
}

func (n Numbers) compare(v Values) int {
	return slices.CompareFunc(n, v.(Numbers), func(a, b Range) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To))
	})
}

// compileNumbers cuts the numbers into ranges whose numbers are accepted by the same
// approvers.
func compileNumbers(conditions [][]Values) [numberRanges]NumberRange {
	starts := []int64{math.MinInt64}
	for _, c := range conditions {
		for _, v := range c {
			for _, r := range v.(Numbers) {
				starts = append(starts, r.From)
				if r.To < math.MaxInt64 {
					starts = append(starts, r.To+1)
				}
			}
		}
	}
	slices.Sort(starts)

	var ranges []NumberRange
	for _, start := range slices.Compact(starts) {
		var approvers uint64
		for i, c := range conditions {
			if len(c) == 0 || c[0].(Numbers).contains(start) {
				approvers |= 1 << i
			}
		}
		if last := len(ranges) - 1; last >= 0 && ranges[last].Approvers == approvers {
			continue
		}
		ranges = append(ranges, NumberRange{Start: start, Approvers: approvers})
	}
	for len(ranges) > numberRanges {
		ranges = halve(ranges)
	}

	// the programs always search the whole table
	var table [numberRanges]NumberRange
	for i := copy(table[:], ranges); i < len(table); i++ {
		table[i] = NumberRange{Start: math.MaxInt64, Approvers: ranges[len(ranges)-1].Approvers}
	}
	return table
}

// halve merges every other range with its neighbour.
func halve(ranges []NumberRange) []NumberRange {
	out := ranges[:0]
	for i, r := range ranges {
		if i%2 == 0 {
			out = append(out, r)
			continue
		}
		out[len(out)-1].Approvers |= r.Approvers
	}
	return out
}
