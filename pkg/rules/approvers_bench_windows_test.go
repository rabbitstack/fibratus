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

package rules

import (
	"testing"

	"github.com/rabbitstack/fibratus/pkg/compiler/lexer"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
)

func benchApprover(b *testing.B, key eval.Field, op lexer.Token, vals ...string) Approver {
	b.Helper()
	m, ok := NewMatcher(op, vals)
	if !ok {
		b.Fatal("unable to build matcher")
	}
	return Approver{Matchers: []FieldMatcher{{Field: key, Matcher: m, cost: opCost(op)}}}
}

// benchProvider doesn't record the lookups, unlike mapProvider.
type benchProvider string

func (r benchProvider) Resolve(eval.Field) (string, bool) { return string(r), true }

func BenchmarkApprove(b *testing.B) {
	bld := newBuilder(DefaultApproverCaps())
	bld.add(openScope, benchApprover(b, pathKey, lexer.IMatches, `C:\Windows\System32\*`), nil)
	bld.add(openScope, benchApprover(b, pathKey, lexer.IMatches, `C:\Users\*\AppData\*`), nil)
	bld.add(regScope, benchApprover(b, regKey, lexer.IMatches, `HKEY_LOCAL_MACHINE\SYSTEM\*`), nil)
	bld.add(Scope{Type: event.RegQueryValue}, benchApprover(b, regKey, lexer.IMatches, `HKEY_CURRENT_USER\*`), nil)
	bld.add(Scope{Type: event.OpenProcess}, benchApprover(b, exeKey, lexer.IMatches, `C:\Windows\*`), nil)
	a := bld.build()

	b.Run("file approved", func(b *testing.B) {
		r := benchProvider(`C:\Windows\System32\kernel32.dll`)
		b.ReportAllocs()
		for b.Loop() {
			a.Approve(openScope, r)
		}
	})
	b.Run("file rejected", func(b *testing.B) {
		r := benchProvider(`D:\data\report.docx`)
		b.ReportAllocs()
		for b.Loop() {
			a.Approve(openScope, r)
		}
	})
	b.Run("file approved, scope resolved", func(b *testing.B) {
		r := benchProvider(`C:\Windows\System32\kernel32.dll`)
		sa := a.Lookup(openScope)
		b.ReportAllocs()
		for b.Loop() {
			sa.Approve(r)
		}
	})
	b.Run("file rejected, scope resolved", func(b *testing.B) {
		r := benchProvider(`D:\data\report.docx`)
		sa := a.Lookup(openScope)
		b.ReportAllocs()
		for b.Loop() {
			sa.Approve(r)
		}
	})
	b.Run("unregistered type", func(b *testing.B) {
		r := benchProvider("")
		s := Scope{Type: event.RegQueryKey}
		b.ReportAllocs()
		for b.Loop() {
			a.Approve(s, r)
		}
	})
}
