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
package rules

import (
	"slices"

	"github.com/rabbitstack/fibratus/pkg/compiler/ast"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/compiler/lexer"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
)

var (
	regCaps  = unscoped(field(fields.RegistryPath, ""))
	procCaps = unscoped(field(fields.EvtArg, params.Exe))
)

// inGroup places the type in the group named by the event type.
func (c EventCaps) inGroup(t event.Type) EventCaps {
	c.Group = t
	return c
}

// remoteExempt exempts the rules that only consume the remote thread opens. The event
// source approves them without consulting the approvers, since the thread belongs
// to another process (evt.pid != evt.arg[pid]).
func remoteExempt(c EventCaps) EventCaps {
	c.Exempt = func(leaves []*ast.BinaryExpr) bool {
		return slices.ContainsFunc(leaves, isRemoteOpen)
	}
	return c
}

// isRemoteOpen tells if the comparison is evt.pid != evt.arg[pid].
func isRemoteOpen(l *ast.BinaryExpr) bool {
	if l.Op != lexer.Neq {
		return false
	}
	lhs, ok := l.LHS.(*ast.FieldLiteral)
	if !ok || lhs.Field != fields.EvtPID {
		return false
	}
	rhs, ok := l.RHS.(*ast.FieldLiteral)
	return ok && rhs.Field == fields.EvtArg && rhs.Arg == params.ProcessID
}

// DefaultApproverCaps returns the capabilities of the event source.
func DefaultApproverCaps() ApproverCaps {
	return ApproverCaps{
		Events: map[event.Type]EventCaps{
			// The registry reads share the approvers, and so do OpenProcess and
			// OpenThread. The evt.arg[exe] conditions of the OpenThread rules are
			// collected into the OpenProcess scope, since both events carry the
			// executable of the target process. The event source then doesn't
			// need to tell the event types apart.
			event.RegOpenKey:    regCaps,
			event.RegQueryKey:   regCaps.inGroup(event.RegOpenKey),
			event.RegQueryValue: regCaps.inGroup(event.RegOpenKey),
			event.OpenProcess:   procCaps,
			event.OpenThread:    remoteExempt(procCaps.inGroup(event.OpenProcess)),
			// only the file opens are narrowed down by the path. Other
			// dispositions are always approved.
			event.CreateFile: {
				Selector: field(fields.FileOperation, ""),
				Keys: map[string][]eval.Field{
					"OPEN": {
						field(fields.FilePath, ""),
						field(fields.FileName, ""),
						field(fields.FileExtension, ""),
					},
				},
			},
		},
	}
}
