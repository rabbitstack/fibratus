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

package rulemodel

import (
	"fmt"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/ps"
)

// Model is the model of what the rules can see. It creates the evaluators that
// read the fields from the events and the state attached to them, and prepares
// what the evaluators of an expression need to know about the whole expression.
// A model is safe for concurrent use.
type Model struct {
	resolvers *eval.Resolvers
}

// Option configures the model.
type Option func(*Model)

// WithResolvers replaces the resolvers of the expensive values, the signature
// store, the file metadata store and the reverse DNS among them, so a test can
// count the calls or avoid the real stores.
func WithResolvers(r *eval.Resolvers) Option {
	return func(m *Model) { m.resolvers = r }
}

// WithProcessSnapshotter makes the process resolvers look the processes up in
// the snapshotter. Without it, the processes that aren't reachable through the
// state attached to the event can't be resolved.
func WithProcessSnapshotter(psnap ps.Snapshotter) Option {
	return func(m *Model) {
		m.resolvers.Process = newProcessResolver(psnap)
		m.resolvers.Parent = newParentResolver(psnap)
	}
}

// New creates the model. By default, the expensive values are resolved
// by the stores of the agent.
func New(opts ...Option) *Model {
	m := &Model{resolvers: DefaultResolvers()}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

// Prepare returns the resolvers of the program with the fields and the segments
// of its expression. The resolvers are shared by all the programs of the model.
func (m *Model) Prepare(flds eval.Fields, segs eval.Segments) *eval.Resolvers {
	prepareResolvers(m.resolvers, flds, segs)
	return m.resolvers
}

// GetEvaluator returns the evaluator of the field. The evaluators of the fields
// that don't take an argument are created once, and shared by all the programs.
// If there is no evaluator, eval.ErrNoEvaluator is returned.
func (m *Model) GetEvaluator(f fields.Field) (eval.Evaluator, error) {
	return GetEvaluator(f)
}

// GetEvaluatorWithArg returns the evaluator of the field with the argument, as it
// is written in the expression, e.g. ps.envs[winroot]. The evaluator depends on the
// argument, so it is created for every call and isn't shared.
func (m *Model) GetEvaluatorWithArg(f fields.Field, arg string) (eval.Evaluator, error) {
	return GetEvaluatorWithArg(f, arg)
}

// accessibleFor tells whether the value of the field can be read from the
// event, which is decided by the prefix of the field. The field that can't be
// read isn't read at all, it evaluates to the default value. What decides is
// usually the category of the event, but it can also be the presence of the
// process state or the callstack. A nil function means every event can serve
// the field.
func accessibleFor(f fields.Field) func(*event.Event) bool {
	switch {
	// the PE fields have to be checked before the process ones, since
	// the ps.pe. and ps.signature. fields live in the ps. namespace
	case f.IsPeField():
		return func(e *event.Event) bool { return e.PS != nil || e.Category() == event.Module }
	case f.IsPsTargetField():
		return hasTargetProc
	case f.IsPsField():
		return func(e *event.Event) bool { return e.PS != nil || e.Category() == event.Process }
	case f.IsThreadField():
		return func(e *event.Event) bool {
			return !e.Callstack.IsEmpty() || e.Category() == event.Thread || e.IsCreateThread()
		}
	case f.IsFileField():
		return func(e *event.Event) bool { return e.Category() == event.File || e.IsViewOfSection() }
	case f.IsImageField(), f.IsModuleField():
		return func(e *event.Event) bool { return e.Category() == event.Module }
	case f.IsRegistryField():
		return func(e *event.Event) bool { return e.Category() == event.Registry }
	case f.IsNetworkField():
		return func(e *event.Event) bool { return e.Category() == event.Network }
	case f.IsMemField():
		return func(e *event.Event) bool { return e.Category() == event.Memory }
	case f.IsDeviceField():
		return func(e *event.Event) bool { return e.Category() == event.Device }
	case f.IsDNSField():
		return func(e *event.Event) bool { return e.Subcategory() == event.DNS }
	}
	return nil
}

func errNoEvaluator(f fields.Field) error {
	return fmt.Errorf("%w for the %s field", eval.ErrNoEvaluator, f)
}
