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

import "github.com/rabbitstack/fibratus/pkg/compiler/fields"

// Model is what the rules can see. The engine knows how to compile and evaluate
// an expression, and the model knows what the fields of the expression mean: it
// creates the evaluators that read them from the events and from the state that
// is attached to them.
//
// The model is injected into the programs, so the engine doesn't depend on the
// state of the process, the callstack and the rest of what the events carry.
// A model is shared by the programs, so it has to be safe for concurrent use.
type Model interface {
	// GetEvaluator returns the evaluator of the field. A field that nobody
	// reads gets ErrNoEvaluator and always evaluates to the default value
	// of its type.
	GetEvaluator(fields.Field) (Evaluator, error)

	// GetEvaluatorWithArg return the evaluator of the field with an argument.
	// A field that nobody reads gets ErrNoEvaluator and always evaluates to
	// the default value of its type.
	GetEvaluatorWithArg(fields.Field, string) (Evaluator, error)

	// Prepare is called once for every program with the fields and the segments
	// the whole expression references, so the model can derive what its
	// evaluators need to know about the expression. Resolvers are placed in the
	// evaluation context, and is where the evaluators find them.
	Prepare(Fields, Segments) *Resolvers
}
