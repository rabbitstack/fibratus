//go:build yara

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
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestYaraEvaluator(t *testing.T) {
	const rule = `rule evil { strings: $a = "evil" condition: $a }`

	tests := []struct {
		name string
		args []Evaluator
		want bool
	}{
		{"matching memory block", []Evaluator{&ConstEvaluator{Value: []byte("some evil data")}, &ConstEvaluator{Value: rule}}, true},
		{"memory block without the match", []Evaluator{&ConstEvaluator{Value: []byte("benign")}, &ConstEvaluator{Value: rule}}, false},
		{"rules as a list", []Evaluator{&ConstEvaluator{Value: []byte("evil")}, &ConstEvaluator{Value: []string{rule}}}, true},
		{"variables are defined", []Evaluator{&ConstEvaluator{Value: []byte("evil")}, &ConstEvaluator{Value: `rule v { strings: $a = "evil" condition: $a and ext == "x" }`}, &ConstEvaluator{Value: map[string]any{"ext": "x"}}}, true},
		{"invalid rules", []Evaluator{&ConstEvaluator{Value: []byte("evil")}, &ConstEvaluator{Value: "not a rule"}}, false},
		{"unsupported target type", []Evaluator{&ConstEvaluator{Value: 1.5}, &ConstEvaluator{Value: rule}}, false},
		{"missing target file", []Evaluator{&ConstEvaluator{Value: `C:\does\not\exist.bin`}, &ConstEvaluator{Value: rule}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := AcquireCtx()
			defer ctx.Release()
			assert.Equal(t, tt.want, newYaraEvaluator(tt.args).Eval(ctx))
		})
	}
}
