/*
 * Copyright 2020-2021 by Nedim Sabic Sabic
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

package ast

import (
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/rabbitstack/fibratus/pkg/compiler/functions"
)

var (
	// ErrArgumentTypeMismatch signals an invalid argument type
	ErrArgumentTypeMismatch = func(i int, keyword string, fn functions.Fn, types []functions.ArgType) error {
		argTypes := make([]string, len(types))
		for i, typ := range types {
			argTypes[i] = typ.String()
		}
		return fmt.Errorf("argument #%d (%s) in function %s should be one of: %v", i+1, keyword, fn, strings.Join(argTypes, "|"))
	}
	// ErrUndefinedFunction is thrown when an unknown function is supplied
	ErrUndefinedFunction = func(name string) error {
		return fmt.Errorf("%s function is undefined. Did you mean one of %s%s", name, strings.Join(functions.Names(), "|"), "?")
	}
	// ErrYaraFunction is thrown when a rule still uses the yara function
	ErrYaraFunction = errors.New("yara function was removed. Put the rules into the YARA scanner instead, " +
		"which is enabled with the yara.enabled option")
	// ErrFunctionSignature is thrown when the function signature is not satisfied
	ErrFunctionSignature = func(desc functions.FunctionDesc, givenArguments int) error {
		return fmt.Errorf("%s function requires %d argument(s) but %d argument(s) given", desc.Name, desc.RequiredArgs(), givenArguments)
	}
)

// Function represents a function call.
type Function struct {
	Name string
	Args []Expr
}

// ArgsSlice returns arguments as a slice of strings.
func (f *Function) ArgsSlice() []string {
	args := make([]string, 0, len(f.Args))
	for _, arg := range f.Args {
		args = append(args, arg.String())
	}
	return args
}

// String returns a string representation of the call.
func (f *Function) String() string {
	args := strings.Join(f.ArgsSlice(), ", ")

	var b strings.Builder
	b.Grow(len(args) + len(f.Name) + 2)

	b.WriteString(f.Name)
	b.WriteRune('(')
	b.WriteString(args)
	b.WriteRune(')')

	// Write function name and args.
	return b.String()
}

// validate ensures that the function name obtained
// from the parser exists within the internal functions
// catalog. It also validates the function signature to
// make sure required arguments are supplied. Finally, it
// checks the type of each argument with the expected one.
func (f *Function) Validate() error {
	desc, ok := functions.Lookup(f.Name)
	if !ok {
		if strings.EqualFold(f.Name, "yara") {
			return ErrYaraFunction
		}
		return ErrUndefinedFunction(f.Name)
	}

	if len(f.Args) < desc.RequiredArgs() ||
		len(f.Args) > len(desc.Args) {
		return ErrFunctionSignature(desc, len(f.Args))
	}

	validationFunc := desc.ArgsValidationFunc
	if validationFunc != nil {
		if err := validationFunc(f.ArgsSlice()); err != nil {
			return err
		}
	}

	for i, expr := range f.Args {
		arg := desc.Args[i]
		typ := functions.Unknown

		switch reflect.TypeOf(expr) {
		case reflect.TypeFor[*FieldLiteral]():
			typ = functions.Field
		case reflect.TypeFor[*BoundFieldLiteral]():
			typ = functions.BoundField
		case reflect.TypeFor[*BoundSegmentLiteral]():
			typ = functions.BoundSegment
		case reflect.TypeFor[*BareBoundVariableLiteral]():
			typ = functions.BareBoundVariable
		case reflect.TypeFor[*IPLiteral]():
			typ = functions.IP
		case reflect.TypeFor[*StringLiteral]():
			typ = functions.String
		case reflect.TypeFor[*IntegerLiteral]():
			typ = functions.Number
		case reflect.TypeFor[*Function]():
			typ = functions.Func
		case reflect.TypeFor[*ListLiteral]():
			typ = functions.Slice
		case reflect.TypeFor[*BoolLiteral]():
			typ = functions.Bool
		case reflect.TypeFor[*BinaryExpr](), reflect.TypeFor[*ParenExpr](), reflect.TypeFor[*NotExpr]():
			typ = functions.Expression
		}

		if !arg.ContainsType(typ) {
			return ErrArgumentTypeMismatch(i, arg.Keyword, desc.Name, arg.Types)
		}
	}

	return nil
}
