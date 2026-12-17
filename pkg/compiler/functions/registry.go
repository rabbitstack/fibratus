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

package functions

import (
	"fmt"
	"sort"
)

// registry holds the signatures of the functions available on the platform.
// It is only written by the init functions, so the parser reads it without
// locking.
var registry = make(map[Fn]FunctionDesc)

// RegisterFunction adds the signature of the function to the registry. It must
// be called from an init function. Registering the function twice is a
// programming error, so it panics, and the binary never starts with a
// signature silently replaced.
func RegisterFunction(desc FunctionDesc) {
	if _, ok := registry[desc.Name]; ok {
		panic(fmt.Sprintf("function %s is already registered", desc.Name))
	}
	registry[desc.Name] = desc
}

// Lookup returns the signature of the function by its name, which is case-insensitive.
func Lookup(name string) (FunctionDesc, bool) {
	fn, ok := Parse(name)
	if !ok {
		return FunctionDesc{}, false
	}
	desc, ok := registry[fn]
	return desc, ok
}

// Names returns the names of the functions available on the platform, sorted.
func Names() []string {
	names := make([]string, 0, len(registry))
	for fn := range registry {
		names = append(names, fn.String())
	}
	sort.Strings(names)
	return names
}
