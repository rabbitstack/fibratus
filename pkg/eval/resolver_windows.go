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
	"sync/atomic"

	"github.com/rabbitstack/fibratus/pkg/fs"
	"github.com/rabbitstack/fibratus/pkg/network"
	"github.com/rabbitstack/fibratus/pkg/pe"
	"github.com/rabbitstack/fibratus/pkg/util/signature"
)

// Resolvers are the injected resolvers of the expensive values or state
// that is reachable through the process snapshotter or other sources.
type Resolvers struct {
	// Process provides the process state of the process id.
	Process *ProcessResolver

	// Parent provides the state of the parent of the process.
	Parent *ParentResolver

	// Signature verifies the signature of a DLL or an executable image.
	Signature *Resolver[signature.Key, *signature.Signature]

	// FileMeta provides the metadata of a file.
	FileMeta *Resolver[string, *fs.FileInfo]

	// ReverseDNS resolves the domain names of an IP address.
	ReverseDNS *Resolver[network.Address, DNSNames]

	// PE parses the parts of the PE file selected by the key.
	PE *Resolver[PEKey, PEResult]
	// PEParts are the parts of the PE that some expression reads. The PE is attached
	// to the process, so it has to satisfy all the expressions and not only the
	// first one that is evaluated.
	PEParts atomic.Uint32
}

// PEKey is the request to parse the executable of the process.
type PEKey struct {
	PID   uint32
	Path  string
	Parts pe.Parts
}

// PEResult is the outcome of parsing the PE file.
type PEResult struct {
	PE  *pe.PE
	Err error
}

// DNSNames is the outcome of a reverse DNS lookup.
type DNSNames struct {
	Names []string
	Err   error
}
