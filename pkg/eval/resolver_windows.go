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

	// Signature verifies the signature of a DLL or an executable image.
	Signature *Resolver[signature.Key, *signature.Signature]

	// FileMeta provides the metadata of a file.
	FileMeta *Resolver[string, *fs.FileInfo]

	// ReverseDNS resolves the domain names of an IP address.
	ReverseDNS *Resolver[network.Address, DNSNames]

	// PE parses the PE file with the directories selected by the options.
	PE *Resolver[PEKey, PEResult]
}

// PEOptions is the set of PE directories to parse. The directories are
// only parsed if some field of the expression needs them.
type PEOptions uint32

const (
	PESections PEOptions = 1 << iota
	PESymbols
	PEVersionResources
	PEImphash
	PECLR
	PESectionEntropy
)

// PEKey is the request to parse the executable of the process.
type PEKey struct {
	PID  uint32
	Path string
	Opts PEOptions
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

// ParserOptions translates the directories to the options of the PE parser.
func (o PEOptions) ParserOptions() []pe.Option {
	var opts []pe.Option
	if o&PESections != 0 {
		opts = append(opts, pe.WithSections())
	}
	if o&PESymbols != 0 {
		opts = append(opts, pe.WithSymbols())
	}
	if o&PEVersionResources != 0 {
		opts = append(opts, pe.WithVersionResources())
	}
	if o&PEImphash != 0 {
		opts = append(opts, pe.WithImphash())
	}
	if o&PECLR != 0 {
		opts = append(opts, pe.WithCLR())
	}
	if o&PESectionEntropy != 0 {
		opts = append(opts, pe.WithSectionEntropy())
	}
	return opts
}
