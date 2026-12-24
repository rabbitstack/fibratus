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
	"sync"
	"time"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/fs"
	"github.com/rabbitstack/fibratus/pkg/network"
	"github.com/rabbitstack/fibratus/pkg/pe"
	"github.com/rabbitstack/fibratus/pkg/ps"
	"github.com/rabbitstack/fibratus/pkg/util/signature"
)

var (
	reverseDNSOnce sync.Once
	reverseDNS     *network.ReverseDNS
)

// DefaultResolvers returns the resolvers backed by the stores shared by the agent.
// They are reached lazily, so a program that never gets to the field never asks
// the store, and the reverse DNS cache isn't created unless a rule needs it. The
// process resolver is up to the model, since it needs the snapshotter.
func DefaultResolvers() *eval.Resolvers {
	return &eval.Resolvers{
		Signature: eval.NewResolver("signature", func(k signature.Key) *signature.Signature {
			return signature.GetSignatures().DoRequest(k)
		}),
		FileMeta: eval.NewResolver("file_metadata", func(path string) *fs.FileInfo {
			return fs.GetMetadataStore().DoRequest(path)
		}),
		PE: eval.NewResolver("pe", func(k eval.PEKey) eval.PEResult {
			p, err := pe.ParseProcess(k.PID, k.Path, pe.WithParts(k.Parts))
			return eval.PEResult{PE: p, Err: err}
		}),
		ReverseDNS: eval.NewResolver("reverse_dns", func(addr network.Address) eval.DNSNames {
			reverseDNSOnce.Do(func() {
				reverseDNS = network.GetReverseDNS(2000, time.Minute*30, time.Minute*2)
			})
			names, err := reverseDNS.Add(addr)
			return eval.DNSNames{Names: names, Err: err}
		}),
	}
}

// newProcessResolver resolves the process by its pid through the snapshotter.
func newProcessResolver(psnap ps.Snapshotter) *eval.ProcessResolver {
	return eval.NewResolver("process", psnap.FindAndPut)
}

// newParentResolver resolves the parent of the process through the snapshotter.
func newParentResolver(psnap ps.Snapshotter) *eval.ParentResolver {
	return eval.NewResolver("parent_process", psnap.FindParent)
}

// prepareResolvers extends what the resolvers have to provide with the needs of
// the program with the fields and the segments.
func prepareResolvers(r *eval.Resolvers, flds eval.Fields, segs eval.Segments) {
	r.PEParts.Or(uint32(peParts(flds, segs)))
}

// peParts determines what parts of the PE have to be parsed from the
// fields and the segments of the expression.
func peParts(flds eval.Fields, segs eval.Segments) pe.Parts {
	var parts pe.Parts
	for _, f := range flds {
		if f.Name.IsPeSection() || f.Name.IsPeSectionsPseudo() {
			parts |= pe.Sections
		}
		if f.Name.IsPeSymbol() {
			parts |= pe.Symbols
		}
		if f.Name.IsPeVersionResource() || f.Name.IsPeVersionResources() {
			parts |= pe.VersionResources
		}
		if f.Name.IsPeImphash() {
			parts |= pe.Imphash
		}
		if f.Name.IsPeDotnet() {
			parts |= pe.CLR
		}
		if f.Name.IsPeAnomalies() {
			parts |= pe.Sections | pe.Symbols
		}
	}
	if parts&pe.Sections != 0 && segs.Has(fields.EntropySegment) {
		parts |= pe.SectionEntropy
	}
	return parts
}
