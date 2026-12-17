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
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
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
			p, err := pe.ParseFile(k.Path, k.Opts.ParserOptions()...)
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

// newProcessResolver resolves the process state from the pid through the snapshotter.
func newProcessResolver(psnap ps.Snapshotter) *eval.ProcessResolver {
	return eval.NewResolver("process", func(pid uint32) *pstypes.PS {
		proc, _ := psnap.Find(pid)
		return proc
	})
}

// prepareResolvers returns the resolvers the program with the fields and the
// segments reads the values with. The PE directories the expression needs are
// the only thing that differs between the programs, so the program that reads no
// PE fields shares the resolvers of the model.
func prepareResolvers(base *eval.Resolvers, flds eval.Fields, segs eval.Segments) *eval.Resolvers {
	opts := peOptions(flds, segs)
	if opts == 0 || base.PE == nil {
		return base
	}
	r := *base
	r.PE = eval.NewResolver("pe", func(k eval.PEKey) eval.PEResult {
		k.Opts |= opts
		return base.PE.Resolve(k)
	})
	return &r
}

// peOptions determines what aspects of the PE have to be parsed from the
// fields and the segments of the expression.
func peOptions(flds eval.Fields, segs eval.Segments) eval.PEOptions {
	var o eval.PEOptions
	for _, f := range flds {
		if f.Name.IsPeSection() || f.Name.IsPeSectionsPseudo() {
			o |= eval.PESections
		}
		if f.Name.IsPeSymbol() {
			o |= eval.PESymbols
		}
		if f.Name.IsPeVersionResource() || f.Name.IsPeVersionResources() {
			o |= eval.PEVersionResources
		}
		if f.Name.IsPeImphash() {
			o |= eval.PEImphash
		}
		if f.Name.IsPeDotnet() {
			o |= eval.PECLR
		}
		if f.Name.IsPeAnomalies() {
			o |= eval.PESections | eval.PESymbols
		}
	}
	if o&eval.PESections != 0 && segs.Has(fields.EntropySegment) {
		o |= eval.PESectionEntropy
	}
	return o
}
