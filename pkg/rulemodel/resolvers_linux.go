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
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/ps"
	pstypes "github.com/rabbitstack/fibratus/pkg/ps/types"
)

// DefaultResolvers returns the resolvers backed by the stores shared by the agent.
// The Linux evaluators have none besides the process resolver, which is up to the
// model, since it needs the snapshotter.
func DefaultResolvers() *eval.Resolvers { return &eval.Resolvers{} }

// newProcessResolver resolves the process state from the pid through the snapshotter.
func newProcessResolver(psnap ps.Snapshotter) *eval.ProcessResolver {
	return eval.NewResolver("process", func(pid uint32) *pstypes.PS {
		proc, _ := psnap.Find(pid)
		return proc
	})
}

// prepareResolvers returns the resolvers the program reads the values with. There
// is nothing to derive from the expression on Linux.
func prepareResolvers(base *eval.Resolvers, _ eval.Fields, _ eval.Segments) *eval.Resolvers {
	return base
}
