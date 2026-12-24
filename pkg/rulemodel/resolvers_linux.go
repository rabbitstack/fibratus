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
)

// DefaultResolvers returns the resolvers backed by the stores shared by the agent.
// The Linux evaluators have none besides the process resolver, which is up to the
// model, since it needs the snapshotter.
func DefaultResolvers() *eval.Resolvers { return &eval.Resolvers{} }

// newProcessResolver resolves the process by its pid through the snapshotter.
func newProcessResolver(psnap ps.Snapshotter) *eval.ProcessResolver {
	return eval.NewResolver("process", psnap.FindAndPut)
}

// newParentResolver resolves the parent of the process through the snapshotter.
func newParentResolver(psnap ps.Snapshotter) *eval.ParentResolver {
	return eval.NewResolver("parent_process", psnap.FindParent)
}

// prepareResolvers extends what the resolvers have to provide with the needs of
// the program. There is nothing to provide for the Linux fields.
func prepareResolvers(*eval.Resolvers, eval.Fields, eval.Segments) {}
