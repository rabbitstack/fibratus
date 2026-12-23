/*
 * Copyright 2019-2026 by Nedim Sabic Sabic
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

package probe

import (
	"path/filepath"
	"sync/atomic"

	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/rabbitstack/fibratus/pkg/eval"
	"github.com/rabbitstack/fibratus/pkg/event"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/fs"
	"github.com/rabbitstack/fibratus/pkg/ps"
	"github.com/rabbitstack/fibratus/pkg/rules"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"golang.org/x/sys/windows"
)

const (
	// maxPathDecisions is the number of recent paths whose decision is remembered.
	maxPathDecisions = 8192
	// maxDecisionPathLen excludes the outlier paths, so a program that keeps opening
	// long paths can't inflate the memory of the sensor.
	maxDecisionPathLen = 1024
)

// ApproverStats tracks approvers runtime activity.
type ApproverStats struct {
	// FileApprovals accounts approved file events.
	FileApprovals atomic.Uint64

	// FileRejections accounts rejected file events.
	FileRejections atomic.Uint64

	// RegistryApprovals accounts approved registry events.
	RegistryApprovals atomic.Uint64

	// RegistryRejections accounts rejected registry events.
	RegistryRejections atomic.Uint64

	// ProcessApprovals accounts approved process events.
	ProcessApprovals atomic.Uint64

	// ProcessRejections accounts rejected process events.
	ProcessRejections atomic.Uint64
}

// The approver providers below supply the attributes the approvers ask for before the
// event is materialized. They are resolved lazily, so the attributes no approver
// needs are never computed.

// FileApproverProvider resolves the attributes of the file the I/O request completes.
type FileApproverProvider struct {
	path string
}

func (r *FileApproverProvider) Resolve(f eval.Field) (string, bool) {
	switch f.Name {
	case fields.FilePath:
		return r.path, true
	case fields.FileName:
		return filepath.Base(r.path), true
	case fields.FileExtension:
		return filepath.Ext(r.path), true
	}
	return "", false
}

// RegistryApproverProvider resolves the path of the registry key.
type RegistryApproverProvider struct {
	path string
}

func (r *RegistryApproverProvider) Resolve(f eval.Field) (string, bool) {
	if f.Name == fields.RegistryPath {
		return r.path, true
	}
	return "", false
}

// ProcessApproverProvider resolves the executable of the process that is opened. The
// executable is looked up in the snapshotter only if an approver asks for it.
type ProcessApproverProvider struct {
	psnap ps.Snapshotter
	pid   uint32
}

func (r *ProcessApproverProvider) Resolve(f eval.Field) (string, bool) {
	if f.Name != fields.EvtArg || f.Arg != params.Exe || r.psnap == nil {
		return "", false
	}
	// Contains avoids the OS query on a miss. It is too slow for the record
	// callback and repeats for every event that targets the same untracked process.
	proc, ok := r.psnap.Contains(r.pid)
	if !ok || proc == nil {
		return "", false
	}
	exe := proc.ExePath()
	return exe, exe != ""
}

var (
	// openScope is the scope of the file opens. The other dispositions are never
	// narrowed down, so the file events are only approved in this scope.
	openScope = rules.Scope{Type: event.CreateFile, Selector: fs.FileCreateDispositions[windows.FILE_OPEN]}
	// registryScope is the scope shared by the registry reads.
	registryScope = rules.Scope{Type: event.RegOpenKey}
	// processScope is the scope shared by the OpenProcess and OpenThread events.
	processScope = rules.Scope{Type: event.OpenProcess}
)

// approverSet holds the approvers each call site consults. They are looked up
// once, when the rule set is applied, so approving an event takes no map lookup.
type approverSet struct {
	file     pathApprovers
	registry pathApprovers
	process  rules.ScopeApprovers
}

func newApproverSet(a rules.Approvers) *approverSet {
	return &approverSet{
		file:     newPathApprovers(a.Lookup(openScope)),
		registry: newPathApprovers(a.Lookup(registryScope)),
		process:  a.Lookup(processScope),
	}
}

// pathApprovers remember the decisions on the recent paths. The same files and keys
// are opened over and over, and looking a decision up is much cheaper than matching
// the path against the approvers of all the rules. The decision must depend on the
// path alone. The decisions belong to the approvers, so none outlives the rule set.
type pathApprovers struct {
	approvers rules.ScopeApprovers
	decisions *expirable.LRU[string, bool]
}

func newPathApprovers(approvers rules.ScopeApprovers) pathApprovers {
	return pathApprovers{
		approvers: approvers,
		decisions: expirable.NewLRU[string, bool](maxPathDecisions, nil, 0),
	}
}

// Approve returns the remembered decision, or consults the approvers if the path
// has none. The provider resolves the attributes of the path.
func (a *pathApprovers) Approve(path string, provider rules.ApproverProvider) bool {
	approved, ok := a.decisions.Get(path)
	if !ok {
		approved = a.approvers.Approve(provider)
		if len(path) <= maxDecisionPathLen {
			a.decisions.Add(path, approved)
		}
	}
	return approved
}

// isFileApproved determines if the file open can be relevant to the rule set.
func (p *Probe) isFileApproved(path string) bool {
	approvers := p.approvers.Load()
	if approvers == nil {
		return true
	}
	provider := &p.fileApproverProvider
	provider.path = path
	if approvers.file.Approve(path, provider) {
		p.stats.Approver.FileApprovals.Add(1)
		return true
	}
	p.stats.Approver.FileRejections.Add(1)
	return false
}

// isRegistryPathApproved matches the registry path of the event against the
// key approvers.
func (p *Probe) isRegistryPathApproved(path string) bool {
	approvers := p.approvers.Load()
	if approvers == nil {
		return true
	}
	provider := &p.registryApproverProvider
	provider.path = path
	if approvers.registry.Approve(path, provider) {
		p.stats.Approver.RegistryApprovals.Add(1)
		return true
	}
	p.stats.Approver.RegistryRejections.Add(1)
	return false
}

// isExecutablePathApproved matches the executable of the target process against
// the executable approvers of the OpenProcess and OpenThread events. Remote thread
// access, invalid process identifiers, and processes whose executable can't be
// resolved are always approved.
func (p *Probe) isExecutablePathApproved(pid uint32, remote bool) bool {
	approvers := p.approvers.Load()
	if approvers == nil {
		return true
	}
	if remote || pid == sys.InvalidProcessID {
		p.stats.Approver.ProcessApprovals.Add(1)
		return true
	}
	provider := &p.processApproverProvider
	provider.psnap, provider.pid = p.psnap, pid
	if approvers.process.Approve(provider) {
		p.stats.Approver.ProcessApprovals.Add(1)
		return true
	}
	p.stats.Approver.ProcessRejections.Add(1)
	return false
}
