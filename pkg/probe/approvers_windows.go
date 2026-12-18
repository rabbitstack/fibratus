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
	"strings"
	"sync/atomic"

	"github.com/rabbitstack/fibratus/pkg/filter/ql"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/rabbitstack/fibratus/pkg/util/wildcard"
	"golang.org/x/sys/windows"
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

// isFileApproved determines if the file event can be relevant to the ruleset by
// consulting the path, base name, and extension approvers. Every file is approved
// if there is no ruleset. Only open dispositions are filtered.
func (p *Probe) isFileApproved(path string, disposition uint32) bool {
	if p.rs == nil {
		return true
	}

	if p.isFilePathApproved(path, disposition) {
		p.stats.Approver.FileApprovals.Add(1)
		return true
	}
	if p.isFileBaseApproved(path, disposition) {
		p.stats.Approver.FileApprovals.Add(1)
		return true
	}
	if p.isFileExtApproved(path, disposition) {
		p.stats.Approver.FileApprovals.Add(1)
		return true
	}
	p.stats.Approver.FileRejections.Add(1)
	return false
}

// isFilePathApproved matches the full file path against the path approvers.
func (p *Probe) isFilePathApproved(path string, disposition uint32) bool {
	if disposition != windows.FILE_OPEN {
		return true
	}
	return p.matchesApprover(p.rs.Approvers.Paths, path)
}

// isFileBaseApproved matches the file base name against the base name approvers.
func (p *Probe) isFileBaseApproved(path string, disposition uint32) bool {
	if disposition != windows.FILE_OPEN {
		return true
	}
	return p.matchesApprover(p.rs.Approvers.Bases, filepath.Base(path))
}

// isFileExtApproved matches the file extension against the extension approvers.
func (p *Probe) isFileExtApproved(path string, disposition uint32) bool {
	if disposition != windows.FILE_OPEN {
		return true
	}
	return p.matchesApprover(p.rs.Approvers.Extensions, filepath.Ext(path))
}

// isRegistyPathApproved matches the registry path against the key approvers.
// Every path is approved if there are no key approvers.
func (p *Probe) isRegistyPathApproved(path string) bool {
	if p.rs == nil || len(p.rs.Approvers.Keys) == 0 {
		return true
	}
	if p.matchesApprover(p.rs.Approvers.Keys, path) {
		p.stats.Approver.RegistryApprovals.Add(1)
		return true
	}
	p.stats.Approver.RegistryRejections.Add(1)
	return false
}

// isExecutablePathApproved matches the executable of the target process against
// the executable approvers. Remote thread access, invalid process identifiers, and
// processes whose executable can't be resolved are always approved.
func (p *Probe) isExecutablePathApproved(pid uint32, remote bool) bool {
	if p.rs == nil || len(p.rs.Approvers.Executables) == 0 {
		return true
	}

	if remote || pid == sys.InvalidProcessID {
		p.stats.Approver.ProcessApprovals.Add(1)
		return true
	}

	// Look the target process up in the snapshotter state only. Find would
	// query the OS on a miss, which is too slow for the record callback and
	// repeats for every event that targets the same untracked process. If the
	// process is not tracked or its executable is not resolved, the event is approved.
	proc, exists := p.psnap.Contains(pid)
	if !exists || proc == nil || proc.Exe == "" {
		p.stats.Approver.ProcessApprovals.Add(1)
		return true
	}
	approved := p.matchesApprover(p.rs.Approvers.Executables, proc.Exe)
	if approved {
		p.stats.Approver.ProcessApprovals.Add(1)
	} else {
		p.stats.Approver.ProcessRejections.Add(1)
	}
	return approved
}

// matchesApprover reports whether the value satisfies any pattern under its
// filter operator. Patterns of the case-insensitive contains, starts with, and
// ends with operators are expected in lowercase.
func (*Probe) matchesApprover(m map[string][]string, v string) bool {
	for op, patterns := range m {
		for _, pattern := range patterns {
			switch op {
			case ql.IMatches.String():
				if wildcard.Match(pattern, v, false) {
					return true
				}
			case ql.IContains.String():
				if strings.Contains(strings.ToLower(v), pattern) {
					return true
				}
			case ql.Eq.String(), ql.In.String():
				if v == pattern {
					return true
				}
			case ql.IEq.String(), ql.IIn.String():
				if strings.EqualFold(v, pattern) {
					return true
				}
			case ql.IStartswith.String():
				if strings.HasPrefix(strings.ToLower(v), pattern) {
					return true
				}
			case ql.IEndswith.String():
				if strings.HasSuffix(strings.ToLower(v), pattern) {
					return true
				}
			}
		}
	}
	return false
}
