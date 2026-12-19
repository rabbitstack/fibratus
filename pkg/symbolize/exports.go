/*
 * Copyright 2021-present by Nedim Sabic Sabic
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

package symbolize

import (
	"math"
	"slices"
	"sync"
	"time"

	"github.com/rabbitstack/fibratus/pkg/ps"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	log "github.com/sirupsen/logrus"
)

// ModuleExports contains exports for the specific module
// sorted by RVA (Relative Virtual Address).
type ModuleExports struct {
	rvas []uint32
	syms []string // the symbol of the export at the same index of rvas
}

// newModuleExports sorts the exports by RVA, so the symbol of a frame
// is found with a binary search instead of a scan of all exports.
func newModuleExports(exps map[uint32]string) *ModuleExports {
	m := &ModuleExports{rvas: make([]uint32, 0, len(exps)), syms: make([]string, len(exps))}
	for rva := range exps {
		m.rvas = append(m.rvas, rva)
	}
	slices.Sort(m.rvas)
	for i, rva := range m.rvas {
		m.syms[i] = exps[rva]
	}
	return m
}

// SymbolFromRVA finds the closest export address before RVA.
func (m *ModuleExports) SymbolFromRVA(rva va.Address) string {
	i := len(m.rvas)
	if rva.Uint64() <= math.MaxUint32 {
		var found bool
		if i, found = slices.BinarySearch(m.rvas, uint32(rva.Uint64())); found {
			i++
		}
	}
	// the export at i-1 is the last one at or before the RVA
	if i == 0 || m.rvas[i-1] == 0 {
		return ""
	}
	if m.syms[i-1] == "" {
		return "?"
	}
	return m.syms[i-1]
}

// Len returns the number of exports.
func (m *ModuleExports) Len() int { return len(m.rvas) }

// RVARange returns the lowest and the highest export RVA.
func (m *ModuleExports) RVARange() (uint32, uint32) {
	if len(m.rvas) == 0 {
		return 0, 0
	}
	return m.rvas[0], m.rvas[len(m.rvas)-1]
}

// ExportsDirectoryCache stores the cached module exports extracted
// from the PE export directory.
type ExportsDirectoryCache struct {
	sync.RWMutex
	exports map[string]*ModuleExports

	purger *time.Ticker
	quit   chan struct{}

	psnap ps.Snapshotter
}

// NewExportsDirectoryCache returns a fresh instance of the exports directory cache.
func NewExportsDirectoryCache(psnap ps.Snapshotter) *ExportsDirectoryCache {
	c := &ExportsDirectoryCache{
		exports: make(map[string]*ModuleExports),
		purger:  time.NewTicker(time.Minute * 20),
		quit:    make(chan struct{}, 1),
		psnap:   psnap,
	}
	return c
}

// Exports returns the exports for the given module path. If
// the exports can't be find, then the module PE is parsed
// and the exports cache updated.
func (c *ExportsDirectoryCache) Exports(mod string) (*ModuleExports, bool) {
	c.RLock()
	exports, ok := c.exports[mod]
	c.RUnlock()
	if ok {
		return exports, true
	}
	pe, err := parsePeFile(mod)
	if err != nil {
		return nil, false
	}
	c.Lock()
	defer c.Unlock()
	exports = newModuleExports(pe.Exports)
	c.exports[mod] = exports
	return exports, true
}

// Clear removes all module exports from the directory cache.
func (c *ExportsDirectoryCache) Clear() {
	c.Lock()
	defer c.Unlock()
	c.exports = make(map[string]*ModuleExports)
}

// RemoveExports removes all exports associated with the module.
func (c *ExportsDirectoryCache) RemoveExports(mod string) {
	c.Lock()
	defer c.Unlock()
	delete(c.exports, mod)
}

func (c *ExportsDirectoryCache) purge() {
	for {
		select {
		case <-c.purger.C:
			c.clearExports()
		case <-c.quit:
			return
		}
	}
}

// clearExports purges all module exports that
// don't exist in the global snapshotter state.
func (c *ExportsDirectoryCache) clearExports() {
	mods := c.psnap.FindAllModules()
	c.Lock()
	defer c.Unlock()
	for exp := range c.exports {
		if _, ok := mods[exp]; !ok {
			log.Debugf("removing stale export %s from directory cache", exp)
			delete(c.exports, exp)
		}
	}
}
