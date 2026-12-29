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
	"testing"

	"github.com/rabbitstack/fibratus/pkg/util/va"
	"github.com/stretchr/testify/assert"
)

func TestSymbolFromRVA(t *testing.T) {
	var tests = []struct {
		rva            va.Address
		exports        map[uint32]string
		expectedSymbol string
	}{
		{va.Address(317949), map[uint32]string{
			9824:   "SHCreateScopeItemFromShellItem",
			23248:  "SHCreateScopeItemFromIDList",
			165392: "DllGetClassObject",
			186368: "SHCreateSearchIDListFromAutoList",
			238048: "DllCanUnloadNow",
			240112: "IsShellItemInSearchIndex",
			240304: "IsMSSearchEnabled",
			272336: "SHSaveBinaryAutoListToStream",
			310672: "DllMain",
			317920: "",
			320864: "",
			434000: "SHCreateAutoList",
			434016: "SHCreateAutoListWithID",
			555040: "CreateDefaultProviderResolver",
			571136: "GetGatherAdmin",
			572592: "SEARCH_RemoteLocationsCscStateCache_IsRemoteLocationInCsc"},
			"?",
		},
		{va.Address(434011), map[uint32]string{
			9824:   "SHCreateScopeItemFromShellItem",
			23248:  "SHCreateScopeItemFromIDList",
			165392: "DllGetClassObject",
			186368: "SHCreateSearchIDListFromAutoList",
			238048: "DllCanUnloadNow",
			240112: "IsShellItemInSearchIndex",
			240304: "IsMSSearchEnabled",
			272336: "SHSaveBinaryAutoListToStream",
			310672: "DllMain",
			317920: "",
			320864: "",
			434000: "SHCreateAutoList",
			434016: "SHCreateAutoListWithID",
			555040: "CreateDefaultProviderResolver",
			571136: "GetGatherAdmin",
			572592: "SEARCH_RemoteLocationsCscStateCache_IsRemoteLocationInCsc"},
			"SHCreateAutoList",
		},
		{va.Address(4532), map[uint32]string{
			9824:   "SHCreateScopeItemFromShellItem",
			23248:  "SHCreateScopeItemFromIDList",
			165392: "DllGetClassObject",
			186368: "SHCreateSearchIDListFromAutoList",
			238048: "DllCanUnloadNow",
			240112: "IsShellItemInSearchIndex",
			240304: "IsMSSearchEnabled",
			572592: "SEARCH_RemoteLocationsCscStateCache_IsRemoteLocationInCsc"},
			"",
		},
	}

	for _, tt := range tests {
		t.Run(tt.expectedSymbol, func(t *testing.T) {
			exps := newModuleExports(tt.exports)
			assert.Equal(t, tt.expectedSymbol, exps.SymbolFromRVA(tt.rva))
		})
	}
}

func TestSymbolFromRVABoundaries(t *testing.T) {
	exps := newModuleExports(map[uint32]string{0: "AtZero", 0x1000: "First", 0x2000: "", 0x3000: "Last"})

	var tests = []struct {
		rva      va.Address
		expected string
	}{
		{0x10, ""},
		{0xfff, ""},
		{0x1000, "First"},
		{0x1fff, "First"},
		{0x2000, "?"},
		{0x3000, "Last"},
		{0x10000, "Last"},
		{va.Address(math.MaxUint32) + 1, "Last"},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.expected, exps.SymbolFromRVA(tt.rva), tt.rva.String())
	}

	lo, hi := exps.RVARange()
	assert.Equal(t, uint32(0), lo)
	assert.Equal(t, uint32(0x3000), hi)
	assert.Equal(t, 4, exps.Len())

	empty := &ModuleExports{}
	assert.Empty(t, empty.SymbolFromRVA(0x1000))
	assert.Zero(t, empty.Len())
	lo, hi = empty.RVARange()
	assert.Zero(t, lo)
	assert.Zero(t, hi)
}

func BenchmarkSymbolFromRVA(b *testing.B) {
	exps := make(map[uint32]string, 2000)
	for i := range 2000 {
		exps[uint32(0x1000+i*0x40)] = "Export"
	}
	m := newModuleExports(exps)

	b.ReportAllocs()
	for b.Loop() {
		m.SymbolFromRVA(va.Address(0x1000 + 1234*0x40 + 0x10))
	}
}
