//go:build !integration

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

package firewall

import (
	"net"
	"net/netip"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestStructLayout checks the Go structures against the size and the field
// offsets of their C counterparts on 64-bit Windows.
func TestStructLayout(t *testing.T) {
	assert.Equal(t, uintptr(16), unsafe.Sizeof(value{}))
	assert.Equal(t, uintptr(16), unsafe.Sizeof(conditionValue{}))
	assert.Equal(t, uintptr(40), unsafe.Sizeof(filterCondition{}))
	assert.Equal(t, uintptr(24), unsafe.Offsetof(filterCondition{}.value))
	assert.Equal(t, uintptr(20), unsafe.Sizeof(action{}))
	assert.Equal(t, uintptr(72), unsafe.Sizeof(sublayer{}))
	assert.Equal(t, uintptr(64), unsafe.Offsetof(sublayer{}.weight))
	assert.Equal(t, uintptr(72), unsafe.Sizeof(session{}))
	assert.Equal(t, uintptr(8), unsafe.Sizeof(v4AddrAndMask{}))
	assert.Equal(t, uintptr(17), unsafe.Sizeof(v6AddrAndMask{}))

	assert.Equal(t, uintptr(200), unsafe.Sizeof(filter{}))
	assert.Equal(t, uintptr(64), unsafe.Offsetof(filter{}.layerKey))
	assert.Equal(t, uintptr(96), unsafe.Offsetof(filter{}.weight))
	assert.Equal(t, uintptr(120), unsafe.Offsetof(filter{}.filterConditions))
	assert.Equal(t, uintptr(128), unsafe.Offsetof(filter{}.action))
	assert.Equal(t, uintptr(152), unsafe.Offsetof(filter{}.providerContext))
	assert.Equal(t, uintptr(176), unsafe.Offsetof(filter{}.filterID))
	assert.Equal(t, uintptr(184), unsafe.Offsetof(filter{}.effectiveWeight))
}

func TestIsolationRules(t *testing.T) {
	rules := isolationRules([]netip.Addr{
		netip.MustParseAddr("10.0.0.1"),
		netip.MustParseAddr("192.168.1.10"),
		netip.MustParseAddr("fe80::1"),
	})

	var loopback, permit, block []rule
	for _, r := range rules {
		switch {
		case r.loopback:
			loopback = append(loopback, r)
		case r.action == actionPermit:
			permit = append(permit, r)
		default:
			block = append(block, r)
		}
	}

	// the loopback traffic and the blocks cover every layer
	require.Len(t, loopback, len(allLayers))
	require.Len(t, block, len(allLayers))
	for _, r := range block {
		assert.Equal(t, actionBlock, r.action)
		assert.Less(t, r.weight, loopback[0].weight, "the permits must be evaluated first")
		assert.Empty(t, r.v4)
		assert.Empty(t, r.v6)
	}

	// a single filter per layer permits all the addresses of the family
	require.Len(t, permit, 4)
	for _, r := range permit[:2] {
		assert.Contains(t, layersV4, r.layer)
		assert.Equal(t, []v4AddrAndMask{{addr: 0x0a000001, mask: 0xffffffff}, {addr: 0xc0a8010a, mask: 0xffffffff}}, r.v4)
		assert.Empty(t, r.v6)
	}
	for _, r := range permit[2:] {
		assert.Contains(t, layersV6, r.layer)
		require.Len(t, r.v6, 1)
		assert.Equal(t, netip.MustParseAddr("fe80::1").As16(), r.v6[0].addr)
		assert.Equal(t, uint8(128), r.v6[0].prefixLength)
		assert.Empty(t, r.v4)
	}
}

func TestIsolationRulesWithoutAllowedAddresses(t *testing.T) {
	rules := isolationRules(nil)
	// loopback permits and blocks only
	assert.Len(t, rules, 2*len(allLayers))
	assert.Empty(t, permitRules(nil))
}

func TestNewAddrs(t *testing.T) {
	f := &Firewall{allowed: map[netip.Addr]struct{}{netip.MustParseAddr("10.0.0.1"): {}}}
	addrs := f.newAddrs([]net.IP{
		net.ParseIP("10.0.0.1"), // already allowed
		net.ParseIP("10.0.0.2"),
		net.ParseIP("10.0.0.2"), // duplicate
		net.ParseIP("::ffff:10.0.0.3"),
		nil, // invalid
		net.ParseIP("2001:db8::1"),
	})
	assert.Equal(t, []netip.Addr{
		netip.MustParseAddr("10.0.0.2"),
		netip.MustParseAddr("10.0.0.3"),
		netip.MustParseAddr("2001:db8::1"),
	}, addrs)
}

func TestClosedFirewall(t *testing.T) {
	f := &Firewall{allowed: make(map[netip.Addr]struct{})}
	assert.ErrorIs(t, f.Isolate(nil), ErrClosed)
	assert.NoError(t, f.Close())
	assert.False(t, f.IsIsolated())
}
