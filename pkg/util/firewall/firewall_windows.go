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
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// sublayerKey identifies the sublayer that holds the isolation filters.
var sublayerKey = windows.GUID{Data1: 0xd55d5c66, Data2: 0x9d61, Data3: 0x4c8e, Data4: [8]byte{0x99, 0x2f, 0xf2, 0xc1, 0xf8, 0x71, 0x7a, 0x00}}

const (
	// permitWeight and blockWeight order the filters within the sublayer.
	// The filter with the higher weight is evaluated first, so the permits
	// take precedence over the block.
	permitWeight = 15
	blockWeight  = 0
)

// ErrClosed is returned when the firewall is used after it was closed.
var ErrClosed = errors.New("firewall is closed")

// rule describes the filter added on a single layer. The addresses of the
// filter are matched against the remote address of the connection. WFP
// combines the conditions on the same field with OR, so a single filter
// permits all the addresses.
type rule struct {
	name     string
	layer    windows.GUID
	action   actionType
	weight   uint8
	loopback bool
	v4       []v4AddrAndMask
	v6       []v6AddrAndMask
}

// Firewall isolates the host from the network through the Windows Filtering
// Platform. The filters are added in a dynamic WFP session, so they are removed
// when the firewall is closed or the process exits. The host is never cut off
// from itself, since the loopback traffic is always permitted.
type Firewall struct {
	mu       sync.Mutex
	engine   windows.Handle
	isolated bool
	allowed  map[netip.Addr]struct{}
}

// Open opens the session to the filter engine.
func Open() (*Firewall, error) {
	name, err := windows.UTF16PtrFromString("Fibratus")
	if err != nil {
		return nil, err
	}
	s := &session{displayData: displayData{name: name}, flags: sessionFlagDynamic}
	f := &Firewall{allowed: make(map[netip.Addr]struct{})}
	if err := fwpmEngineOpen(s, &f.engine); err != nil {
		return nil, err
	}
	runtime.KeepAlive(name)
	return f, nil
}

// Isolate blocks all the inbound and outbound connections, except the ones
// from and to the allowed addresses, and the loopback connections. If the host
// is already isolated, the addresses that aren't allowed yet are added to the
// allowed addresses. The filters are added in a transaction, so either all of
// them are in place, or none.
func (f *Firewall) Isolate(allowed []net.IP) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.engine == 0 {
		return ErrClosed
	}

	addrs := f.newAddrs(allowed)
	if f.isolated && len(addrs) == 0 {
		return nil
	}

	var rules []rule
	if f.isolated {
		rules = permitRules(addrs)
	} else {
		rules = isolationRules(addrs)
	}

	if err := fwpmTransactionBegin(f.engine); err != nil {
		return err
	}
	if err := f.add(!f.isolated, rules); err != nil {
		return errors.Join(err, fwpmTransactionAbort(f.engine))
	}
	if err := fwpmTransactionCommit(f.engine); err != nil {
		return err
	}

	f.isolated = true
	for _, addr := range addrs {
		f.allowed[addr] = struct{}{}
	}
	return nil
}

// IsIsolated indicates whether the host is isolated.
func (f *Firewall) IsIsolated() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.isolated
}

// Close ends the session to the filter engine, which removes the filters
// and lifts the isolation.
func (f *Firewall) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.engine == 0 {
		return nil
	}
	err := fwpmEngineClose(f.engine)
	f.engine, f.isolated = 0, false
	clear(f.allowed)
	return err
}

// newAddrs returns the unique valid addresses that aren't allowed yet.
func (f *Firewall) newAddrs(ips []net.IP) []netip.Addr {
	var addrs []netip.Addr
	for _, ip := range ips {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if _, ok := f.allowed[addr]; ok || slices.Contains(addrs, addr) {
			continue
		}
		addrs = append(addrs, addr)
	}
	return addrs
}

// add adds the sublayer, if requested, and the filters of the rules.
func (f *Firewall) add(sublayer bool, rules []rule) error {
	if sublayer {
		if err := f.addSublayer(); err != nil {
			return err
		}
	}
	for i := range rules {
		if err := f.addFilter(&rules[i]); err != nil {
			return err
		}
	}
	return nil
}

func (f *Firewall) addSublayer() error {
	name, err := windows.UTF16PtrFromString("Fibratus host isolation")
	if err != nil {
		return err
	}
	s := &sublayer{
		sublayerKey: sublayerKey,
		displayData: displayData{name: name},
		weight:      0xffff,
	}
	err = fwpmSubLayerAdd(f.engine, s)
	runtime.KeepAlive(name)
	return err
}

func (f *Firewall) addFilter(r *rule) error {
	name, err := windows.UTF16PtrFromString(r.name)
	if err != nil {
		return err
	}

	conds := make([]filterCondition, 0, len(r.v4)+len(r.v6)+1)
	if r.loopback {
		conds = append(conds, filterCondition{
			fieldKey:  conditionFlags,
			matchType: matchFlagsAllSet,
			value:     conditionValue{typ: dataTypeUint32, val: conditionFlagIsLoopback},
		})
	}
	// the conditions point to the addresses of the rule, which stay
	// alive until the filter is added
	for i := range r.v4 {
		conds = append(conds, filterCondition{
			fieldKey:  conditionIPRemoteAddress,
			matchType: matchEqual,
			value:     conditionValue{typ: dataTypeV4AddrMask, val: uintptr(unsafe.Pointer(&r.v4[i]))},
		})
	}
	for i := range r.v6 {
		conds = append(conds, filterCondition{
			fieldKey:  conditionIPRemoteAddress,
			matchType: matchEqual,
			value:     conditionValue{typ: dataTypeV6AddrMask, val: uintptr(unsafe.Pointer(&r.v6[i]))},
		})
	}

	flt := &filter{
		displayData: displayData{name: name},
		layerKey:    r.layer,
		sublayerKey: sublayerKey,
		weight:      value{typ: dataTypeUint8, val: uintptr(r.weight)},
		action:      action{typ: r.action},
	}
	if len(conds) > 0 {
		flt.numFilterConditions = uint32(len(conds))
		flt.filterConditions = &conds[0]
	}

	_, err = fwpmFilterAdd(f.engine, flt)
	runtime.KeepAlive(name)
	runtime.KeepAlive(conds)
	runtime.KeepAlive(r)
	return err
}

// layers are the ALE layers that authorize the outbound connections and the
// inbound connection accepts, by the IP version.
var (
	layersV4  = []windows.GUID{layerALEAuthConnectV4, layerALEAuthRecvAcceptV4}
	layersV6  = []windows.GUID{layerALEAuthConnectV6, layerALEAuthRecvAcceptV6}
	allLayers = []windows.GUID{layerALEAuthConnectV4, layerALEAuthRecvAcceptV4, layerALEAuthConnectV6, layerALEAuthRecvAcceptV6}
)

// isolationRules returns the rules that permit the loopback traffic and the
// traffic of the allowed addresses, and block everything else.
func isolationRules(allowed []netip.Addr) []rule {
	var rules []rule
	for _, layer := range allLayers {
		rules = append(rules, rule{
			name:     "Fibratus isolation: permit loopback",
			layer:    layer,
			action:   actionPermit,
			weight:   permitWeight,
			loopback: true,
		})
	}
	rules = append(rules, permitRules(allowed)...)
	for _, layer := range allLayers {
		rules = append(rules, rule{
			name:   "Fibratus isolation: block",
			layer:  layer,
			action: actionBlock,
			weight: blockWeight,
		})
	}
	return rules
}

// permitRules returns the rules that permit the traffic of the addresses.
func permitRules(addrs []netip.Addr) []rule {
	var (
		v4 []v4AddrAndMask
		v6 []v6AddrAndMask
	)
	for _, addr := range addrs {
		if addr.Is4() {
			b := addr.As4()
			v4 = append(v4, v4AddrAndMask{addr: binary.BigEndian.Uint32(b[:]), mask: 0xffffffff})
			continue
		}
		v6 = append(v6, v6AddrAndMask{addr: addr.As16(), prefixLength: 128})
	}

	var rules []rule
	if len(v4) > 0 {
		for _, layer := range layersV4 {
			rules = append(rules, rule{
				name:   "Fibratus isolation: permit allowed addresses",
				layer:  layer,
				action: actionPermit,
				weight: permitWeight,
				v4:     v4,
			})
		}
	}
	if len(v6) > 0 {
		for _, layer := range layersV6 {
			rules = append(rules, rule{
				name:   "Fibratus isolation: permit allowed addresses",
				layer:  layer,
				action: actionPermit,
				weight: permitWeight,
				v6:     v6,
			})
		}
	}
	return rules
}
