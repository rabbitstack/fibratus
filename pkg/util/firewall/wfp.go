//go:build windows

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
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The types below mirror the WFP structures declared in fwpmtypes.h and
// fwptypes.h. Their layout must match the C structures field by field, since
// they are passed to the WFP API as is. The unions are modelled as uintptr.

// dataType is FWP_DATA_TYPE.
type dataType uint32

const (
	dataTypeEmpty      dataType = 0
	dataTypeUint8      dataType = 1
	dataTypeUint32     dataType = 3
	dataTypeV4AddrMask dataType = 0x100
	dataTypeV6AddrMask dataType = 0x101
)

// matchType is FWP_MATCH_TYPE.
type matchType uint32

const (
	matchEqual       matchType = 0
	matchFlagsAllSet matchType = 6
)

// actionType is FWP_ACTION_TYPE.
type actionType uint32

const (
	actionBlock  actionType = 0x1001
	actionPermit actionType = 0x1002
)

const (
	// sessionFlagDynamic makes WFP remove the objects added in the session
	// when the session ends, including when the process exits.
	sessionFlagDynamic = 0x1
	// authnWinNT is the RPC_C_AUTHN_WINNT authentication service.
	authnWinNT = 0xa
	// conditionFlagIsLoopback is FWP_CONDITION_FLAG_IS_LOOPBACK.
	conditionFlagIsLoopback = 0x1
)

type displayData struct {
	name        *uint16
	description *uint16
}

type byteBlob struct {
	size uint32
	data *uint8
}

// session is FWPM_SESSION0.
type session struct {
	sessionKey           windows.GUID
	displayData          displayData
	flags                uint32
	txnWaitTimeoutMillis uint32
	processID            uint32
	sid                  *windows.SID
	username             *uint16
	kernelMode           int32
}

// sublayer is FWPM_SUBLAYER0.
type sublayer struct {
	sublayerKey  windows.GUID
	displayData  displayData
	flags        uint32
	providerKey  *windows.GUID
	providerData byteBlob
	weight       uint16
}

// value is FWP_VALUE0.
type value struct {
	typ dataType
	val uintptr
}

// conditionValue is FWP_CONDITION_VALUE0.
type conditionValue struct {
	typ dataType
	val uintptr
}

// filterCondition is FWPM_FILTER_CONDITION0.
type filterCondition struct {
	fieldKey  windows.GUID
	matchType matchType
	value     conditionValue
}

// action is FWPM_ACTION0.
type action struct {
	typ        actionType
	filterType windows.GUID
}

// filter is FWPM_FILTER0.
type filter struct {
	filterKey           windows.GUID
	displayData         displayData
	flags               uint32
	providerKey         *windows.GUID
	providerData        byteBlob
	layerKey            windows.GUID
	sublayerKey         windows.GUID
	weight              value
	numFilterConditions uint32
	filterConditions    *filterCondition
	action              action
	// providerContext is the union of rawContext and providerContextKey.
	// It has the size of the GUID and the alignment of the uint64.
	providerContext [2]uint64
	reserved        *windows.GUID
	filterID        uint64
	effectiveWeight value
}

// v4AddrAndMask is FWP_V4_ADDR_AND_MASK. The address is in host byte order.
type v4AddrAndMask struct {
	addr uint32
	mask uint32
}

// v6AddrAndMask is FWP_V6_ADDR_AND_MASK.
type v6AddrAndMask struct {
	addr         [16]byte
	prefixLength uint8
}

var (
	layerALEAuthConnectV4    = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	layerALEAuthConnectV6    = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	layerALEAuthRecvAcceptV4 = windows.GUID{Data1: 0xe1cd9fe7, Data2: 0xf4b5, Data3: 0x4273, Data4: [8]byte{0x96, 0xc0, 0x59, 0x2e, 0x48, 0x7b, 0x86, 0x50}}
	layerALEAuthRecvAcceptV6 = windows.GUID{Data1: 0xa3b42c97, Data2: 0x9f04, Data3: 0x4672, Data4: [8]byte{0xb8, 0x7e, 0xce, 0xe9, 0xc4, 0x83, 0x25, 0x7f}}

	conditionIPRemoteAddress = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
	conditionFlags           = windows.GUID{Data1: 0x632ce23b, Data2: 0x5167, Data3: 0x435c, Data4: [8]byte{0x86, 0xd7, 0xe9, 0x03, 0x68, 0x4a, 0xa8, 0x0c}}
)

var (
	fwpuclnt = windows.NewLazySystemDLL("fwpuclnt.dll")

	procFwpmEngineOpen0        = fwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0       = fwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0  = fwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0 = fwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0  = fwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmSubLayerAdd0       = fwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmFilterAdd0         = fwpuclnt.NewProc("FwpmFilterAdd0")
)

// wfpError converts the status the WFP functions return. They return the
// Win32 error code or the FWP_E_* HRESULT.
func wfpError(fn string, r uintptr) error {
	if r == 0 {
		return nil
	}
	return fmt.Errorf("%s: %w", fn, windows.Errno(r))
}

func fwpmEngineOpen(s *session, engine *windows.Handle) error {
	r, _, _ := procFwpmEngineOpen0.Call(0, authnWinNT, 0, uintptr(unsafe.Pointer(s)), uintptr(unsafe.Pointer(engine)))
	return wfpError("FwpmEngineOpen0", r)
}

func fwpmEngineClose(engine windows.Handle) error {
	r, _, _ := procFwpmEngineClose0.Call(uintptr(engine))
	return wfpError("FwpmEngineClose0", r)
}

func fwpmTransactionBegin(engine windows.Handle) error {
	r, _, _ := procFwpmTransactionBegin0.Call(uintptr(engine), 0)
	return wfpError("FwpmTransactionBegin0", r)
}

func fwpmTransactionCommit(engine windows.Handle) error {
	r, _, _ := procFwpmTransactionCommit0.Call(uintptr(engine))
	return wfpError("FwpmTransactionCommit0", r)
}

func fwpmTransactionAbort(engine windows.Handle) error {
	r, _, _ := procFwpmTransactionAbort0.Call(uintptr(engine))
	return wfpError("FwpmTransactionAbort0", r)
}

func fwpmSubLayerAdd(engine windows.Handle, s *sublayer) error {
	r, _, _ := procFwpmSubLayerAdd0.Call(uintptr(engine), uintptr(unsafe.Pointer(s)), 0)
	return wfpError("FwpmSubLayerAdd0", r)
}

func fwpmFilterAdd(engine windows.Handle, f *filter) (uint64, error) {
	var id uint64
	r, _, _ := procFwpmFilterAdd0.Call(uintptr(engine), uintptr(unsafe.Pointer(f)), 0, uintptr(unsafe.Pointer(&id)))
	return id, wfpError("FwpmFilterAdd0", r)
}
