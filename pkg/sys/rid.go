//go:build windows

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

package sys

import (
	"encoding/binary"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// UntrustedRid designates the integrity level of anonymous
	// logged on processes. Write access is mostly blocked.
	UntrustedRid = 0x00000000

	// LowRid designates low process token integrity. Used for
	// AppContainers, browsers that access the Internet and
	// prevent most write access to objects on the system.
	LowRid = 0x00001000

	// MediumRid designates the token integrity default for most
	// processes. For authenticated users.
	MediumRid = 0x00002000

	// MediumPlusRid is often observed in AppContainer or UWP processes,
	// especially when they require elevated trust compared to a typical
	// Medium-level process but still shouldn't run with full administrative
	// privileges.
	MediumPlusRid = MediumRid | 0x100

	// HighRid is the integrity level for Administrator-level processes.
	// (Elevated) process with UAC.
	HighRid = 0x00003000

	// SystemRid is the integrity level reserved for system services/processes.
	SystemRid = 0x00004000

	// ProtectedProcessRid is not seen to be used by default. Windows Internals
	// book says it can be set by a kernel-mode caller.
	ProtectedProcessRid = 0x00005000
)

var integrityLevels = []struct {
	rid  uint32
	name string
}{
	{UntrustedRid, "UNTRUSTED"},
	{LowRid, "LOW"},
	{MediumRid, "MEDIUM"},
	{MediumPlusRid, "MEDIUM+"},
	{HighRid, "HIGH"},
	{SystemRid, "SYSTEM"},
	{ProtectedProcessRid, "PROTECTED"},
}

// RidToString given the SID representing the token mandatory label
// returns the string representation of the integrity level.
func RidToString(sid *windows.SID) string {
	// the mandatory label RID is the last sub-authority, so the SID
	// without sub-authorities has no integrity level to report
	rid, ok := lastSubAuthority(sid)
	if !ok {
		return "UNKNOWN"
	}
	switch rid {
	case UntrustedRid:
		return "UNTRUSTED"
	case LowRid:
		return "LOW"
	case MediumRid:
		return "MEDIUM"
	case MediumPlusRid:
		return "MEDIUM+"
	case HighRid:
		return "HIGH"
	case SystemRid:
		return "SYSTEM"
	case ProtectedProcessRid:
		return "PROTECTED"
	default:
		return "UNKNOWN"
	}
}

// lastSubAuthority returns the last sub-authority of the SID. The revision, the
// number of sub-authorities and the 6-byte identifier authority come before them.
// The API returns the addresses of these fields, which the race detector rejects
// because it can't tell where they come from.
func lastSubAuthority(sid *windows.SID) (uint32, bool) {
	if sid == nil {
		return 0, false
	}
	n := *(*uint8)(unsafe.Add(unsafe.Pointer(sid), 1))
	if n == 0 {
		return 0, false
	}
	return *(*uint32)(unsafe.Add(unsafe.Pointer(sid), 8+4*uintptr(n-1))), true
}

// StringToRid is the inverse of RidToString. It returns false for
// "UNKNOWN" and anything else that isn't a known integrity level.
func StringToRid(s string) (uint32, bool) {
	for _, l := range integrityLevels {
		if l.name == s {
			return l.rid, true
		}
	}
	return 0, false
}

// RidToSIDBytes builds the binary mandatory label SID (S-1-16-<rid>).
func RidToSIDBytes(rid uint32) []byte {
	// revision=1, subauthority count=1, identifier authority={0,0,0,0,0,16}
	b := []byte{1, 1, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[8:], rid)
	return b
}

// RidStringToSIDBytes converts the integrity level label to bytes. "HIGH" > bytes of S-1-16-12288.
func RidStringToSIDBytes(s string) []byte {
	rid, ok := StringToRid(s)
	if !ok {
		return nil
	}
	return RidToSIDBytes(rid)
}
