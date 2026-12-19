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
	"unsafe"

	"golang.org/x/sys/windows"
)

// maxDeviceIDLen is the length of the device instance identifier in CM_NOTIFY_FILTER.
const maxDeviceIDLen = 200

// cmNotifyFilterTypeDeviceInterface filters notifications by the device interface class.
const cmNotifyFilterTypeDeviceInterface = 0

// Device interface notification actions.
const (
	// CMNotifyActionDeviceInterfaceArrival signals a new device interface is enabled.
	CMNotifyActionDeviceInterfaceArrival = 0
	// CMNotifyActionDeviceInterfaceRemoval signals a device interface is disabled.
	CMNotifyActionDeviceInterfaceRemoval = 1
)

// GUIDDevInterfaceVolume is the interface class of the storage volumes, as fixed
// disk partitions, USB flash drives, or mounted virtual disks.
var GUIDDevInterfaceVolume = windows.GUID{
	Data1: 0x53f5630d,
	Data2: 0xb6bf,
	Data3: 0x11d0,
	Data4: [8]byte{0x94, 0xf2, 0x00, 0xa0, 0xc9, 0x1e, 0xfb, 0x8b},
}

// HCMNotification is the handle of the device notification registration.
type HCMNotification uintptr

// CMNotifyFilter mirrors the CM_NOTIFY_FILTER struct. The union is laid out for
// the device interface filter and padded to the size of the device instance member.
type CMNotifyFilter struct {
	Size           uint32
	Flags          uint32
	FilterType     uint32
	Reserved       uint32
	InterfaceClass windows.GUID
	_              [maxDeviceIDLen*2 - unsafe.Sizeof(windows.GUID{})]byte
}

// RegisterDeviceInterfaceNotification registers the callback invoked when an interface of
// the given class arrives or is removed. Notifications are delivered to the calling process
// only. The callback runs on a thread pool thread and must be created with windows.NewCallback
// with the signature func(notify HCMNotification, ctx, action, data, size uintptr) uintptr.
func RegisterDeviceInterfaceNotification(class windows.GUID, callback uintptr) (HCMNotification, error) {
	filter := CMNotifyFilter{
		Size:           uint32(unsafe.Sizeof(CMNotifyFilter{})),
		FilterType:     cmNotifyFilterTypeDeviceInterface,
		InterfaceClass: class,
	}
	var notify HCMNotification
	if cr := CMRegisterNotification(&filter, 0, callback, &notify); cr != windows.CR_SUCCESS {
		return 0, cr
	}
	return notify, nil
}

// Unregister closes the device notification registration. It waits for the running
// callbacks to finish, so it must never be called from the callback itself.
func (h HCMNotification) Unregister() error {
	if cr := CMUnregisterNotification(h); cr != windows.CR_SUCCESS {
		return cr
	}
	return nil
}
