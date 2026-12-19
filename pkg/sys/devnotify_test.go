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
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestCMNotifyFilterLayout(t *testing.T) {
	// CM_NOTIFY_FILTER is four DWORDs and the WCHAR[MAX_DEVICE_ID_LEN] union
	assert.Equal(t, uintptr(416), unsafe.Sizeof(CMNotifyFilter{}))
	assert.Equal(t, uintptr(16), unsafe.Offsetof(CMNotifyFilter{}.InterfaceClass))
}

func TestRegisterDeviceInterfaceNotification(t *testing.T) {
	cb := windows.NewCallback(func(_, _, _, _, _ uintptr) uintptr { return 0 })

	notify, err := RegisterDeviceInterfaceNotification(GUIDDevInterfaceVolume, cb)
	require.NoError(t, err)
	require.NotZero(t, notify)
	require.NoError(t, notify.Unregister())

	_, err = RegisterDeviceInterfaceNotification(GUIDDevInterfaceVolume, 0)
	require.Error(t, err)
}
