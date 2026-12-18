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

package sys

import (
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func TestPopupMenu(t *testing.T) {
	menu, err := CreatePopupMenu()
	require.NoError(t, err)
	defer menu.Destroy()

	sub, err := CreatePopupMenu()
	require.NoError(t, err)

	item := func(s string) *uint16 { return windows.StringToUTF16Ptr(s) }

	require.NoError(t, AppendMenu(sub, MfString, 10, item("A")))
	require.NoError(t, AppendMenu(sub, MfString, 11, item("B")))
	require.NoError(t, CheckMenuRadioItem(sub, 10, 11, 11, MfByCommand))

	require.NoError(t, AppendMenu(menu, MfString|MfGrayed, 1, item("label")))
	require.NoError(t, AppendMenu(menu, MfSeparator, 0, nil))
	// the submenu is destroyed along with its parent
	require.NoError(t, AppendMenu(menu, MfPopup, uintptr(sub), item("sub")))
}

func TestShellExecuteInvalidTarget(t *testing.T) {
	require.Error(t, ShellExecute("\x00"))
}
