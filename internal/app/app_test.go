/*
 * Copyright 2021-2026 by Nedim Sabic Sabic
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

package app

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSingleInstance(t *testing.T) {
	first, err := singleInstance()
	require.NoError(t, err)

	_, err = singleInstance()
	require.ErrorIs(t, err, ErrAlreadyRunning)

	// closing the lock lets the next instance start
	require.NoError(t, first.Close())
	second, err := singleInstance()
	require.NoError(t, err)
	require.NoError(t, second.Close())
}

func TestCloseWithoutComponents(t *testing.T) {
	a := &App{}
	require.Empty(t, a.close())
	a.stop()
	a.Wait()
}
