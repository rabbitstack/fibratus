/*
 * Copyright 2021-2022 by Nedim Sabic Sabic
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

package types

import (
	"testing"

	"github.com/rabbitstack/fibratus/pkg/sys"
	"github.com/stretchr/testify/require"
)

func TestHandleTypes(t *testing.T) {
	names := make([]string, 0)
	dirIdx := uint16(0)
	for i, n := range typeNames {
		names = append(names, n)
		if n == "Directory" {
			dirIdx = i
		}
	}
	// Type is the first of the reported types
	require.Subset(t, names, []string{"Type", "Directory", "File", "Driver"})
	require.Equal(t, "Directory", ConvertTypeIDToName(dirIdx))

	objectTypes, err := sys.QueryObject[sys.ObjectTypesInformation](0, sys.ObjectTypesInformationClass)
	require.NoError(t, err)
	require.Len(t, names, int(objectTypes.NumberOfTypes))
	require.NotContains(t, names, "")
}
