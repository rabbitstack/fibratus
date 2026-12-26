//go:build linux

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

package probes

import (
	"reflect"
	"testing"

	"github.com/cilium/ebpf/btf"
	"github.com/rabbitstack/fibratus/internal/ebpf/approver"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestPolicyOf(t *testing.T) {
	tests := []struct {
		typ               uint16
		enabled, filtered bool
		want              policy
	}{
		{unix.SYS_OPENAT, true, false, policyPass},
		{unix.SYS_OPENAT, true, true, policyFilter},
		{unix.SYS_OPENAT, false, false, policyDrop},
		{unix.SYS_EXECVE, true, false, policyPass},
		{unix.SYS_EXECVE, false, false, policyState},
		{unix.SYS_CLONE, false, false, policyState},
		{unix.SYS_CHDIR, false, false, policyState},
		{unix.SYS_EXIT_GROUP, false, false, policyState},
		{DNS, true, false, policyPass},
		{DNS, false, false, policyDrop},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, policyOf(tt.typ, tt.enabled, tt.filtered), "%+v", tt)
	}
}

func TestPoliciesMatchObject(t *testing.T) {
	policies := loadObject(t).Maps[policiesMap]
	require.NotNil(t, policies)
	for typ := range selectors {
		assert.Less(t, uint32(typ), policies.MaxEntries)
	}
	for _, typ := range stateTypes {
		assert.Contains(t, selectors, typ)
	}
}

// The programs read the table that the approver package lays out.
func TestApproverTableMatchesObject(t *testing.T) {
	approvers := loadObject(t).Maps[approversMap]
	require.NotNil(t, approvers)
	require.NotNil(t, approvers.InnerMap)
	assertSameLayout(t, "approver_table", approvers.InnerMap.Value, reflect.TypeFor[approver.Table]())
}

// assertSameLayout compares a C type with its counterpart in Go.
func assertSameLayout(t *testing.T, name string, c btf.Type, g reflect.Type) {
	t.Helper()
	c = btf.UnderlyingType(c)
	size, err := btf.Sizeof(c)
	require.NoError(t, err, name)
	require.Equal(t, int(g.Size()), size, "size of %s", name)

	switch c := c.(type) {
	case *btf.Array:
		require.Equal(t, g.Len(), int(c.Nelems), "length of %s", name)
		assertSameLayout(t, name+"[]", c.Type, g.Elem())
	case *btf.Struct:
		require.Equal(t, g.NumField(), len(c.Members), "members of %s", name)
		for i, m := range c.Members {
			f := g.Field(i)
			assert.Equal(t, int(f.Offset), int(m.Offset.Bytes()), "offset of %s.%s", name, m.Name)
			assertSameLayout(t, name+"."+m.Name, m.Type, f.Type)
		}
	}
}
