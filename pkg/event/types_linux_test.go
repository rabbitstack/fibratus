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

package event

import (
	"bytes"
	"strings"
	"testing"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/rabbitstack/fibratus/internal/ebpf/bytecode"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The programs stamp the records with the type, so both sides have to use the
// same numbers. The type information in the object tells what the programs were
// compiled with.
func TestTypesMatchPrograms(t *testing.T) {
	spec, err := cebpf.LoadCollectionSpecFromReader(bytes.NewReader(bytecode.Probe))
	require.NoError(t, err)
	var enum *btf.Enum
	require.NoError(t, spec.Types.TypeByName("event_type", &enum))

	programs := make(map[string]Type)
	for _, v := range enum.Values {
		if v.Value < uint64(MaxEvent) {
			programs[v.Name] = Type(v.Value)
		}
	}
	types := make(map[string]Type)
	for _, typ := range AllTypes() {
		types["EVT_"+strings.ToUpper(typ.String())] = typ
	}
	assert.Equal(t, programs, types)
}

func TestTypes(t *testing.T) {
	assert.Equal(t, "openat", Openat.String())
	assert.Equal(t, "dns", DNSLookup.String())
	assert.Equal(t, "unknown(0)", Type(unix.SYS_READ).String())
	assert.Equal(t, "unknown(65535)", Type(1<<16-1).String())
	assert.True(t, Execve.IsKnown())
	assert.False(t, MaxEvent.IsKnown())

	assert.True(t, Chdir.OnlyState())
	assert.True(t, Mapping.OnlyState())
	assert.False(t, Exit.OnlyState())
	assert.False(t, MaxEvent.OnlyState())

	typ, ok := ParseType("process_vm_read")
	assert.True(t, ok)
	assert.Equal(t, ProcessVMRead, typ)
}

// The process state depends on the parameters that are read by position.
func TestPositionOfCommonParams(t *testing.T) {
	for _, typ := range AllTypes() {
		pars := NewParams(typ)
		for idx, name := range map[int]string{
			params.ProcessIDIdx: params.ProcessID, params.ProcessParentIDIdx: params.ProcessParentID, params.ProcessNameIdx: params.ProcessName,
			params.UIDIdx: params.UID, params.EUIDIdx: params.EUID, params.SUIDIdx: params.SUID,
			params.GIDIdx: params.GID, params.EGIDIdx: params.EGID, params.SGIDIdx: params.SGID,
			params.CapsIdx: params.Caps, params.PGIDIdx: params.PGID, params.SIDIdx: params.SID, params.StartBootTimeIdx: params.StartBootTime,
		} {
			assert.Equal(t, name, pars.Name(idx), typ)
		}
	}
}

func TestGetTypesInfo(t *testing.T) {
	var published int
	for _, typ := range AllTypes() {
		if !typ.OnlyState() {
			published++
		}
	}
	infos := GetTypesInfo()
	assert.Len(t, infos, published)
	for _, info := range infos {
		assert.NotEmpty(t, info.Name)
		assert.NotEmpty(t, info.Description)
	}
	assert.Equal(t, "execve", GetTypeInfo(Execve).Name, "the table is left alone")
}
