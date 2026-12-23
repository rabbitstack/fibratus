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

package config

import (
	"testing"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
	"github.com/stretchr/testify/assert"
)

func TestEventSourceIsFieldEnabled(t *testing.T) {
	var tests = []struct {
		field   fields.Field
		disable func(*EventSourceConfig)
	}{
		{fields.RegistryPath, func(c *EventSourceConfig) { c.EnableRegistryEvents = false }},
		{fields.NetDport, func(c *EventSourceConfig) { c.EnableNetEvents = false }},
		{fields.FilePath, func(c *EventSourceConfig) { c.EnableFileIOEvents = false }},
		{fields.ImageName, func(c *EventSourceConfig) { c.EnableModuleEvents = false }},
		{fields.ModulePath, func(c *EventSourceConfig) { c.EnableModuleEvents = false }},
		{fields.MemBaseAddress, func(c *EventSourceConfig) { c.EnableMemEvents = false }},
		{fields.DNSName, func(c *EventSourceConfig) { c.EnableDNSEvents = false }},
		{fields.PsMmaps, func(c *EventSourceConfig) { c.TrackMmaps = false }},
	}
	for _, tt := range tests {
		t.Run(string(tt.field), func(t *testing.T) {
			c := &EventSourceConfig{
				EnableRegistryEvents: true, EnableNetEvents: true, EnableFileIOEvents: true,
				EnableModuleEvents: true, EnableMemEvents: true, EnableDNSEvents: true,
				TrackMmaps: true,
			}
			assert.True(t, c.IsFieldEnabled(tt.field))
			tt.disable(c)
			assert.False(t, c.IsFieldEnabled(tt.field))
			// the sources that can't be switched off are always enabled
			assert.True(t, c.IsFieldEnabled(fields.PsName))
			assert.True(t, c.IsFieldEnabled(fields.EvtPID))
		})
	}
}
