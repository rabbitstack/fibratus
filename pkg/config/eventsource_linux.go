//go:build linux

/*
 * Copyright 2026 by Mostafa Moradian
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
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/rabbitstack/fibratus/pkg/compiler/fields"
)

const (
	enableFileIOEvents = "eventsource.enable-fileio"
	enableNetEvents    = "eventsource.enable-net"
	enableMemEvents    = "eventsource.enable-mem"
	enableDNSEvents    = "eventsource.enable-dns"
)

// EventSourceConfig stores different configuration options for fine-tuning the event source.

type EventSourceConfig struct {
	BaseEventSourceConfig
	EnableFileIOEvents bool `json:"enable-fileio" yaml:"enable-fileio"`
	EnableNetEvents    bool `json:"enable-net" yaml:"enable-net"`
	EnableMemEvents    bool `json:"enable-mem" yaml:"enable-mem"`
	EnableDNSEvents    bool `json:"enable-dns" yaml:"enable-dns"`

	// StackEnrichment indicates if the callstack is collected. With rules, this is only
	// done for the events whose rules refer to it.
	StackEnrichment bool `json:"stack-enrichment" yaml:"stack-enrichment"`
}

func (c *EventSourceConfig) AddFlags(flags *pflag.FlagSet) {
	flags.Bool(enableFileIOEvents, true, "Determines whether file events are collected")
	flags.Bool(enableNetEvents, true, "Determines whether network events are collected")
	flags.Bool(enableMemEvents, true, "Determines whether memory events are collected")
	flags.Bool(enableDNSEvents, true, "Determines whether DNS events are collected")
	flags.Bool(stackEnrichment, true, "Indicates if stack enrichment is enabled")
	flags.StringSlice(excludedEvents, nil, "A list of event names to drop")
	flags.StringSlice(excludedProcesses, nil, "A list of image names to drop")
}

func (c *EventSourceConfig) initFromViper(v *viper.Viper) {
	c.EnableFileIOEvents = v.GetBool(enableFileIOEvents)
	c.EnableNetEvents = v.GetBool(enableNetEvents)
	c.EnableMemEvents = v.GetBool(enableMemEvents)
	c.EnableDNSEvents = v.GetBool(enableDNSEvents)
	c.StackEnrichment = v.GetBool(stackEnrichment)
	c.ExcludedEvents = v.GetStringSlice(excludedEvents)
	c.ExcludedProcesses = v.GetStringSlice(excludedProcesses)
	c.Init()
}

// IsFieldEnabled tells whether any of the event sources the field is read from is
// enabled. The sources that can't be switched off are always enabled.
func (c *EventSourceConfig) IsFieldEnabled(f fields.Field) bool {
	switch f {
	case fields.FilePath, fields.FilePathStem, fields.FileName, fields.FileExtension:
		// a kernel module can be loaded from a file
		return true
	case fields.FileFD:
		// a memory mapping can have a descriptor
		return c.EnableFileIOEvents || c.EnableMemEvents
	case fields.NetFD:
		return c.EnableNetEvents || c.EnableFileIOEvents
	case fields.NetUnixPath:
		return c.EnableNetEvents
	}
	switch {
	case f.IsNetworkField():
		// a duplicated descriptor can be a socket, and lookups have the address
		// of the server
		return c.EnableNetEvents || c.EnableFileIOEvents || c.EnableDNSEvents
	case f.IsDNSField():
		return c.EnableDNSEvents
	case f.IsCallstackField():
		return c.StackEnrichment
	case f.IsFileField(), f.IsMountField():
		return c.EnableFileIOEvents
	case f.IsMemField(), f.IsMemfdField():
		return c.EnableMemEvents
	}
	return true
}
