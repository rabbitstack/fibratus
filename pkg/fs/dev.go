//go:build windows
// +build windows

/*
 * Copyright 2019-2020 by Nedim Sabic Sabic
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

package fs

import (
	"hash/maphash"
	"os"
	"strings"
	"sync"

	"github.com/rabbitstack/fibratus/pkg/sys"
)

const deviceOffset = 8
const vmsmbDevice = `\Device\vmsmb`

// convCacheSize is the number of converted paths the mapper keeps. Module and
// image paths are converted every time their parameters are rendered, and each
// conversion allocates the new path. Must be a power of two.
const convCacheSize = 1024

var (
	devMapper     *DevMapper
	onceDevMapper sync.Once
)

// GetDevMapper builds and returns the singleton dev mapper instance.
func GetDevMapper() *DevMapper {
	onceDevMapper.Do(func() {
		devMapper = newDevMapper()
	})
	return devMapper
}

// DevMapper converts the fully qualified file path and
// replaces the DOS device name with a drive letter.
type DevMapper struct {
	// devs is scanned linearly, which beats hashing for the handful
	// of devices a host has
	devs    []dosDevice
	sysroot string

	mu   sync.Mutex // guards conv
	seed maphash.Seed
	conv [convCacheSize]convSlot
}

// dosDevice is the DOS device name and the drive letter it is mapped to.
type dosDevice struct{ name, drive string }

// convSlot is the device path and its conversion.
type convSlot struct{ dev, dos string }

// newDevMapper creates a new instance of the DOS device replacer.
func newDevMapper() *DevMapper {
	m := &DevMapper{
		seed: maphash.MakeSeed(),
	}

	// loop through logical drives and query the DOS device name
	for _, drive := range sys.GetLogicalDrives() {
		device, err := sys.QueryDosDevice(drive)
		if err != nil {
			continue
		}
		m.addDevice(device, drive)
	}

	// resolve the SystemRoot environment variable
	m.sysroot = os.Getenv("SystemRoot")
	if m.sysroot == "" {
		m.sysroot = os.Getenv("SYSTEMROOT")
	}

	return m
}

func (m *DevMapper) Convert(path string) string {
	if path == "" || len(path) < deviceOffset {
		return path
	}

	// the device is the path or its prefix up to a backslash
	for _, d := range m.devs {
		switch {
		case path == d.name:
			return d.drive
		case len(path) > len(d.name) && path[len(d.name)] == '\\' && path[:len(d.name)] == d.name:
			return m.replacePrefix(path, len(d.name), d.drive)
		}
	}

	if strings.IndexByte(path[deviceOffset:], '\\') < 0 {
		return path
	}

	switch {
	case strings.HasPrefix(path, vmsmbDevice+"\\"):
		// convert Windows Sandbox path to native path
		if n := strings.Index(path, "os"); n > 0 {
			return "C:" + path[n+2:]
		}
	case strings.HasPrefix(path, "\\SystemRoot"):
		// normalize paths starting with SystemRoot
		return m.replacePrefix(path, len("\\SystemRoot"), m.sysroot)
	case strings.HasPrefix(path, "\\SYSTEMROOT"):
		// normalize paths starting with SYSTEMROOT
		return m.replacePrefix(path, len("\\SYSTEMROOT"), m.sysroot)
	}

	return path
}

// addDevice maps the DOS device to the drive, replacing its previous mapping.
// The device is matched up to the first backslash past the \Device\ prefix, so
// the names with more backslashes, e.g. network redirectors, never match.
func (m *DevMapper) addDevice(name, drive string) {
	if len(name) <= deviceOffset || strings.IndexByte(name[deviceOffset:], '\\') >= 0 {
		return
	}
	for i := range m.devs {
		if m.devs[i].name == name {
			m.devs[i].drive = drive
			return
		}
	}
	m.devs = append(m.devs, dosDevice{name: name, drive: drive})
}

// replacePrefix replaces the first n bytes of the path with the prefix. The
// result is served from the direct-mapped cache when the path was converted
// before. The device mappings never change, so the entries don't go stale.
func (m *DevMapper) replacePrefix(path string, n int, prefix string) string {
	slot := &m.conv[maphash.String(m.seed, path)&(convCacheSize-1)]
	m.mu.Lock()
	if slot.dev == path {
		dos := slot.dos
		m.mu.Unlock()
		return dos
	}
	m.mu.Unlock()

	dos := prefix + path[n:]
	// the path may alias a buffer the caller reuses
	dev := strings.Clone(path)
	m.mu.Lock()
	slot.dev, slot.dos = dev, dos
	m.mu.Unlock()
	return dos
}
