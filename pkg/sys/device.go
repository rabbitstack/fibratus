//go:build windows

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

package sys

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// devSize specifies the initial size used to allocate the drivers info buffer
const devSize uint32 = 1024 * 256

const (
	// DeviceDirectory is the object manager directory that holds named device objects.
	DeviceDirectory = `\Device`

	directoryQuery    = 0x0001
	directoryTraverse = 0x0002

	// dirInfoSize is the size of the buffer that receives directory entries.
	dirInfoSize = 64 * 1024
	// maxDirDepth bounds the recursion into object manager subdirectories.
	maxDirDepth = 8
	// maxDeviceObjects bounds the number of enumerated device objects.
	maxDeviceObjects = 1 << 16
)

// ObjectDirectoryInformation mirrors the OBJECT_DIRECTORY_INFORMATION struct.
type ObjectDirectoryInformation struct {
	Name     windows.NTUnicodeString
	TypeName windows.NTUnicodeString
}

// DeviceObject describes a named device object in the object manager namespace.
type DeviceObject struct {
	// Path is the fully qualified object name, e.g. \Device\HarddiskVolume1.
	Path string
	// Tail is the UTF-16 name of the object inside its directory.
	Tail []uint16
}

// EnumDeviceObjects walks the \Device object directory and its subdirectories and
// returns all named device objects. The walk is bounded in depth and in the number
// of returned objects.
func EnumDeviceObjects() ([]DeviceObject, error) {
	w := objectManagerDirectoryWalker{buf: make([]byte, dirInfoSize), devs: make([]DeviceObject, 0, 512)}
	err := w.walk(0, DeviceDirectory, DeviceDirectory, 0)
	return w.devs, err
}

// objectManagerDirectoryWalker holds the state of the object directory walk. The buffer
// is shared by all directories, as entries are copied out before descending into subdirectories.
type objectManagerDirectoryWalker struct {
	buf  []byte
	devs []DeviceObject
}

func (w *objectManagerDirectoryWalker) walk(root windows.Handle, name, path string, depth int) error {
	dir, err := openObjectDirectory(root, name)
	if err != nil {
		return fmt.Errorf("unable to open %s object directory: %w", path, err)
	}
	defer func() { _ = windows.CloseHandle(dir) }()

	var subdirs []string
	var ctx uint32
	restart := true
	for len(w.devs) < maxDeviceObjects {
		var n uint32
		err := NtQueryDirectoryObject(dir, &w.buf[0], uint32(len(w.buf)), false, restart, &ctx, &n)
		restart = false
		if errors.Is(err, windows.STATUS_NO_MORE_ENTRIES) {
			break
		}
		if err != nil && !errors.Is(err, windows.STATUS_MORE_ENTRIES) {
			return fmt.Errorf("unable to query %s object directory: %w", path, err)
		}
		for _, e := range w.entries() {
			tail := w.toUTF16(e.Name)
			if len(tail) == 0 {
				continue
			}
			switch windows.UTF16ToString(w.toUTF16(e.TypeName)) {
			case "Device":
				leaf := make([]uint16, len(tail))
				copy(leaf, tail)
				w.devs = append(w.devs, DeviceObject{Path: path + `\` + windows.UTF16ToString(leaf), Tail: leaf})
			case "Directory":
				subdirs = append(subdirs, windows.UTF16ToString(tail))
			}
		}
		if err == nil {
			// all remaining entries fit into the buffer
			break
		}
	}

	if depth+1 >= maxDirDepth {
		return nil
	}
	var errs []error
	for _, sub := range subdirs {
		// some subdirectories are only accessible to privileged accounts
		err := w.walk(dir, sub, path+`\`+sub, depth+1)
		if err != nil && !errors.Is(err, windows.STATUS_ACCESS_DENIED) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// entries returns the directory entries stored in the buffer. The array is terminated
// by an entry with empty name and type, and the strings are packed after the array.
func (w *objectManagerDirectoryWalker) entries() []ObjectDirectoryInformation {
	size := int(unsafe.Sizeof(ObjectDirectoryInformation{}))
	all := unsafe.Slice((*ObjectDirectoryInformation)(unsafe.Pointer(&w.buf[0])), len(w.buf)/size)
	for i, e := range all {
		if e.Name.Buffer == nil && e.TypeName.Buffer == nil {
			return all[:i]
		}
	}
	return nil
}

// toUTF16 returns the UTF-16 units of the string referenced by the directory entry.
// Strings that don't lie inside the buffer are rejected.
func (w *objectManagerDirectoryWalker) toUTF16(s windows.NTUnicodeString) []uint16 {
	if s.Buffer == nil || s.Length == 0 {
		return nil
	}
	start := uintptr(unsafe.Pointer(&w.buf[0]))
	off := uintptr(unsafe.Pointer(s.Buffer)) - start
	if uintptr(unsafe.Pointer(s.Buffer)) < start || off+uintptr(s.Length) > uintptr(len(w.buf)) {
		return nil
	}
	return unsafe.Slice((*uint16)(unsafe.Pointer(&w.buf[off])), s.Length/2)
}

// openObjectDirectory opens the object manager directory for querying. If the root
// directory handle is given, the name is relative to the root directory.
func openObjectDirectory(root windows.Handle, name string) (windows.Handle, error) {
	n, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return 0, err
	}
	attrs := &windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: root,
		ObjectName:    n,
		Attributes:    windows.OBJ_CASE_INSENSITIVE,
	}
	var dir windows.Handle
	if err := NtOpenDirectoryObject(&dir, directoryQuery|directoryTraverse, attrs); err != nil {
		return 0, err
	}
	return dir, nil
}

// Driver contains device driver metadata for each driver found in
// the system.
type Driver struct {
	Path string
	Base uintptr
	Size uint32
}

// RTL_PROCESS_MODULE_INFORMATION mirrors the C struct
type RTL_PROCESS_MODULE_INFORMATION struct {
	Section          uintptr
	MappedBase       uintptr
	ImageBase        uintptr
	ImageSize        uint32
	Flags            uint32
	LoadOrderIndex   uint16
	InitOrderIndex   uint16
	LoadCount        uint16
	OffsetToFileName uint16
	FullPathName     [256]byte
}

// RTL_PROCESS_MODULES is the header returned by NtQuerySystemInformation
type RTL_PROCESS_MODULES struct {
	NumberOfModules uint32
	Modules         [1]RTL_PROCESS_MODULE_INFORMATION // variable-length, treated as start of array
}

// String returns the driver string representation.
func (d Driver) String() string {
	return fmt.Sprintf("Path: %s, Base: %x", d.Path, d.Base)
}

// EnumDevices returns metadata about device drivers encountered in the
// system. If device driver enumeration fails, an empty slice with device
// information is returned.
func EnumDevices() []Driver {
	var length uint32
	buf := make([]byte, devSize) // 256 KB initial guess

	for {
		err := windows.NtQuerySystemInformation(windows.SystemModuleInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)), &length)
		if err == windows.STATUS_INFO_LENGTH_MISMATCH || err == windows.STATUS_BUFFER_TOO_SMALL || err == windows.STATUS_BUFFER_OVERFLOW {
			buf = make([]byte, length)
			continue
		}
		if err != nil {
			return nil
		}

		// parse the buffer with driver information
		header := (*RTL_PROCESS_MODULES)(unsafe.Pointer(&buf[0]))
		count := header.NumberOfModules

		offset := unsafe.Offsetof(header.Modules)
		size := unsafe.Sizeof(RTL_PROCESS_MODULE_INFORMATION{})

		devs := make([]Driver, 0, count)

		for i := range count {
			m := (*RTL_PROCESS_MODULE_INFORMATION)(unsafe.Pointer(&buf[offset+uintptr(i)*size]))
			path := windows.ByteSliceToString(m.FullPathName[:])
			// normalize driver path
			path = strings.Replace(path, "\\SystemRoot", os.Getenv("SYSTEMROOT"), 1)
			dev := Driver{
				Base: m.ImageBase,
				Size: m.ImageSize,
				Path: path,
			}
			devs = append(devs, dev)
		}

		return devs
	}
}
