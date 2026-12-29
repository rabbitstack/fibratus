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
	"path/filepath"
	"runtime"
	"sync/atomic"
	"time"
	"unsafe"

	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
)

var drives = []string{
	"A",
	"B",
	"C",
	"D",
	"E",
	"F",
	"G",
	"H",
	"I",
	"J",
	"K",
	"L",
	"M",
	"N",
	"O",
	"P",
	"Q",
	"R",
	"S",
	"T",
	"U",
	"V",
	"W",
	"X",
	"Y",
	"Z"}

const IoReparse uint32 = 0
const IoRemount uint32 = 1
const IoReparseGlobal uint32 = 2

const FileFsDeviceInformationClass = 4

// FileFsDeviceInformation provides file system device information about
// the type of device object associated with a file object.
type FileFsDeviceInformation struct {
	// Type designates the type of underlying device.
	Type uint32
	// Characteristics represents device characteristics.
	Characteristics uint32
}

// GetLogicalDrives returns available device drive letters in the system.
func GetLogicalDrives() []string {
	bitmask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil
	}
	devs := make([]string, 0)
	for _, drive := range drives {
		if bitmask&1 == 1 {
			devs = append(devs, drive+":")
		}
		bitmask >>= 1
	}
	return devs
}

// QueryDosDevice translates the DOS device name to hard disk drive letter.
func QueryDosDevice(drive string) (string, error) {
	dev := make([]uint16, windows.MAX_PATH)
	_, err := windows.QueryDosDevice(windows.StringToUTF16Ptr(drive), &dev[0], windows.MAX_PATH)
	if err != nil {
		return "", err
	}
	return windows.UTF16ToString(dev), nil
}

// PathIsDirectory determines if the provided path is a directory.
func PathIsDirectory(path string) bool {
	return pathIsDirectory(windows.StringToUTF16Ptr(path))
}

// GetMappedFile checks whether the specified address is within a memory-mapped file in the address
// space of the specified process. If so, the function returns the name of the memory-mapped file.
func GetMappedFile(process windows.Handle, addr uintptr) string {
	var size uint32 = windows.MAX_PATH
	n := make([]uint16, size)
	if GetMappedFileName(process, addr, &n[0], size) > 0 {
		return windows.UTF16ToString(n)
	}
	return ""
}

// FileStamp tells whether the file has changed. The file system moves the change
// time forward on every write and rename, even if the write time is set back.
type FileStamp struct {
	LastWriteTime int64
	ChangeTime    int64
}

// fileBasicInfo mirrors the FILE_BASIC_INFO structure.
type fileBasicInfo struct {
	CreationTime   int64
	LastAccessTime int64
	LastWriteTime  int64
	ChangeTime     int64
	FileAttributes uint32
}

// GetFileStamp returns the stamp of the file.
func GetFileStamp(path string) (FileStamp, error) {
	handle, err := openFile(path, windows.FILE_READ_ATTRIBUTES, windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if err != nil {
		return FileStamp{}, err
	}
	//nolint:errcheck
	defer windows.CloseHandle(handle)

	var info fileBasicInfo
	err = windows.GetFileInformationByHandleEx(
		handle,
		windows.FileBasicInfo,
		(*byte)(unsafe.Pointer(&info)),
		uint32(unsafe.Sizeof(info)),
	)
	if err != nil {
		return FileStamp{}, err
	}
	return FileStamp{LastWriteTime: info.LastWriteTime, ChangeTime: info.ChangeTime}, nil
}

const (
	// oplockTimeout is how long a program may hold back a file from the sensor.
	oplockTimeout = 500 * time.Millisecond
	// oplockBackoff is how long nobody waits for a file after a program exceeded the
	// timeout. A few held files per second could stall the sensor otherwise.
	oplockBackoff = 10 * time.Second
)

// ErrFileHeld signals that another program holds back the file with an oplock.
var ErrFileHeld = errors.New("file is held back by another program")

// oplockBackoffEnd is the time in Unix nanoseconds the backoff ends at.
var oplockBackoffEnd atomic.Int64

// OpenFile opens a file named by an event for reading. The file can belong to an
// attacker. Other ways to open it follow links to a share or a pipe, and wait for
// as long as a program holds it back with an oplock.
func OpenFile(path string) (*os.File, error) {
	handle, err := openFile(path, windows.GENERIC_READ, windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(handle), path), nil
}

// StatFile is os.Stat for the files that OpenFile is for.
func StatFile(path string) (os.FileInfo, error) {
	handle, err := openFile(path, windows.FILE_READ_ATTRIBUTES, windows.FILE_SYNCHRONOUS_IO_NONALERT)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(handle), path)
	defer f.Close()
	return f.Stat()
}

func openFile(path string, access, options uint32) (windows.Handle, error) {
	device, err := devicePath(path)
	if err != nil {
		return 0, err
	}
	name, err := windows.NewNTUnicodeString(device)
	if err != nil {
		return 0, err
	}
	attrs := windows.OBJECT_ATTRIBUTES{
		Length:     uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		ObjectName: name,
		Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	options |= windows.FILE_NON_DIRECTORY_FILE | windows.FILE_OPEN_NO_RECALL | windows.FILE_COMPLETE_IF_OPLOCKED

	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		var handle windows.Handle
		var iosb windows.IO_STATUS_BLOCK
		err := windows.NtCreateFile(
			&handle,
			access|windows.SYNCHRONIZE,
			&attrs,
			&iosb,
			nil,
			0,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			windows.FILE_OPEN,
			options,
			0,
			0,
		)
		if err == nil {
			return handle, nil
		}
		if err != windows.STATUS_OPLOCK_BREAK_IN_PROGRESS {
			var status windows.NTStatus
			if errors.As(err, &status) {
				return 0, status.Errno()
			}
			return 0, err
		}

		// The file is open, but reads would wait until the program lets go of it.
		// It has just been asked to, and most do that right away.
		_ = windows.CloseHandle(handle)
		now := time.Now()
		if now.UnixNano() < oplockBackoffEnd.Load() {
			return 0, ErrFileHeld
		}
		if now.Sub(start) > oplockTimeout {
			oplockBackoffEnd.Store(now.Add(oplockBackoff).UnixNano())
			log.Warnf("unable to open %s: %v", path, ErrFileHeld)
			return 0, ErrFileHeld
		}
	}
}

// devicePath puts the device in the place of the drive letter. No links are left in
// the paths of events then, so any that is found was placed there afterwards.
func devicePath(path string) (string, error) {
	if !filepath.IsAbs(path) {
		abs, err := filepath.Abs(path)
		if err != nil {
			return "", err
		}
		path = abs
	}
	path = filepath.Clean(path)
	drive := filepath.VolumeName(path)
	if len(drive) != 2 {
		return "", windows.ERROR_PATH_NOT_FOUND
	}
	device, err := QueryDosDevice(drive)
	if err != nil {
		return "", err
	}
	return device + path[2:], nil
}

// WaitTimeout indicates the time-out interval
// elapsed, and the object's state is nonsignaled.
const WaitTimeout = 0x00000102

// ErrSkipped signals the file is offline or a cloud placeholder and was not read.
var ErrFileSkipped = errors.New("file is offline or a cloud placeholder")

// ErrTimeout signals that the timeout elapsed while trying to read the file.
var ErrFileTimeout = errors.New("timeout reading file")

// newOverlapped returns an OVERLAPPED that is guaranteed to live on the heap.
// The kernel keeps its address after ReadFile returns ERROR_IO_PENDING, so it
// must never sit on a goroutine stack, which the runtime can move or free.
//
//go:noinline
func newOverlapped(ev windows.Handle, off uint64) *windows.Overlapped {
	ov := new(windows.Overlapped)
	ov.HEvent = ev
	ov.Offset = uint32(off)
	ov.OffsetHigh = uint32(off >> 32)
	return ov
}

// ReadFile reads the file asynchronously with the specified number
// of bytes to read and the timeout after which the I/O operation
// is cancelled.
func ReadFile(path string, size int, timeout time.Duration) ([]byte, error) {
	return ReadFileWithPredicate(path, nil, size, 0, timeout, nil)
}

// ReadFileWithPredicate opens the file once and reads its first probeSize bytes. If
// accept predicate is non-nil and returns an error, the read stops there and that
// error is returned. Otherwise the rest of the file is read, up to size bytes in total.
// The file is read into dst if it has the capacity, otherwise into a new buffer that
// is never larger than the file.
func ReadFileWithPredicate(path string, dst []byte, size, probeSize int, timeout time.Duration, accept func(head []byte) error) ([]byte, error) {
	// open file asynchronously
	handle, err := openFile(path, windows.GENERIC_READ, 0)
	if err != nil {
		return nil, err
	}
	//nolint:errcheck
	defer windows.CloseHandle(handle)

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return nil, err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_OFFLINE|windows.FILE_ATTRIBUTE_RECALL_ON_OPEN|windows.FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0 {
		return nil, ErrFileSkipped
	}
	fsize := int64(info.FileSizeHigh)<<32 | int64(info.FileSizeLow)
	total := size
	if fsize < int64(total) {
		total = int(fsize)
	}
	if total == 0 {
		return []byte{}, nil
	}

	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, err
	}
	//nolint:errcheck
	defer windows.CloseHandle(ev)

	first := total
	if accept != nil && probeSize > 0 && probeSize < first {
		first = probeSize
	}

	buf := dst[:0]
	if cap(buf) < first {
		buf = make([]byte, 0, first)
	}
	n, err := readFileAt(handle, ev, buf[:first], 0, timeout)
	if err != nil {
		return nil, err
	}

	head := buf[:n]
	if accept != nil {
		if err := accept(head); err != nil {
			return nil, err
		}
	}
	if total <= first || n < first {
		return head, nil
	}

	// grow only after the head is accepted, so rejected files cost the probe
	if cap(buf) < total {
		buf = make([]byte, total)
		copy(buf, head)
	}
	buf = buf[:total]
	m, err := readFileAt(handle, ev, buf[n:], uint64(n), timeout)
	if err != nil {
		return nil, err
	}
	return buf[:n+m], nil
}

// readFileAt performs one overlapped read. It never returns while the kernel can
// still write into buf.
func readFileAt(h, ev windows.Handle, buf []byte, off uint64, timeout time.Duration) (int, error) {
	ov := newOverlapped(ev, off)
	// the kernel may touch both until the I/O completes
	defer runtime.KeepAlive(ov)
	defer runtime.KeepAlive(buf)

	_ = windows.ResetEvent(ev)

	var n uint32
	err := windows.ReadFile(h, buf, &n, ov)
	switch err {
	case nil:
		return int(n), nil
	case windows.ERROR_HANDLE_EOF:
		return 0, nil
	case windows.ERROR_IO_PENDING:
	default:
		return 0, err
	}

	wait, werr := windows.WaitForSingleObject(ev, uint32(timeout.Milliseconds()))
	if wait != windows.WAIT_OBJECT_0 {
		_ = windows.CancelIoEx(h, ov)
		// block until the kernel is done with buf
		_ = windows.GetOverlappedResult(h, ov, &n, true)
		runtime.KeepAlive(buf)
		if wait == WaitTimeout {
			return 0, ErrFileTimeout
		}
		if werr == nil {
			werr = fmt.Errorf("wait for overlapped read failed: %#x", wait)
		}
		return 0, werr
	}
	if err := windows.GetOverlappedResult(h, ov, &n, false); err != nil {
		if err == windows.ERROR_HANDLE_EOF {
			return 0, nil
		}
		return 0, err
	}
	return int(n), nil
}
