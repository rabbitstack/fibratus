//go:build windows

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

package pe

import (
	"encoding/binary"
	"errors"
	"expvar"
	"fmt"
	"os"
	"slices"
	"time"
	"unsafe"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/rabbitstack/fibratus/pkg/sys"
	"golang.org/x/sys/windows"
)

// sharingViolations counts the attempts to parse the executable from the process
// memory, because some process opened the file exclusively.
var sharingViolations = expvar.NewInt("pe.sharing.violations")

// maxCachedImages bounds the number of images parsed from the process memory.
const maxCachedImages = 64

// images are the images parsed from the memory of the processes.
var images, _ = lru.New[imageKey, cachedImage](maxCachedImages)

type imageKey struct {
	pid  uint32
	path string
}

// cachedImage is the outcome of parsing the image.
type cachedImage struct {
	pe      *PE
	err     error
	expires time.Time
}

var errMalformedImage = errors.New("malformed image header")

// ParseProcess parses the executable the process was started from. Any process can
// open the file of a running program exclusively, and nobody else can read it then.
// The image is read from the memory of the process in that case. The process can
// alter its memory, so the file is always preferred. The PE is shared, see
// ParseFileCached.
func ParseProcess(pid uint32, path string, options ...Option) (*PE, error) {
	p, err := ParseFileCached(path, options...)
	if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		return p, err
	}
	p, imgErr := parseImageCached(pid, path, options)
	if imgErr != nil {
		return nil, errors.Join(err, imgErr)
	}
	return p, nil
}

// withoutFileData excludes what only the file has. The certificate isn't mapped, and
// the loader modifies the sections, so their hashes would differ.
func withoutFileData(o *opts) {
	o.parts &^= Security | SectionMD5
}

// parseImageCached keeps the outcome of parseImage for a while, so the process that
// locks its file can't make the sensor read the memory on every event.
func parseImageCached(pid uint32, path string, options []Option) (*PE, error) {
	parts := newOpts(append(slices.Clone(options), withoutFileData)).parts
	key := imageKey{pid: pid, path: path}
	now := time.Now()

	img, _ := images.Get(key)
	fresh := now.Before(img.expires)
	if fresh && img.err != nil {
		return nil, img.err
	}
	if img.pe != nil {
		if fresh && !img.pe.Lacks(parts) {
			return img.pe, nil
		}
		// keep the parts the other callers need
		parts |= img.pe.Parts()
	}

	sharingViolations.Add(1)
	img = cachedImage{expires: now.Add(retryPeriod)}
	img.pe, img.err = parseImage(pid, path, WithParts(parts))
	images.Add(key, img)

	return img.pe, img.err
}

// parseImage parses the executable image mapped in the process.
func parseImage(pid uint32, path string, options ...Option) (*PE, error) {
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(proc) //nolint:errcheck

	// the pid could be reused, or come from the capture of another machine
	if !isImageOf(proc, path) {
		return nil, fmt.Errorf("process %d wasn't started from %s", pid, path)
	}

	var info windows.PROCESS_BASIC_INFORMATION
	if err := windows.NtQueryInformationProcess(proc, windows.ProcessBasicInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), nil); err != nil {
		return nil, err
	}
	peb := uintptr(unsafe.Pointer(info.PebBaseAddress))
	base, err := sys.ReadProcessMemory[uintptr](proc, peb+unsafe.Offsetof(windows.PEB{}.ImageBaseAddress))
	if err != nil {
		return nil, err
	}

	bp := readBufs.Get().(*[]byte)
	defer readBufs.Put(bp)
	data, err := readImage(proc, *base, *bp)
	if err != nil {
		return nil, err
	}
	*bp = data[:0]

	return ParseBytes(data, append(slices.Clone(options), withoutFileData)...)
}

// isImageOf determines if the process was started from the file. The files are
// compared by their identifiers, which are available without reading the file.
func isImageOf(proc windows.Handle, path string) bool {
	var name [windows.MAX_LONG_PATH]uint16
	size := uint32(len(name))
	if err := windows.QueryFullProcessImageName(proc, 0, &name[0], &size); err != nil {
		return false
	}
	image, err := sys.StatFile(windows.UTF16ToString(name[:size]))
	if err != nil {
		return false
	}
	file, err := sys.StatFile(path)
	return err == nil && os.SameFile(image, file)
}

// readImage reads the image mapped at the base address, and lays it out as it is in
// the file. The parts that can't be read are left zeroed.
func readImage(proc windows.Handle, base uintptr, buf []byte) ([]byte, error) {
	var hdr [4096]byte
	if err := windows.ReadProcessMemory(proc, base, &hdr[0], uintptr(len(hdr)), nil); err != nil {
		return nil, err
	}
	secs, size, err := imageSections(hdr[:])
	if err != nil {
		return nil, err
	}

	if cap(buf) < size {
		buf = make([]byte, size)
	}
	buf = buf[:size]
	clear(buf)
	copy(buf, hdr[:])
	for _, sec := range secs {
		dst := buf[sec.offset : sec.offset+sec.size]
		_ = windows.ReadProcessMemory(proc, base+uintptr(sec.rva), &dst[0], uintptr(len(dst)), nil)
	}
	return buf, nil
}

// imageSection is the content of the section shared by the image and the file.
type imageSection struct {
	rva, offset, size uint32
}

// imageSections returns the sections described by the image header, and the size
// of the file that holds them. The header is controlled by the process, so neither the
// size nor the amount of the data in all sections exceeds maxReadSize. The sections
// that don't fit are left out.
func imageSections(hdr []byte) ([]imageSection, int, error) {
	const (
		dosHeaderSize     = 64
		ntHeaderSize      = 24
		sectionHeaderSize = 40
	)
	if len(hdr) < dosHeaderSize || hdr[0] != 'M' || hdr[1] != 'Z' {
		return nil, 0, errMalformedImage
	}
	nt := uint64(binary.LittleEndian.Uint32(hdr[60:]))
	if nt+ntHeaderSize > uint64(len(hdr)) || string(hdr[nt:nt+4]) != "PE\x00\x00" {
		return nil, 0, errMalformedImage
	}
	count := uint64(binary.LittleEndian.Uint16(hdr[nt+6:]))
	table := nt + ntHeaderSize + uint64(binary.LittleEndian.Uint16(hdr[nt+20:]))
	if table+count*sectionHeaderSize > uint64(len(hdr)) {
		return nil, 0, errMalformedImage
	}

	secs := make([]imageSection, 0, count)
	size, total := uint64(len(hdr)), uint64(0)
	for i := range count {
		h := hdr[table+i*sectionHeaderSize:]
		sec := imageSection{
			rva:    binary.LittleEndian.Uint32(h[12:]),
			offset: binary.LittleEndian.Uint32(h[20:]),
			size:   binary.LittleEndian.Uint32(h[16:]),
		}
		if virtualSize := binary.LittleEndian.Uint32(h[8:]); virtualSize != 0 {
			sec.size = min(sec.size, virtualSize)
		}
		end := uint64(sec.offset) + uint64(sec.size)
		if sec.size == 0 || end > maxReadSize || total+uint64(sec.size) > maxReadSize {
			continue
		}
		size, total = max(size, end), total+uint64(sec.size)
		secs = append(secs, sec)
	}
	return secs, int(size), nil
}
