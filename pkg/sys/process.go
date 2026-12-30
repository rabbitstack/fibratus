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
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const (
	// InvalidProcessID represents the value of an invalid process identifier
	InvalidProcessID uint32 = 0xffffffff
)

// ModuleHandleFromAddress is the flag of the GetModuleHandleEx
// function parameter that indicates the module handle is obtained
// from the address
const ModuleHandleFromAddress = 0x00000004

// ProcessProtectionInformation is the information class that returns a
// value indicating the type of protected process and the protected process
// signer.
const ProcessProtectionInformation = 61

// PsProtection describes the process protection attributes.
type PsProtection struct {
	// S is the C union field describing protection attributes.
	//	union {
	//		struct {
	//			PS_PROTECTED_TYPE Type : 3;
	//			BOOLEAN Audit : 1;
	//			PS_PROTECTED_SIGNER Signer : 4;
	//	 } s;
	// }
	S     byte
	Level byte
}

// IsProtected determines if the process has the protected flag.
// The protected mask is stored in the bit field comprising the
// bits 1 to 3.
func (pp PsProtection) IsProtected() bool {
	return int((pp.S>>1)&((1<<3)-1)) != 0
}

// QueryInformationProcess consults the specified process information class and returns
// a pointer to the structure containing process information.
func QueryInformationProcess[C any](proc windows.Handle, class int32) (*C, error) {
	var c C
	var s uint32
	n := make([]byte, unsafe.Sizeof(c))
	err := windows.NtQueryInformationProcess(proc, class, unsafe.Pointer(&n[0]), uint32(len(n)), &s)
	if err != nil {
		if err == windows.STATUS_INFO_LENGTH_MISMATCH || err == windows.STATUS_BUFFER_TOO_SMALL || err == windows.STATUS_BUFFER_OVERFLOW {
			n = make([]byte, s)
			err := windows.NtQueryInformationProcess(proc, class, unsafe.Pointer(&n[0]), uint32(len(n)), &s)
			if err != nil {
				return nil, err
			}
			return (*C)(unsafe.Pointer(&n[0])), nil
		}
		return nil, err
	}
	return (*C)(unsafe.Pointer(&n[0])), nil
}

// ReadProcessMemory reads from the process virtual address space starting at specified address.
func ReadProcessMemory[S any](proc windows.Handle, addr uintptr) (*S, error) {
	var s S
	b := make([]byte, unsafe.Sizeof(s))
	err := windows.ReadProcessMemory(proc, addr, &b[0], uintptr(len(b)), nil)
	if err != nil {
		return nil, err
	}
	return (*S)(unsafe.Pointer(&b[0])), nil
}

// startTimeTolerance is the tolerance when comparing the expected start time
// with the one of the live process. The start time from an event is less exact.
const startTimeTolerance = 2 * time.Second

// ErrProcessReplaced signals that the process identifier now belongs to a
// different process.
var ErrProcessReplaced = errors.New("pid was reused by another process")

// OpenProcess opens the process that started at the given time. The access has
// to contain PROCESS_QUERY_LIMITED_INFORMATION. The zero start time isn't checked.
func OpenProcess(pid uint32, access uint32, startTime time.Time) (windows.Handle, error) {
	proc, err := windows.OpenProcess(access, false, pid)
	if err != nil || startTime.IsZero() {
		return proc, err
	}
	var creation, exit, kernel, user windows.Filetime
	err = windows.GetProcessTimes(proc, &creation, &exit, &kernel, &user)
	if err == nil && time.Unix(0, creation.Nanoseconds()).Sub(startTime).Abs() > startTimeTolerance {
		err = ErrProcessReplaced
	}
	if err != nil {
		_ = windows.CloseHandle(proc)
		return 0, err
	}
	return proc, nil
}

// IsProcessRunning determines whether the process is in a running state.
func IsProcessRunning(proc windows.Handle) bool {
	wait, err := windows.WaitForSingleObject(proc, 0)
	return err == nil && wait == uint32(windows.WAIT_TIMEOUT)
}

// IsProcessPackaged determines if the process is packaged by trying
// to resolve the package identifier.
func IsProcessPackaged(proc windows.Handle) (bool, error) {
	var n uint32
	err := GetPackageID(proc, &n, 0)
	if err == windows.ERROR_INSUFFICIENT_BUFFER {
		b := make([]byte, n)
		err = GetPackageID(proc, &n, uintptr(unsafe.Pointer(&b[0])))
	}
	return err == nil, err
}

// IsWindowsService reports whether the process is currently executing
// as a Windows service.
func IsWindowsService() bool {
	isSvc, err := svc.IsWindowsService()
	return isSvc && err == nil
}

// ProcessModule describes the process loaded module.
type ProcessModule struct {
	windows.ModuleInfo
	Name string
}

// maxProcessModules and maxModuleName limit what is read from
// the module list, since the process can tamper with it.
const (
	maxProcessModules = 4096
	maxModuleName     = 1024
)

// loaderEntry is the leading part of LDR_DATA_TABLE_ENTRY. The pointers
// belong to another process, so they must stay hidden from the GC.
type loaderEntry struct {
	_          [2]uintptr // InLoadOrderLinks
	next, _    uintptr    // InMemoryOrderLinks
	_          [2]uintptr // InInitializationOrderLinks
	base       uintptr
	entryPoint uintptr
	size       uint32
	name       struct {
		len, _ uint16 // in bytes
		buf    uintptr
	}
}

// EnumProcessModules returns all loaded modules in the process address space.
func EnumProcessModules(pid uint32) []ProcessModule {
	proc, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return nil
	}
	defer windows.Close(proc)

	info, err := QueryInformationProcess[windows.PROCESS_BASIC_INFORMATION](proc, windows.ProcessBasicInformation)
	if err != nil {
		return nil
	}
	peb := uintptr(unsafe.Pointer(info.PebBaseAddress))
	ldr, err := ReadProcessMemory[uintptr](proc, peb+unsafe.Offsetof(windows.PEB{}.Ldr))
	if err != nil {
		return nil
	}
	return readModules(proc, *ldr+unsafe.Offsetof(windows.PEB_LDR_DATA{}.InMemoryOrderModuleList))
}

// readModules walks the circular list of the loaded modules once. PSAPI walks
// it for each queried module, which takes 66ms if the process has 350 of them.
func readModules(proc windows.Handle, head uintptr) []ProcessModule {
	first, err := ReadProcessMemory[uintptr](proc, head)
	if err != nil {
		return nil
	}

	modules := make([]ProcessModule, 0, 64)
	name := make([]uint16, maxModuleName)
	entry := new(loaderEntry)

	next := *first
	for i := 0; next != head && i < maxProcessModules; i++ {
		addr := next - unsafe.Offsetof(entry.next)
		if err := windows.ReadProcessMemory(proc, addr, (*byte)(unsafe.Pointer(entry)), unsafe.Sizeof(*entry), nil); err != nil {
			break
		}
		next = entry.next
		if entry.base == 0 {
			continue
		}
		module := ProcessModule{ModuleInfo: windows.ModuleInfo{
			BaseOfDll:   entry.base,
			SizeOfImage: entry.size,
			EntryPoint:  entry.entryPoint,
		}}
		n := min(entry.name.len/2, maxModuleName)
		if err := windows.ReadProcessMemory(proc, entry.name.buf, (*byte)(unsafe.Pointer(&name[0])), uintptr(n)*2, nil); err == nil {
			module.Name = windows.UTF16ToString(name[:n])
		}
		modules = append(modules, module)
	}

	return modules
}

// GetProcessTokenInformation returns the specified process token information.
func GetProcessTokenInformation[C any](token windows.Token, class uint32) (*C, error) {
	var n uint32
	// get the buffer size to accommodate the desired token class structure
	if err := windows.GetTokenInformation(token, class, nil, 0, &n); err != nil {
		if err != windows.ERROR_INSUFFICIENT_BUFFER {
			return nil, err
		}
	}

	// allocate the buffer and obtain token information
	b := make([]byte, n)
	err := windows.GetTokenInformation(token, class, &b[0], n, &n)
	if err != nil {
		return nil, err
	}

	return (*C)(unsafe.Pointer(&b[0])), nil
}
