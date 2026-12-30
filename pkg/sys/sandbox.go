//go:build windows

/*
 * Copyright 2021-present by Nedim Sabic Sabic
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
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Attributes of a new process that golang.org/x/sys/windows doesn't declare.
const (
	procThreadAttributeJobList            = 0x0002000d
	procThreadAttributeChildProcessPolicy = 0x0002000e

	processCreationChildProcessRestricted = 1
)

// sandboxMitigations is the PROCESS_CREATION_MITIGATION_POLICY of the sandbox.
const sandboxMitigations uint64 = 1<<24 | // strict handle checks
	1<<28 | // no window system calls
	1<<32 | // no extension points
	1<<36 | // no generated code
	1<<44 | // only libraries signed by Microsoft
	1<<48 | // no fonts from files
	1<<52 | // no libraries from remote devices
	1<<56 | // no libraries with a low integrity
	1<<60 // libraries of the system directory first

// disableMaxPrivilege is the CreateRestrictedToken flag that removes all
// privileges except SeChangeNotifyPrivilege.
const disableMaxPrivilege = 0x1

// Control flags of JOBOBJECT_CPU_RATE_CONTROL_INFORMATION.
const (
	jobObjectCPURateControlEnable  = 0x1
	jobObjectCPURateControlHardCap = 0x4
)

// sandboxContainer is the name the SID of the app container is derived from.
// The container has no profile, so nothing is stored on the host for it.
const sandboxContainer = "Fibratus.Sandbox"

// sandboxSecurity gives access to the sandboxed process to LocalSystem only.
// The caller doesn't depend on it, since it gets the handle from the creation.
const sandboxSecurity = "D:P(A;;GA;;;SY)"

// SandboxOptions determines what a sandboxed process gets and how much it
// may use.
type SandboxOptions struct {
	// Args are the arguments without the name of the program.
	Args []string
	// Stdin, Stdout and Stderr are the only handles the process inherits.
	Stdin, Stdout, Stderr windows.Handle
	// MemoryLimit is the maximum committed memory in bytes.
	MemoryLimit uint64
	// CPULimit is the maximum share of the CPU time of the host in percent.
	CPULimit uint32
}

// SandboxedProcess is a process for handling untrusted content. It can't act
// with the identity of its creator, has no privileges, can't start programs
// and ends with its creator.
type SandboxedProcess struct {
	// Handle has full access to the process.
	Handle windows.Handle
	// ID is the process identifier.
	ID  uint32
	job windows.Handle
}

// StartSandboxed starts the program in a sandbox. All limits are in place
// before the program runs its first instruction.
func StartSandboxed(path string, opts SandboxOptions) (*SandboxedProcess, error) {
	token, err := newSandboxToken()
	if err != nil {
		return nil, err
	}
	defer token.Close()

	job, err := newSandboxJob(opts.MemoryLimit, opts.CPULimit)
	if err != nil {
		return nil, err
	}
	proc, err := createSandboxed(path, token, job, opts)
	if err != nil {
		_ = windows.CloseHandle(job)
		return nil, err
	}
	return proc, nil
}

// Share gives the process a copy of the handle with the given access rights.
// The value is only valid inside of the process.
func (p *SandboxedProcess) Share(handle windows.Handle, access uint32) (windows.Handle, error) {
	var shared windows.Handle
	err := windows.DuplicateHandle(windows.CurrentProcess(), handle, p.Handle, &shared, access, false, 0)
	if err != nil {
		return 0, os.NewSyscallError("DuplicateHandle", err)
	}
	return shared, nil
}

// Wait blocks until the process ends and returns its exit code.
func (p *SandboxedProcess) Wait() (uint32, error) {
	if _, err := windows.WaitForSingleObject(p.Handle, windows.INFINITE); err != nil {
		return 0, os.NewSyscallError("WaitForSingleObject", err)
	}
	var code uint32
	if err := windows.GetExitCodeProcess(p.Handle, &code); err != nil {
		return 0, os.NewSyscallError("GetExitCodeProcess", err)
	}
	return code, nil
}

// Kill ends the process.
func (p *SandboxedProcess) Kill() error {
	return os.NewSyscallError("TerminateJobObject", windows.TerminateJobObject(p.job, 1))
}

// Close releases the handles, which also ends the process if it still runs.
func (p *SandboxedProcess) Close() error {
	err := windows.CloseHandle(p.job)
	if e := windows.CloseHandle(p.Handle); err == nil {
		err = e
	}
	return err
}

// newSandboxToken derives a token from the one of the current process that is
// of no use for reaching other objects. The groups that remain are needed to
// load the system libraries.
func newSandboxToken() (windows.Token, error) {
	var token windows.Token
	const access = windows.TOKEN_DUPLICATE | windows.TOKEN_ASSIGN_PRIMARY | windows.TOKEN_QUERY | windows.TOKEN_ADJUST_DEFAULT
	if err := windows.OpenProcessToken(windows.CurrentProcess(), access, &token); err != nil {
		return 0, os.NewSyscallError("OpenProcessToken", err)
	}
	defer token.Close()

	deny, err := deniedIdentities(token)
	if err != nil {
		return 0, err
	}

	var restricted windows.Token
	err = createRestrictedToken(token, disableMaxPrivilege, uint32(len(deny)), &deny[0], 0, nil, 0, nil, &restricted)
	if err != nil {
		return 0, os.NewSyscallError("CreateRestrictedToken", err)
	}

	defer restricted.Close()

	container, err := newContainerToken(restricted)
	if err != nil {
		return 0, err
	}
	// The app container has a low integrity, so this has to come last.
	if err := distrustToken(container); err != nil {
		container.Close()
		return 0, err
	}
	return container, nil
}

// newContainerToken moves the token into an app container without capabilities,
// which takes away the access to the network.
func newContainerToken(token windows.Token) (windows.Token, error) {
	name, err := windows.UTF16PtrFromString(sandboxContainer)
	if err != nil {
		return 0, err
	}
	var sid *windows.SID
	if err := deriveAppContainerSID(name, &sid); err != nil {
		return 0, os.NewSyscallError("DeriveAppContainerSidFromAppContainerName", err)
	}
	defer func() { _ = windows.FreeSid(sid) }()

	var container windows.Token
	attributes := windows.OBJECT_ATTRIBUTES{Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{}))}
	err = ntCreateLowBoxToken(&container, token, windows.TOKEN_ALL_ACCESS, &attributes, sid, 0, nil, 0, nil)
	if err != nil {
		return 0, os.NewSyscallError("NtCreateLowBoxToken", err)
	}
	return container, nil
}

// distrustToken lowers the integrity of the token as far as possible.
func distrustToken(token windows.Token) error {
	untrusted, err := windows.CreateWellKnownSid(windows.WinUntrustedLabelSid)
	if err != nil {
		return os.NewSyscallError("CreateWellKnownSid", err)
	}
	label := windows.Tokenmandatorylabel{Label: windows.SIDAndAttributes{Sid: untrusted, Attributes: windows.SE_GROUP_INTEGRITY}}
	err = windows.SetTokenInformation(token, windows.TokenIntegrityLevel, (*byte)(unsafe.Pointer(&label)), label.Size())
	return os.NewSyscallError("SetTokenInformation", err)
}

// deniedIdentities returns the user and all groups of the token except for
// Everyone and Users.
func deniedIdentities(token windows.Token) ([]windows.SIDAndAttributes, error) {
	user, err := token.GetTokenUser()
	if err != nil {
		return nil, os.NewSyscallError("GetTokenInformation", err)
	}
	groups, err := token.GetTokenGroups()
	if err != nil {
		return nil, os.NewSyscallError("GetTokenInformation", err)
	}

	deny := []windows.SIDAndAttributes{{Sid: user.User.Sid}}
	for _, group := range groups.AllGroups() {
		keep := group.Attributes&windows.SE_GROUP_INTEGRITY != 0 ||
			group.Sid.IsWellKnown(windows.WinWorldSid) ||
			group.Sid.IsWellKnown(windows.WinBuiltinUsersSid)
		if !keep {
			deny = append(deny, windows.SIDAndAttributes{Sid: group.Sid})
		}
	}
	return deny, nil
}

// newSandboxJob creates a job for one process, which ends with the last handle
// to the job. The caller is the only one who has such a handle.
func newSandboxJob(memory uint64, cpu uint32) (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, os.NewSyscallError("CreateJobObject", err)
	}

	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
		windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
		windows.JOB_OBJECT_LIMIT_JOB_MEMORY |
		windows.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
	limits.BasicLimitInformation.ActiveProcessLimit = 1
	limits.JobMemoryLimit = uintptr(memory)
	if err := setJobInformation(job, windows.JobObjectExtendedLimitInformation, &limits); err != nil {
		_ = windows.CloseHandle(job)
		return 0, fmt.Errorf("couldn't limit the memory to %d bytes: %w", memory, err)
	}

	// JOBOBJECT_CPU_RATE_CONTROL_INFORMATION counts in hundredths of a percent.
	rate := struct{ flags, rate uint32 }{jobObjectCPURateControlEnable | jobObjectCPURateControlHardCap, cpu * 100}
	if err := setJobInformation(job, windows.JobObjectCpuRateControlInformation, &rate); err != nil {
		_ = windows.CloseHandle(job)
		return 0, fmt.Errorf("couldn't limit the CPU time to %d%%: %w", cpu, err)
	}
	return job, nil
}

func setJobInformation[T any](job windows.Handle, class uint32, info *T) error {
	_, err := windows.SetInformationJobObject(job, class, uintptr(unsafe.Pointer(info)), uint32(unsafe.Sizeof(*info)))
	return os.NewSyscallError("SetInformationJobObject", err)
}

func createSandboxed(path string, token windows.Token, job windows.Handle, opts SandboxOptions) (*SandboxedProcess, error) {
	std, err := inheritableHandles(opts.Stdin, opts.Stdout, opts.Stderr)
	defer closeHandles(std)
	if err != nil {
		return nil, err
	}

	attributes, err := windows.NewProcThreadAttributeList(4)
	if err != nil {
		return nil, os.NewSyscallError("InitializeProcThreadAttributeList", err)
	}
	defer attributes.Delete()

	mitigations := sandboxMitigations
	childPolicy := uint32(processCreationChildProcessRestricted)
	for _, attr := range []struct {
		id    uintptr
		value unsafe.Pointer
		size  uintptr
	}{
		{windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&std[0]), uintptr(len(std)) * unsafe.Sizeof(std[0])},
		{windows.PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, unsafe.Pointer(&mitigations), unsafe.Sizeof(mitigations)},
		{procThreadAttributeJobList, unsafe.Pointer(&job), unsafe.Sizeof(job)},
		{procThreadAttributeChildProcessPolicy, unsafe.Pointer(&childPolicy), unsafe.Sizeof(childPolicy)},
	} {
		if err := attributes.Update(attr.id, attr.value, attr.size); err != nil {
			return nil, os.NewSyscallError("UpdateProcThreadAttribute", err)
		}
	}

	security, err := windows.SecurityDescriptorFromString(sandboxSecurity)
	if err != nil {
		return nil, os.NewSyscallError("ConvertStringSecurityDescriptorToSecurityDescriptor", err)
	}
	object := windows.SecurityAttributes{SecurityDescriptor: security}
	object.Length = uint32(unsafe.Sizeof(object))

	app, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	cmdline, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(append([]string{path}, opts.Args...)))
	if err != nil {
		return nil, err
	}
	dir, err := windows.UTF16PtrFromString(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	env := [2]uint16{} // empty, since the sensor can have secrets in its own

	startup := windows.StartupInfoEx{ProcThreadAttributeList: attributes.List()}
	startup.Cb = uint32(unsafe.Sizeof(startup))
	startup.Flags = windows.STARTF_USESTDHANDLES
	startup.StdInput, startup.StdOutput, startup.StdErr = std[0], std[1], std[2]

	// A console program needs a console host unless it is detached. The job
	// doesn't allow that second process.
	const flags = windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT | windows.DETACHED_PROCESS
	var info windows.ProcessInformation
	err = windows.CreateProcessAsUser(token, app, cmdline, &object, &object, true, flags, &env[0], dir, &startup.StartupInfo, &info)
	runtime.KeepAlive(attributes)
	if err != nil {
		return nil, os.NewSyscallError("CreateProcessAsUser", err)
	}
	_ = windows.CloseHandle(info.Thread)
	return &SandboxedProcess{Handle: info.Process, ID: info.ProcessId, job: job}, nil
}

// inheritableHandles copies the handles. The originals stay as they are, so
// another process that is started at the same time can't inherit them.
func inheritableHandles(handles ...windows.Handle) ([]windows.Handle, error) {
	self := windows.CurrentProcess()
	copies := make([]windows.Handle, 0, len(handles))
	for _, handle := range handles {
		var dup windows.Handle
		if err := windows.DuplicateHandle(self, handle, self, &dup, 0, true, windows.DUPLICATE_SAME_ACCESS); err != nil {
			return copies, os.NewSyscallError("DuplicateHandle", err)
		}
		copies = append(copies, dup)
	}
	return copies, nil
}

func closeHandles(handles []windows.Handle) {
	for _, handle := range handles {
		_ = windows.CloseHandle(handle)
	}
}
