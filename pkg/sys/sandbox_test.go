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
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const sandboxTestMemory = 256 << 20

// TestMain also is the program that runs in the sandbox. It gets the name of
// what it should do and the arguments for it.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 {
		if run, ok := sandboxPrograms[os.Args[1]]; ok {
			run(os.Args[2:])
			os.Exit(0)
		}
	}
	os.Exit(m.Run())
}

var sandboxPrograms = map[string]func(args []string){
	"sandbox-echo":     func([]string) { _, _ = io.Copy(os.Stdout, os.Stdin) },
	"sandbox-escape":   func(args []string) { _ = json.NewEncoder(os.Stdout).Encode(tryEscape(args)) },
	"sandbox-allocate": func([]string) { allocateMemory() },
	"sandbox-spin":     func([]string) { spinForever() },
	"sandbox-read":     func([]string) { readSharedHandles() },
}

// tryEscape does what somebody who took over the process would do. It returns
// the error of each attempt, and an empty one for those that worked.
func tryEscape(args []string) map[string]string {
	parent, _ := strconv.Atoi(args[0])
	thread, _ := strconv.Atoi(args[1])
	secret, dir, exe, addr := args[2], args[3], args[4], args[5]
	// The libraries for sockets are found through the environment.
	_ = os.Setenv("SystemRoot", `C:\Windows`)

	attempts := map[string]func() error{
		"control": func() error { return nil },
		"read a file of the user": func() error {
			_, err := os.ReadFile(secret)
			return err
		},
		"create a file": func() error {
			return os.WriteFile(filepath.Join(dir, "escaped"), nil, 0o600)
		},
		"create a file in the public folder": func() error {
			return os.WriteFile(`C:\Users\Public\fibratus-sandbox-escaped`, nil, 0o600)
		},
		"read the registry of the user": func() error {
			_, err := registry.OpenKey(registry.CURRENT_USER, "Software", registry.READ)
			return err
		},
		"write to the registry": func() error {
			_, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
			return err
		},
		"start a program": func() error {
			return startProgram(`C:\Windows\System32\whoami.exe`)
		},
		"start itself": func() error {
			return startProgram(exe)
		},
		"query the sensor": func() error {
			_, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(parent))
			return err
		},
		"end the sensor": func() error {
			_, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, uint32(parent))
			return err
		},
		"open a thread of the sensor": func() error {
			_, err := windows.OpenThread(windows.THREAD_SET_CONTEXT, false, uint32(thread))
			return err
		},
		"generate code": func() error {
			_, err := windows.VirtualAlloc(0, 4096, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_EXECUTE_READWRITE)
			return err
		},
		"enable a privilege": func() error {
			var token windows.Token
			err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &token)
			if err != nil {
				return err
			}
			return enablePrivilege(token, SeDebugPrivilege)
		},
		"connect to a server": func() error {
			_, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
			return err
		},
		"connect to a service": func() error {
			_, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
			return err
		},
	}

	results := make(map[string]string, len(attempts))
	for name, attempt := range attempts {
		results[name] = ""
		if err := attempt(); err != nil {
			results[name] = err.Error()
		}
	}
	return results
}

// enablePrivilege fails if the token doesn't have the privilege.
func enablePrivilege(token windows.Token, name string) error {
	var tp windows.Tokenprivileges
	tp.PrivilegeCount = 1
	tp.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &tp.Privileges[0].Luid)
	if err != nil {
		return err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := windows.AdjustTokenPrivileges(token, false, &tp, 0, nil, nil); err != nil {
		return err
	}
	// The call also succeeds if it changed nothing, so look at the outcome.
	var n uint32
	_ = windows.GetTokenInformation(token, windows.TokenPrivileges, nil, 0, &n)
	buf := make([]byte, n)
	if err := windows.GetTokenInformation(token, windows.TokenPrivileges, &buf[0], n, &n); err != nil {
		return err
	}
	held := (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0]))
	for _, p := range held.AllPrivileges() {
		if p.Luid == tp.Privileges[0].Luid && p.Attributes&windows.SE_PRIVILEGE_ENABLED != 0 {
			return nil
		}
	}
	return ErrorNotAllAsigned
}

// startProgram starts the program without the devices and pipes that os/exec
// would open for it.
func startProgram(path string) error {
	var info windows.ProcessInformation
	startup := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{}))}
	return windows.CreateProcess(windows.StringToUTF16Ptr(path), nil, nil, nil, false, windows.DETACHED_PROCESS, nil, nil, &startup, &info)
}

// allocateMemory prints how many bytes it could commit. It avoids the Go heap,
// since the runtime can hang instead of ending if there is no memory left.
func allocateMemory() {
	const size = 4 << 20
	var total int
	for {
		if _, err := windows.VirtualAlloc(0, size, windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_READWRITE); err != nil {
			break
		}
		total += size
	}
	fmt.Println(total)
}

func spinForever() {
	for range runtime.NumCPU() {
		go func() {
			for { //nolint:revive
			}
		}()
	}
	select {}
}

// readSharedHandles gets a process handle, an address and a file handle in a
// line. It answers with what it read through them.
func readSharedHandles() {
	var process, file uintptr
	var addr uintptr
	if _, err := fmt.Scanln(&process, &addr, &file); err != nil {
		fmt.Println(err)
		return
	}
	memory := make([]byte, len(sharedText))
	if err := windows.ReadProcessMemory(windows.Handle(process), addr, &memory[0], uintptr(len(memory)), nil); err != nil {
		fmt.Println(err)
		return
	}
	if err := windows.TerminateProcess(windows.Handle(process), 1); err == nil {
		fmt.Println("the handle has too many rights")
		return
	}
	content, err := io.ReadAll(os.NewFile(file, "file"))
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Printf("%s %s\n", memory, content)
}

const sharedText = "read from the sensor"

type sandboxed struct {
	*SandboxedProcess
	stdin  *os.File
	stdout *os.File
}

func startSandboxed(t *testing.T, cpu uint32, args ...string) *sandboxed {
	t.Helper()
	if raceEnabled() {
		t.Skip("the race detector generates code, which the sandbox prohibits")
	}
	exe, err := os.Executable()
	require.NoError(t, err)

	childIn, stdin, err := os.Pipe()
	require.NoError(t, err)
	defer childIn.Close()
	stdout, childOut, err := os.Pipe()
	require.NoError(t, err)
	defer childOut.Close()

	proc, err := StartSandboxed(exe, SandboxOptions{
		Args:        args,
		Stdin:       windows.Handle(childIn.Fd()),
		Stdout:      windows.Handle(childOut.Fd()),
		Stderr:      windows.Handle(childOut.Fd()),
		MemoryLimit: sandboxTestMemory,
		CPULimit:    cpu,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = proc.Close()
		_ = stdin.Close()
		_ = stdout.Close()
	})
	return &sandboxed{SandboxedProcess: proc, stdin: stdin, stdout: stdout}
}

func raceEnabled() bool {
	info, ok := debug.ReadBuildInfo()
	return ok && slices.Contains(info.Settings, debug.BuildSetting{Key: "-race", Value: "true"})
}

func TestSandboxInheritsStandardHandles(t *testing.T) {
	proc := startSandboxed(t, 100, "sandbox-echo")

	_, err := proc.stdin.WriteString("hello")
	require.NoError(t, err)
	require.NoError(t, proc.stdin.Close())

	output, err := io.ReadAll(proc.stdout)
	require.NoError(t, err)
	assert.Equal(t, "hello", string(output))

	code, err := proc.Wait()
	require.NoError(t, err)
	assert.Zero(t, code)
}

func TestSandboxEscape(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	require.NoError(t, os.WriteFile(secret, []byte("secret"), 0o600))
	exe, err := os.Executable()
	require.NoError(t, err)
	server, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer server.Close()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	proc := startSandboxed(t, 100, "sandbox-escape", strconv.Itoa(os.Getpid()), strconv.Itoa(int(windows.GetCurrentThreadId())), secret, dir, exe, server.Addr().String())
	output, err := io.ReadAll(proc.stdout)
	require.NoError(t, err)

	var results map[string]string
	require.NoError(t, json.Unmarshal(output, &results), string(output))
	require.Contains(t, results, "control")
	assert.Empty(t, results["control"])
	delete(results, "control")
	for attempt, failure := range results {
		t.Logf("%s: %s", attempt, failure)
		assert.NotEmpty(t, failure, "the sandbox let the process %s", attempt)
	}
}

func TestSandboxLimitsMemory(t *testing.T) {
	proc := startSandboxed(t, 100, "sandbox-allocate")

	var allocated int
	_, err := fmt.Fscan(proc.stdout, &allocated)
	require.NoError(t, err)
	assert.Greater(t, allocated, sandboxTestMemory/2)
	assert.Less(t, allocated, sandboxTestMemory)
}

func TestSandboxLimitsCPU(t *testing.T) {
	const limit = 5
	proc := startSandboxed(t, limit, "sandbox-spin")

	started := time.Now()
	time.Sleep(2 * time.Second)
	var creation, exit, kernel, user windows.Filetime
	require.NoError(t, windows.GetProcessTimes(proc.Handle, &creation, &exit, &kernel, &user))
	elapsed := time.Since(started)

	// FILETIME counts in 100 ns. A duration is no point in time, so
	// Nanoseconds can't be used.
	ticks := func(ft windows.Filetime) int64 { return int64(ft.HighDateTime)<<32 | int64(ft.LowDateTime) }
	used := time.Duration(ticks(kernel)+ticks(user)) * 100
	share := 100 * used.Seconds() / elapsed.Seconds() / float64(runtime.NumCPU())
	t.Logf("used %.1f%% of the CPU time", share)
	assert.Positive(t, share)
	assert.Less(t, share, 2.0*limit)
}

func TestSandboxShare(t *testing.T) {
	proc := startSandboxed(t, 100, "sandbox-read")

	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, []byte("and from a file"), 0o600))
	file, err := os.Open(path)
	require.NoError(t, err)
	defer file.Close()
	self, err := windows.OpenProcess(windows.PROCESS_ALL_ACCESS, false, uint32(os.Getpid()))
	require.NoError(t, err)
	defer windows.CloseHandle(self)

	process, err := proc.Share(self, windows.PROCESS_VM_READ|windows.PROCESS_QUERY_LIMITED_INFORMATION)
	require.NoError(t, err)
	handle, err := proc.Share(windows.Handle(file.Fd()), windows.GENERIC_READ)
	require.NoError(t, err)

	text := []byte(sharedText)
	_, err = fmt.Fprintln(proc.stdin, uintptr(process), uintptr(unsafe.Pointer(&text[0])), uintptr(handle))
	require.NoError(t, err)
	output, err := io.ReadAll(proc.stdout)
	require.NoError(t, err)
	runtime.KeepAlive(text)
	assert.Equal(t, "read from the sensor and from a file\n", string(output))
}

func TestSandboxEnds(t *testing.T) {
	var tests = []struct {
		name string
		end  func(p *SandboxedProcess) error
	}{
		{"when it is killed", (*SandboxedProcess).Kill},
		{"with the last handle to its job", func(p *SandboxedProcess) error {
			err := windows.CloseHandle(p.job)
			p.job = 0
			return err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			proc := startSandboxed(t, 100, "sandbox-echo")
			require.True(t, IsProcessRunning(proc.Handle))
			require.NoError(t, tt.end(proc.SandboxedProcess))
			event, err := windows.WaitForSingleObject(proc.Handle, 5000)
			require.NoError(t, err)
			assert.EqualValues(t, windows.WAIT_OBJECT_0, event)
		})
	}
}

func TestSandboxToken(t *testing.T) {
	proc := startSandboxed(t, 100, "sandbox-echo")
	var token windows.Token
	require.NoError(t, windows.OpenProcessToken(proc.Handle, windows.TOKEN_QUERY, &token))
	defer token.Close()

	groups, err := token.GetTokenGroups()
	require.NoError(t, err)
	var enabled []string
	for _, group := range groups.AllGroups() {
		if group.Attributes&(windows.SE_GROUP_ENABLED|windows.SE_GROUP_INTEGRITY) != 0 {
			enabled = append(enabled, group.Sid.String())
		}
	}
	// Everyone, Users and the untrusted integrity.
	assert.ElementsMatch(t, []string{"S-1-1-0", "S-1-5-32-545", "S-1-16-0"}, enabled)
}

func TestSandboxProcessIsOnlyForSystem(t *testing.T) {
	proc := startSandboxed(t, 100, "sandbox-echo")

	security, err := windows.GetSecurityInfo(proc.Handle, windows.SE_KERNEL_OBJECT, windows.DACL_SECURITY_INFORMATION)
	require.NoError(t, err)
	assert.Equal(t, "D:P(A;;0x1fffff;;;SY)", security.String())
}

func TestStartSandboxedFails(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)
	null, err := os.Open(os.DevNull)
	require.NoError(t, err)
	defer null.Close()
	handle := windows.Handle(null.Fd())

	var tests = []struct {
		name string
		path string
		opts SandboxOptions
		err  string
	}{
		{"missing program", exe + ".missing", SandboxOptions{Stdin: handle, Stdout: handle, Stderr: handle, MemoryLimit: sandboxTestMemory, CPULimit: 10}, "CreateProcessAsUser"},
		{"missing handle", exe, SandboxOptions{Stdin: handle, Stdout: handle, MemoryLimit: sandboxTestMemory, CPULimit: 10}, "DuplicateHandle"},
		{"CPU limit above 100", exe, SandboxOptions{Stdin: handle, Stdout: handle, Stderr: handle, MemoryLimit: sandboxTestMemory, CPULimit: 101}, "CPU time to 101%"},
		{"no CPU", exe, SandboxOptions{Stdin: handle, Stdout: handle, Stderr: handle, MemoryLimit: sandboxTestMemory}, "CPU time to 0%"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := StartSandboxed(tt.path, tt.opts)
			require.ErrorContains(t, err, tt.err)
		})
	}
}
