//go:build linux

/*
 * Copyright 2026 by Mostafa Moradian
 * https://www.fibratus.io
 * All Rights Reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 *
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

package fields

import "github.com/rabbitstack/fibratus/pkg/event/params"

func init() {
	fields[EvtRetval] = FieldInfo{EvtRetval, "syscall return value", params.Int64, []string{"evt.retval < 0"}, nil, nil}
	fields[EvtSyscallID] = FieldInfo{EvtSyscallID, "raw architecture-specific syscall number", params.Uint32, []string{"evt.syscall_id = 59"}, nil, nil}
	fields[PsPid] = FieldInfo{PsPid, "process identifier", params.Uint64, []string{"ps.pid = 1024"}, nil, nil}
	fields[PsPpid] = FieldInfo{PsPpid, "parent process identifier", params.Uint64, []string{"ps.ppid = 45"}, nil, nil}
	fields[PsParentPid] = FieldInfo{PsParentPid, "parent process id", params.Uint64, []string{"ps.parent.pid = 4"}, nil, nil}
	fields[PsUUID] = FieldInfo{PsUUID, "unique process identifier", params.Uint64, []string{"ps.uuid > 6000054355"}, nil, nil}
	fields[PsParentUUID] = FieldInfo{PsParentUUID, "unique parent process identifier", params.Uint64, []string{"ps.parent.uuid > 6000054355"}, nil, nil}
	fields[PsUID] = FieldInfo{PsUID, "real user identifier of the process, or of the thread if it acts as another user", params.Uint32, []string{"ps.uid = 0"}, nil, nil}
	fields[PsEUID] = FieldInfo{PsEUID, "effective user identifier, which decides what the process or its acting thread may do", params.Uint32, []string{"ps.uid != 0 and ps.euid = 0"}, nil, nil}
	fields[PsSUID] = FieldInfo{PsSUID, "saved user identifier, which the process or its acting thread can return to", params.Uint32, []string{"ps.suid = 0"}, nil, nil}
	fields[PsGID] = FieldInfo{PsGID, "real group identifier of the process, or of the thread if it acts as another group", params.Uint32, []string{"ps.gid = 0"}, nil, nil}
	fields[PsEGID] = FieldInfo{PsEGID, "effective group identifier, which decides what the process or its acting thread may do", params.Uint32, []string{"ps.egid = 0"}, nil, nil}
	fields[PsSGID] = FieldInfo{PsSGID, "saved group identifier, which the process or its acting thread can return to", params.Uint32, []string{"ps.sgid = 0"}, nil, nil}
	fields[PsCapEffective] = FieldInfo{PsCapEffective, "effective capabilities of the process or its acting thread, which only count in its user namespace. It is empty if there are none", params.Slice, []string{"ps.uid != 0 and ps.cap.effective in ('CAP_SYS_ADMIN')"}, nil, nil}
	fields[PsPGID] = FieldInfo{PsPGID, "process group identifier. It is the process identifier of the group leader", params.Uint32, []string{"ps.pgid = 1024"}, nil, nil}
	fields[PsSessionID] = FieldInfo{PsSessionID, "session identifier. It is the process identifier of the session leader", params.Uint32, []string{"ps.sessionid = 1024"}, nil, nil}
	fields[PsTTY] = FieldInfo{PsTTY, "terminal that controls the session of the process. It is empty if there is none", params.String, []string{"ps.tty startswith 'pts/'"}, nil, nil}
	fields[PsLoginUID] = FieldInfo{PsLoginUID, "identifier of the user who logged in, no matter who the process has become since. It is negative if the process doesn't stem from a login", params.Int64, []string{"ps.loginuid >= 1000 and ps.uid = 0"}, nil, nil}
	fields[PsLoginShellID] = FieldInfo{PsLoginShellID, "process identifier of the oldest shell among the process and its ancestors. It is zero if there is none", params.Uint32, []string{"ps.loginshellid = 1024"}, nil, nil}
	fields[PsExeIno] = FieldInfo{PsExeIno, "inode number of the process executable. It is zero if the file is unknown", params.Uint64, []string{"ps.exe.ino = 131074"}, nil, nil}
	fields[PsExeCtime] = FieldInfo{PsExeCtime, "last change of the content or the attributes of the process executable, in seconds since the epoch", params.Int64, []string{"ps.exe.ctime > 1767225600"}, nil, nil}
	fields[PsExeMtime] = FieldInfo{PsExeMtime, "last change of the content of the process executable, in seconds since the epoch. In contrast to ps.exe.ctime, anyone who owns the file can set it", params.Int64, []string{"ps.exe.mtime < 1767225600"}, nil, nil}
	fields[PsExeAge] = FieldInfo{PsExeAge, "seconds between the last change of the process executable and its execution. Nothing matches if the execution was not observed", params.Int64, []string{"ps.exe.age < 60"}, nil, nil}
	fields[PsExeFSType] = FieldInfo{PsExeFSType, "type of the file system the process executable is on", params.String, []string{"ps.exe.fstype in ('tmpfs', 'fuse.sshfs')"}, nil, nil}
	fields[PsExeDevice] = FieldInfo{PsExeDevice, "device whose file system the process executable is on. If there is no device, it is the name the file system was mounted by", params.String, []string{"ps.exe.device startswith '/dev/sdb'"}, nil, nil}
	fields[PsIsExeWritable] = FieldInfo{PsIsExeWritable, "indicates if the real user was able to alter the process executable at the time of its execution", params.Bool, []string{"ps.is_exe_writable = true"}, nil, nil}
	fields[PsIsExeMemfd] = FieldInfo{PsIsExeMemfd, "indicates if the process executable only exists in memory, because memfd_create has created it", params.Bool, []string{"ps.is_exe_memfd = true"}, nil, nil}
	fields[PsStdinType] = FieldInfo{PsStdinType, "kind of file the standard input was connected to when the program was executed, that is file, directory, pipe, socket, chardev, blockdev or anon_inode", params.String, []string{"ps.stdin.type = 'socket'"}, nil, nil}
	fields[PsStdinPath] = FieldInfo{PsStdinPath, "path of the file the standard input was connected to when the program was executed", params.String, []string{"ps.stdin.path = '/dev/null'"}, nil, nil}
	fields[PsStdinIP] = FieldInfo{PsStdinIP, "remote IP address of the socket the standard input was connected to when the program was executed", params.IP, []string{"ps.stdin.ip = 172.17.0.3"}, nil, nil}
	fields[PsStdinPort] = FieldInfo{PsStdinPort, "remote port of the socket the standard input was connected to when the program was executed", params.Uint16, []string{"ps.stdin.port in (4444, 9001)"}, nil, nil}
	fields[PsStdoutType] = FieldInfo{PsStdoutType, "kind of file the standard output was connected to when the program was executed, that is file, directory, pipe, socket, chardev, blockdev or anon_inode", params.String, []string{"ps.stdout.type = 'socket'"}, nil, nil}
	fields[PsStdoutPath] = FieldInfo{PsStdoutPath, "path of the file the standard output was connected to when the program was executed", params.String, []string{"ps.stdout.path = '/dev/null'"}, nil, nil}
	fields[PsStdoutIP] = FieldInfo{PsStdoutIP, "remote IP address of the socket the standard output was connected to when the program was executed", params.IP, []string{"ps.stdout.ip = 172.17.0.3"}, nil, nil}
	fields[PsStdoutPort] = FieldInfo{PsStdoutPort, "remote port of the socket the standard output was connected to when the program was executed", params.Uint16, []string{"ps.stdout.port in (4444, 9001)"}, nil, nil}
	fields[PsStderrType] = FieldInfo{PsStderrType, "kind of file the standard error was connected to when the program was executed, that is file, directory, pipe, socket, chardev, blockdev or anon_inode", params.String, []string{"ps.stderr.type = 'socket'"}, nil, nil}
	fields[PsStderrPath] = FieldInfo{PsStderrPath, "path of the file the standard error was connected to when the program was executed", params.String, []string{"ps.stderr.path = '/dev/null'"}, nil, nil}
	fields[PsStderrIP] = FieldInfo{PsStderrIP, "remote IP address of the socket the standard error was connected to when the program was executed", params.IP, []string{"ps.stderr.ip = 172.17.0.3"}, nil, nil}
	fields[PsStderrPort] = FieldInfo{PsStderrPort, "remote port of the socket the standard error was connected to when the program was executed", params.Uint16, []string{"ps.stderr.port in (4444, 9001)"}, nil, nil}
	fields[PsParentArgs] = FieldInfo{PsParentArgs, "parent process command line arguments", params.Slice, []string{"ps.parent.args in ('-c', 'bash')"}, nil, nil}
	fields[PsParentCwd] = FieldInfo{PsParentCwd, "parent process current working directory", params.String, []string{"ps.parent.cwd = '/home/user'"}, nil, nil}
	fields[PsParentUsername] = FieldInfo{PsParentUsername, "parent process username", params.String, []string{"ps.parent.username = 'root'"}, nil, nil}
	fields[PsParentEnvs] = FieldInfo{PsParentEnvs, "parent process environment variables", params.Slice, []string{"ps.parent.envs in ('PATH:/usr/bin')"}, nil, nil}
	fields[PsSignal] = FieldInfo{PsSignal, "POSIX signal that is sent to the target", params.String, []string{"ps.signal = 'SIGKILL'"}, nil, nil}
	fields[PsTargetPID] = FieldInfo{PsTargetPID, "target process identifier of kill, ptrace, or process_vm operations. Signal targets keep the pid_t sign, where zero is the caller process group, -1 is every permitted process, and any other negative value is the process group of its absolute value", params.Int64, []string{"ps.target.pid = 4242", "ps.target.pid < 0"}, nil, nil}
	fields[PsPtraceRequest] = FieldInfo{PsPtraceRequest, "ptrace request", params.String, []string{"ps.ptrace.request in ('PTRACE_ATTACH', 'PTRACE_SEIZE')"}, nil, nil}
	fields[PsPrctlOption] = FieldInfo{PsPrctlOption, "prctl option", params.String, []string{"ps.prctl.option = 'PR_SET_NAME'"}, nil, nil}
	fields[PsSetuidUID] = FieldInfo{PsSetuidUID, "real user identifier set by setuid, setreuid or setresuid. It is negative if the syscall fails and would not have changed it", params.Int64, []string{"ps.setuid.uid = 0"}, nil, nil}
	fields[PsSetuidEUID] = FieldInfo{PsSetuidEUID, "effective user identifier set by setuid, setreuid or setresuid. It is negative if the syscall fails and would not have changed it", params.Int64, []string{"ps.setuid.euid = 0"}, nil, nil}
	fields[PsSetuidSUID] = FieldInfo{PsSetuidSUID, "saved user identifier set by setuid, setreuid or setresuid. It is negative if the syscall fails and would not have changed it", params.Int64, []string{"ps.setuid.suid = 0"}, nil, nil}
	fields[PsSetgidGID] = FieldInfo{PsSetgidGID, "real group identifier set by setgid, setregid or setresgid. It is negative if the syscall fails and would not have changed it", params.Int64, []string{"ps.setgid.gid = 0"}, nil, nil}
	fields[PsSetgidEGID] = FieldInfo{PsSetgidEGID, "effective group identifier set by setgid, setregid or setresgid. It is negative if the syscall fails and would not have changed it", params.Int64, []string{"ps.setgid.egid = 0"}, nil, nil}
	fields[PsSetgidSGID] = FieldInfo{PsSetgidSGID, "saved group identifier set by setgid, setregid or setresgid. It is negative if the syscall fails and would not have changed it", params.Int64, []string{"ps.setgid.sgid = 0"}, nil, nil}
	fields[PsCapsetEffective] = FieldInfo{PsCapsetEffective, "effective capabilities set by capset", params.Slice, []string{"ps.capset.effective in ('CAP_SYS_ADMIN')"}, nil, nil}
	fields[PsCapsetPermitted] = FieldInfo{PsCapsetPermitted, "permitted capabilities set by capset", params.Slice, []string{"ps.capset.permitted in ('CAP_SYS_ADMIN')"}, nil, nil}
	fields[PsCapsetInheritable] = FieldInfo{PsCapsetInheritable, "inheritable capabilities set by capset", params.Slice, []string{"ps.capset.inheritable in ('CAP_SETUID', 'CAP_SETGID')"}, nil, nil}
	fields[PsSeccompOperation] = FieldInfo{PsSeccompOperation, "seccomp operation", params.String, []string{"ps.seccomp.operation = 'SECCOMP_SET_MODE_FILTER'"}, nil, nil}
	fields[PsSeccompFlags] = FieldInfo{PsSeccompFlags, "seccomp flags", params.Slice, []string{"ps.seccomp.flags in ('SECCOMP_FILTER_FLAG_NEW_LISTENER')"}, nil, nil}
	fields[PsKeyctlOperation] = FieldInfo{PsKeyctlOperation, "keyctl operation", params.String, []string{"ps.keyctl.operation in ('KEYCTL_READ', 'KEYCTL_SEARCH')"}, nil, nil}
	fields[PsCloneFlags] = FieldInfo{PsCloneFlags, "clone flags", params.Slice, []string{"ps.clone_flags in ('CLONE_NEWUSER', 'CLONE_NEWNS')"}, nil, nil}
	fields[FilePath] = FieldInfo{FilePath, "full file path", params.String, []string{"file.path = '/etc/passwd'"}, nil, nil}
	fields[FilePathStem] = FieldInfo{FilePathStem, "full file path without extension", params.String, []string{"file.path.stem = '/tmp/secret'"}, nil, nil}
	fields[FileName] = FieldInfo{FileName, "file base name", params.String, []string{"file.name = 'passwd'"}, nil, nil}
	fields[FileExtension] = FieldInfo{FileExtension, "file extension", params.String, []string{"file.extension = '.so'"}, nil, nil}
	fields[FilePathTarget] = FieldInfo{FilePathTarget, "destination path of a rename, or the path a symbolic link points to", params.String, []string{"file.path.target = '/etc/shadow'"}, nil, nil}
	fields[FileDirFD] = FieldInfo{FileDirFD, "directory file descriptor, including AT_FDCWD", params.Int64, []string{"file.dirfd < 0"}, nil, nil}
	fields[FileFD] = FieldInfo{FileFD, "file descriptor returned by openat or duplicated by dup", params.Int64, []string{"file.fd = 3"}, nil, nil}
	fields[FileFDTarget] = FieldInfo{FileFDTarget, "file descriptor that a duplicate ends up with", params.Int64, []string{"file.fd.target in (0, 1, 2)"}, nil, nil}
	fields[FileFlags] = FieldInfo{FileFlags, "flags of the openat, renameat2, dup3 or pipe2 operation", params.Slice, []string{"file.flags in ('O_CREAT', 'O_TRUNC')"}, nil, nil}
	fields[FileMode] = FieldInfo{FileMode, "permissions that a file or directory gets in octal notation", params.String, []string{"file.mode = '0777'"}, nil, nil}
	fields[FileUID] = FieldInfo{FileUID, "user identifier of the new owner of the file. It is negative if chown fails and would not have changed it", params.Int64, []string{"file.uid = 0"}, nil, nil}
	fields[FileGID] = FieldInfo{FileGID, "group identifier of the new owner of the file. It is negative if chown fails and would not have changed it", params.Int64, []string{"file.gid = 0"}, nil, nil}
	fields[NetDIP] = FieldInfo{NetDIP, "destination IP address", params.IP, []string{"net.dip = 172.17.0.3"}, nil, nil}
	fields[NetSIP] = FieldInfo{NetSIP, "source IP address", params.IP, []string{"net.sip = 127.0.0.1"}, nil, nil}
	fields[NetDport] = FieldInfo{NetDport, "destination port", params.Uint16, []string{"net.dport in (80, 443, 8080)"}, nil, nil}
	fields[NetSport] = FieldInfo{NetSport, "source port", params.Uint16, []string{"net.sport != 3306"}, nil, nil}
	fields[NetFamily] = FieldInfo{NetFamily, "socket address family", params.String, []string{"net.family in ('AF_INET', 'AF_INET6')"}, nil, nil}
	fields[NetUnixPath] = FieldInfo{NetUnixPath, "filesystem path of an AF_UNIX socket", params.String, []string{"net.unix_path = '/tmp/app.sock'"}, nil, nil}
	fields[NetFD] = FieldInfo{NetFD, "socket file descriptor", params.Int64, []string{"net.fd = 5"}, nil, nil}
	fields[MemBaseAddress] = FieldInfo{MemBaseAddress, "region base address", params.Uint64, []string{"mem.address = 8192"}, nil, nil}
	fields[MemRegionSize] = FieldInfo{MemRegionSize, "region size", params.Uint64, []string{"mem.size > 4096"}, nil, nil}
	fields[MemProtection] = FieldInfo{MemProtection, "mapping protection", params.Slice, []string{"mem.protection intersects ('PROT_WRITE', 'PROT_EXEC')"}, nil, nil}
	fields[MemProtectionOld] = FieldInfo{MemProtectionOld, "memory protection before mprotect changed it", params.Slice, []string{"mem.protection.old in ('PROT_WRITE')"}, nil, nil}
	fields[MemMmapFlags] = FieldInfo{MemMmapFlags, "mmap flags", params.Slice, []string{"mem.mmap.flags in ('MAP_ANONYMOUS')"}, nil, nil}
	fields[MemMmapFD] = FieldInfo{MemMmapFD, "file descriptor backing a mapping", params.Int64, []string{"mem.mmap.fd = 3"}, nil, nil}
	fields[MemMmapOffset] = FieldInfo{MemMmapOffset, "file offset of a memory mapping", params.Uint64, []string{"mem.mmap.offset = 0"}, nil, nil}
	fields[MemTargetPID] = FieldInfo{MemTargetPID, "target process identifier of a process_vm operation", params.Int64, []string{"mem.target.pid = 4242"}, nil, nil}
	fields[MemfdName] = FieldInfo{MemfdName, "name of an anonymous file that lives in memory", params.String, []string{"memfd.name = ''"}, nil, nil}
	fields[MountSource] = FieldInfo{MountSource, "device, directory or whatever else is mounted", params.String, []string{"mount.source = '/dev/sda1'"}, nil, nil}
	fields[MountTarget] = FieldInfo{MountTarget, "directory the source is mounted on", params.String, []string{"mount.target startswith '/proc/'"}, nil, nil}
	fields[MountType] = FieldInfo{MountType, "type of the mounted file system", params.String, []string{"mount.type = 'overlay'"}, nil, nil}
	fields[MountFlags] = FieldInfo{MountFlags, "mount flags", params.Slice, []string{"mount.flags in ('MS_BIND')"}, nil, nil}
	fields[ModuleName] = FieldInfo{ModuleName, "name of a kernel module that is loaded or unloaded", params.String, []string{"module.name = 'dummy'"}, nil, nil}
	fields[ModuleParams] = FieldInfo{ModuleParams, "parameters a kernel module is loaded with", params.String, []string{"module.params contains 'hide='"}, nil, nil}
	fields[BPFCmd] = FieldInfo{BPFCmd, "bpf command", params.String, []string{"bpf.cmd = 'BPF_PROG_LOAD'"}, nil, nil}
	fields[BPFProgType] = FieldInfo{BPFProgType, "type of the eBPF program", params.String, []string{"bpf.prog.type in ('BPF_PROG_TYPE_KPROBE', 'BPF_PROG_TYPE_TRACING')"}, nil, nil}
	fields[BPFProgName] = FieldInfo{BPFProgName, "name of the eBPF program", params.String, []string{"bpf.prog.name = 'handle_exec'"}, nil, nil}
	fields[BPFMapType] = FieldInfo{BPFMapType, "type of the eBPF map", params.String, []string{"bpf.map.type = 'BPF_MAP_TYPE_RINGBUF'"}, nil, nil}
	fields[BPFMapName] = FieldInfo{BPFMapName, "name of the eBPF map", params.String, []string{"bpf.map.name = 'events'"}, nil, nil}
	fields[ThreadTID] = FieldInfo{ThreadTID, "thread identifier", params.Uint64, []string{"thread.tid = 1024"}, nil, nil}
	fields[ThreadPID] = FieldInfo{ThreadPID, "thread group identifier of the thread", params.Uint64, []string{"thread.pid = 1024"}, nil, nil}
	fields[ThreadCallstackSummary] = FieldInfo{ThreadCallstackSummary, "callstack summary", params.String, []string{"thread.callstack.summary startswith 'libc.so.6|unbacked'"}, nil, nil}
	fields[ThreadCallstackDetail] = FieldInfo{ThreadCallstackDetail, "detailed information of each stack frame", params.String, []string{"thread.callstack.detail contains 'libc.so.6!connect'"}, nil, nil}
	fields[ThreadCallstackModules] = FieldInfo{ThreadCallstackModules, "list of modules comprising the callstack. It is unbacked if the code has no file, and a question mark if that is unknown", params.Slice, []string{"thread.callstack.modules in ('/usr/lib/x86_64-linux-gnu/libcurl.so.4.8.0')", "base(thread.callstack.modules[1]) = 'libc.so.6'"}, nil, &Argument{Optional: true, Pattern: "[0-9]+", ValidationFunc: isNumber}}
	fields[ThreadCallstackSymbols] = FieldInfo{ThreadCallstackSymbols, "list of symbols comprising the callstack", params.Slice, []string{"thread.callstack.symbols in ('libc.so.6!connect')"}, nil, &Argument{Optional: true, Pattern: "[0-9]+", ValidationFunc: isNumber}}
	fields[ThreadCallstackProtections] = FieldInfo{ThreadCallstackProtections, "memory protection of each frame", params.Slice, []string{"thread.callstack.protections in ('RWX', 'WX')"}, nil, nil}
	fields[ThreadCallstackIsUnbacked] = FieldInfo{ThreadCallstackIsUnbacked, "indicates if any frame is in memory without a file", params.Bool, []string{"thread.callstack.is_unbacked"}, nil, nil}
	fields[ThreadCallstackAddresses] = FieldInfo{ThreadCallstackAddresses, "list of all stack return addresses", params.Slice, []string{"thread.callstack.addresses in ('7ffb5c1d0396')"}, nil, nil}
	fields[ThreadCallstackFinalUserModuleName] = FieldInfo{ThreadCallstackFinalUserModuleName, "name of the module that asked for the syscall. The C library and the loader are left out. It is empty if the module is unknown", params.String, []string{"thread.callstack.final_user_module.name = 'unbacked'"}, nil, nil}
	fields[ThreadCallstackFinalUserModulePath] = FieldInfo{ThreadCallstackFinalUserModulePath, "path of the module that asked for the syscall", params.String, []string{"thread.callstack.final_user_module.path startswith '/tmp/'"}, nil, nil}
	fields[ThreadCallstackFinalUserSymbolName] = FieldInfo{ThreadCallstackFinalUserSymbolName, "name of the function that asked for the syscall", params.String, []string{"thread.callstack.final_user_symbol.name = 'Curl_connect'"}, nil, nil}
}
