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

//go:generate go run golang.org/x/sys/windows/mkwinsyscall -output zsyscall_windows.go syscall.go

// Native API Functions
//sys NtQueryObject(handle windows.Handle, objectInfoClass int32, objInfo unsafe.Pointer, objInfoLen uint32, retLen *uint32) (ntstatus error) = ntdll.NtQueryObject
//sys NtQueryMutant(handle windows.Handle, mutantInfoClass int32, mutantInfo unsafe.Pointer, mutantInfoLen uint32, retLen *uint32) (ntstatus error) = ntdll.NtQueryMutant
//sys NtAlpcQueryInformation(handle windows.Handle, alpcInfoClass int32, alpcInfo unsafe.Pointer, alpcInfoLen uint32, retLen *uint32) (ntstatus error) = ntdll.NtAlpcQueryInformation
//sys NtQueryVolumeInformationFile(handle windows.Handle, ioStatusBlock *windows.IO_STATUS_BLOCK, fsInfo uintptr, retLen uint32, fsInfoClass int32) (ntstatus error) = ntdll.NtQueryVolumeInformationFile
//sys RtlNtStatusToDosError(status uint32) (code uint32) = ntdll.RtlNtStatusToDosError
//sys NtCreateSection(section *windows.Handle, desiredAccess uint32, objectAttributes uintptr, maxSize uintptr, protection uint32, allocation uint32, file windows.Handle) (ntstatus error) = ntdll.NtCreateSection
//sys NtMapViewOfSection(section windows.Handle, process windows.Handle, sectionBase uintptr, zeroBits uintptr, commitSize uintptr, offset uintptr, size uintptr, inherit uint32, allocation uint32, protect uint32) (ntstatus error) = ntdll.NtMapViewOfSection
//sys NtUnmapViewOfSection(process windows.Handle, addr uintptr) (ntstatus error) = ntdll.NtUnmapViewOfSection
//sys NtOpenDirectoryObject(handle *windows.Handle, access uint32, attributes *windows.OBJECT_ATTRIBUTES) (ntstatus error) = ntdll.NtOpenDirectoryObject
//sys NtQueryDirectoryObject(handle windows.Handle, buf *byte, size uint32, singleEntry bool, restartScan bool, context *uint32, retLen *uint32) (ntstatus error) = ntdll.NtQueryDirectoryObject

// Security Functions
//sys createRestrictedToken(token windows.Token, flags uint32, denyCount uint32, deny *windows.SIDAndAttributes, privilegeCount uint32, privileges *windows.LUIDAndAttributes, restrictCount uint32, restrict *windows.SIDAndAttributes, restricted *windows.Token) (err error) = advapi32.CreateRestrictedToken
//sys deriveAppContainerSID(name *uint16, sid **windows.SID) (ret error) = userenv.DeriveAppContainerSidFromAppContainerName
//sys ntCreateLowBoxToken(container *windows.Token, token windows.Token, access uint32, attributes *windows.OBJECT_ATTRIBUTES, sid *windows.SID, capabilityCount uint32, capabilities *windows.SIDAndAttributes, handleCount uint32, handles *windows.Handle) (ntstatus error) = ntdll.NtCreateLowBoxToken

// Thread Functions
//sys GetProcessIdOfThread(handle windows.Handle) (pid uint32) = kernel32.GetProcessIdOfThread
//sys CreateThread(attributes *windows.SecurityAttributes, stackSize uint, startAddress uintptr, param uintptr, creationFlags uint32, threadID *uint32) (handle windows.Handle) = kernel32.CreateThread
//sys TerminateThread(handle windows.Handle, exitCode uint32) (err error) = kernel32.TerminateThread
//sys GetThreadPriority(handle windows.Handle) (priority int32, err error) [failretval==threadPriorityErrorReturn] = kernel32.GetThreadPriority
//sys SetThreadPriority(handle windows.Handle, priority int32) (err error) = kernel32.SetThreadPriority

// File Functions
//sys CancelSynchronousIo(thread windows.Handle) (err error) = kernel32.CancelSynchronousIo
//sys pathIsDirectory(path *uint16) (isDirectory bool) = shlwapi.PathIsDirectoryW

// Device Functions
//sys EnumDeviceDrivers(imageBase uintptr, size uint32, needed *uint32) (err error) = psapi.EnumDeviceDrivers
//sys GetDeviceDriverFileName(imageBase uintptr, filename *uint16, size uint32) (n uint32) = psapi.GetDeviceDriverFileNameW
//sys CMRegisterNotification(filter *CMNotifyFilter, ctx uintptr, callback uintptr, notify *HCMNotification) (ret windows.CONFIGRET) = cfgmgr32.CM_Register_Notification
//sys CMUnregisterNotification(notify HCMNotification) (ret windows.CONFIGRET) = cfgmgr32.CM_Unregister_Notification

// Windows Terminal Server Functions
//sys WTSQuerySessionInformationA(handle windows.Handle, sessionID uint32, klass uint8, buf **uint16, size *uint32) (err error) = wtsapi32.WTSQuerySessionInformationW
//sys WTSGetActiveConsoleSessionID() (n uint32) = kernel32.WTSGetActiveConsoleSessionId
//sys WTSQueryUserToken(sessionID uint32, token *windows.Token) (ok bool) = wtsapi32.WTSQueryUserToken

// Windows Trust Functions
//sys WinVerifyTrust(handle windows.Handle, action *windows.GUID, data *WintrustData) (ret uint32, err error) [failretval!=0] = wintrust.WinVerifyTrust
//sys CryptCatalogAdminAcquireContext(handle *windows.Handle, subsystem *windows.GUID, hashAlgorithm *uint16, hashPolicy uintptr, flags uint32) (err error) = wintrust.CryptCATAdminAcquireContext2
//sys CryptCatalogAdminReleaseContext(handle windows.Handle, flags int32) (ok bool) = wintrust.CryptCATAdminReleaseContext
//sys CryptCatalogAdminCalcHashFromFileHandle(handle windows.Handle, fd uintptr, size *uint32, hash *byte, flags uint32) (err error) = wintrust.CryptCATAdminCalcHashFromFileHandle2
//sys CryptCatalogAdminEnumCatalogFromHash(handle windows.Handle, hash *byte, size uint32, flags uint32, prevCatalog *windows.Handle) (catalog windows.Handle) = wintrust.CryptCATAdminEnumCatalogFromHash
//sys CryptCatalogInfoFromContext(handle windows.Handle, catalog *CatalogInfo, flags uint32) (err error) = wintrust.CryptCATCatalogInfoFromContext
//sys CryptCatalogAdminReleaseCatalogContext(handle windows.Handle, info windows.Handle, flags uint32) (err error) = wintrust.CryptCATAdminReleaseCatalogContext

// Process Status API Functions
//sys GetMappedFileName(handle windows.Handle, addr uintptr, filename *uint16, size uint32) (n uint32) = psapi.GetMappedFileNameW
//sys GetPackageID(handle windows.Handle, length *uint32, buf uintptr) (err error) = kernel32.GetPackageId

// Debug Helper API Functions
//sys SymInitialize(handle windows.Handle, searchPath *uint16, invadeProcess bool) (b bool) = dbghelp.SymInitialize
//sys SymFromAddr(handle windows.Handle, addr uint64, offset *uint64, sym *SymbolInfo) (b bool) = dbghelp.SymFromAddrW
//sys SymSetOptions(opts uint32) (options uint32) = dbghelp.SymSetOptions
//sys SymLoadModule(handle windows.Handle, file windows.Handle, imageName *uint16, moduleName *uint16, baseDLL uint64, sizeDLL uint32, data uintptr, flags uint32) (base uint64) = dbghelp.SymLoadModuleExW
//sys SymUnloadModule(handle windows.Handle, baseDLL uint64) = dbghelp.SymUnloadModule64
//sys SymGetModuleInfo(handle windows.Handle, addr uint64, mod *ModuleInfo) (b bool) = dbghelp.SymGetModuleInfoW64
//sys SymCleanup(handle windows.Handle) (b bool) = dbghelp.SymCleanup
//sys SymEnumLoadedModules(handle windows.Handle, callback uintptr, ctx uintptr) (b bool) = dbghelp.EnumerateLoadedModulesW64

// User interface functions
//sys CreateWindowEx(exStyle uint32, className *uint16, windowName *uint16, style uint32, x int32, y int32, w int32, h int32, parent Hwnd, menu uintptr, instance windows.Handle, param uintptr) (hwnd Hwnd, err error) [failretval==0] = user32.CreateWindowExW
//sys DestroyWindow(hwnd Hwnd) = user32.DestroyWindow
//sys RegisterClass(class *WndClassEx) (err error) [failretval==0] = user32.RegisterClassExW
//sys DefWindowProc(hwnd uintptr, msg uint32, wparam uintptr, lparam uintptr) (result uintptr) = user32.DefWindowProcW
//sys LoadImage(inst windows.Handle, name *uint16, typ uint, cx int, cy int, flags uint) (handle windows.Handle, err error) [failretval==0] = user32.LoadImageW
//sys DestroyIcon(icon Hicon) = user32.DestroyIcon
//sys GetMessage(msg *WndMsg, hwnd Hwnd, filterMin uint32, filterMax uint32) (ret int32) = user32.GetMessageW
//sys TranslateMessage(msg *WndMsg) (ok bool) = user32.TranslateMessage
//sys DispatchMessage(msg *WndMsg) (result uintptr) = user32.DispatchMessageW
//sys PostMessage(hwnd Hwnd, msg uint32, wparam uintptr, lparam uintptr) (err error) [failretval==0] = user32.PostMessageW
//sys PostQuitMessage(exitCode int32) = user32.PostQuitMessage
//sys RegisterWindowMessage(name *uint16) (msg uint32, err error) [failretval==0] = user32.RegisterWindowMessageW
//sys CreatePopupMenu() (menu Hmenu, err error) [failretval==0] = user32.CreatePopupMenu
//sys DestroyMenu(menu Hmenu) (err error) [failretval==0] = user32.DestroyMenu
//sys AppendMenu(menu Hmenu, flags uint32, id uintptr, item *uint16) (err error) [failretval==0] = user32.AppendMenuW
//sys CheckMenuRadioItem(menu Hmenu, first uint32, last uint32, check uint32, flags uint32) (err error) [failretval==0] = user32.CheckMenuRadioItem
//sys TrackPopupMenuEx(menu Hmenu, flags uint32, x int32, y int32, hwnd Hwnd, params uintptr) (cmd int32) = user32.TrackPopupMenuEx
//sys GetCursorPos(pt *Point) (err error) [failretval==0] = user32.GetCursorPos
//sys SetForegroundWindow(hwnd Hwnd) (ok bool) = user32.SetForegroundWindow

// Shell functions
//sys ShellNotifyIcon(msg NotifyIconMessage, data *NotifyIconData) (err error) [failretval==0]  = shell32.Shell_NotifyIconW
//sys shellExecute(hwnd Hwnd, verb *uint16, file *uint16, params *uint16, dir *uint16, show int32) (ret uintptr) = shell32.ShellExecuteW
//sys SHGetStockIconInfo(id int32, flags uint32, icon *ShStockIcon) (err error) [failretval!=0] = shell32.SHGetStockIconInfo
//sys FreeConsole() = kernel32.FreeConsole
//sys GetConsoleProcessList(pids *uint32, count uint32) (n uint32) = kernel32.GetConsoleProcessList

// Memory functions
//sys QueryWorkingSet(handle windows.Handle, ws *MemoryWorkingSetExInformation, size uint32) (err error) = psapi.QueryWorkingSetEx
