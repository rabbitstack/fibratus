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

package params

import (
	"strconv"

	"github.com/rabbitstack/fibratus/pkg/util/va"
	"golang.org/x/sys/windows"
)

// ViewSectionTypes describes possible values for process mapped sections.
var ViewSectionTypes = Enumeration{
	va.SectionData:           "DATA",
	va.SectionImage:          "IMAGE",
	va.SectionImageNoExecute: "IMAGE_NO_EXECUTE",
	va.SectionPagefile:       "PAGEFILE",
	va.SectionPhysical:       "PHYSICAL",
}

// MemPageTypes represents the type of the pages in the allocated region.
var MemPageTypes = Enumeration{
	va.MemImage:   "IMAGE",
	va.MemMapped:  "MAPPED",
	va.MemPrivate: "PRIVATE",
}

// DeviceTypes describes the FILE_DEVICE_* device object types.
var DeviceTypes = Enumeration{
	0x01: "BEEP",
	0x02: "CD_ROM",
	0x03: "CD_ROM_FILE_SYSTEM",
	0x04: "CONTROLLER",
	0x05: "DATALINK",
	0x06: "DFS",
	0x07: "DISK",
	0x08: "DISK_FILE_SYSTEM",
	0x09: "FILE_SYSTEM",
	0x0a: "INPORT_PORT",
	0x0b: keyboardDevice,
	0x0c: "MAILSLOT",
	0x0d: "MIDI_IN",
	0x0e: "MIDI_OUT",
	0x0f: mouseDevice,
	0x10: "MULTI_UNC_PROVIDER",
	0x11: "NAMED_PIPE",
	0x12: "NETWORK",
	0x13: "NETWORK_BROWSER",
	0x14: "NETWORK_FILE_SYSTEM",
	0x15: "NULL",
	0x16: "PARALLEL_PORT",
	0x17: "PHYSICAL_NETCARD",
	0x18: "PRINTER",
	0x19: "SCANNER",
	0x1a: "SERIAL_MOUSE_PORT",
	0x1b: "SERIAL_PORT",
	0x1c: "SCREEN",
	0x1d: "SOUND",
	0x1e: "STREAMS",
	0x1f: "TAPE",
	0x20: "TAPE_FILE_SYSTEM",
	0x21: "TRANSPORT",
	0x22: "UNKNOWN",
	0x23: "VIDEO",
	0x24: "VIRTUAL_DISK",
	0x25: "WAVE_IN",
	0x26: "WAVE_OUT",
	0x27: "8042_PORT",
	0x28: "NETWORK_REDIRECTOR",
	0x29: "BATTERY",
	0x2a: "BUS_EXTENDER",
	0x2b: "MODEM",
	0x2c: "VDM",
	0x2d: "MASS_STORAGE",
	0x2e: "SMB",
	0x2f: "KS",
	0x30: "CHANGER",
	0x31: "SMARTCARD",
	0x32: "ACPI",
	0x33: "DVD",
	0x34: "FULLSCREEN_VIDEO",
	0x35: "DFS_FILE_SYSTEM",
	0x36: "DFS_VOLUME",
	0x37: "SERENUM",
	0x38: "TERMSRV",
	0x39: "KSEC",
	0x3a: "FIPS",
	0x3b: "INFINIBAND",
	0x3e: "VMBUS",
	0x3f: "CRYPT_PROVIDER",
	0x40: "WPD",
	0x41: "BLUETOOTH",
	0x42: "MT_COMPOSITE",
	0x43: "MT_TRANSPORT",
	0x44: "BIOMETRIC",
	0x45: "PMI",
	0x46: "EHSTOR",
	0x47: "DEVAPI",
	0x48: "GPIO",
	0x49: "USBEX",
	0x50: "CONSOLE",
	0x51: "NFP",
	0x52: "SYSENV",
	0x53: "VIRTUAL_BLOCK",
	0x54: "POINT_OF_SERVICE",
	0x55: "STORAGE_REPLICATION",
	0x56: "TRUST_ENV",
	0x57: "UCM",
	0x58: "UCMTCPCI",
	0x59: "PERSISTENT_MEMORY",
	0x5a: "NVDIMM",
	0x5b: "HOLOGRAPHIC",
	0x5c: "SDFXHCI",
}

// FsControlCodes describes the FSCTL_* file system control codes.
var FsControlCodes = Enumeration{
	windows.FSCTL_SET_REPARSE_POINT:           "SET_REPARSE_POINT",
	0x9040c:                                   "SET_REPARSE_POINT_EX",
	windows.FSCTL_GET_REPARSE_POINT:           "GET_REPARSE_POINT",
	windows.FSCTL_DELETE_REPARSE_POINT:        "DELETE_REPARSE_POINT",
	0x90018:                                   "LOCK_VOLUME",
	0x9001c:                                   "UNLOCK_VOLUME",
	0x90020:                                   "DISMOUNT_VOLUME",
	0x90083:                                   "ALLOW_EXTENDED_DASD_IO",
	0x9006f:                                   "GET_VOLUME_BITMAP",
	0x90068:                                   "GET_NTFS_FILE_RECORD",
	windows.FSCTL_GET_NTFS_VOLUME_DATA:        "GET_NTFS_VOLUME_DATA",
	windows.FSCTL_GET_REFS_VOLUME_DATA:        "GET_REFS_VOLUME_DATA",
	windows.FSCTL_FILESYSTEM_GET_STATISTICS:   "FILESYSTEM_GET_STATISTICS",
	windows.FSCTL_QUERY_FAT_BPB:               "QUERY_FAT_BPB",
	windows.FSCTL_QUERY_ON_DISK_VOLUME_INFO:   "QUERY_ON_DISK_VOLUME_INFO",
	windows.FSCTL_QUERY_SPARING_INFO:          "QUERY_SPARING_INFO",
	windows.FSCTL_SET_DEFECT_MANAGEMENT:       "SET_DEFECT_MANAGEMENT",
	windows.FSCTL_GET_RETRIEVAL_POINTERS:      "GET_RETRIEVAL_POINTERS",
	windows.FSCTL_GET_RETRIEVAL_POINTER_COUNT: "GET_RETRIEVAL_POINTER_COUNT",
	windows.FSCTL_GET_RETRIEVAL_POINTERS_AND_REFCOUNT: "GET_RETRIEVAL_POINTERS_AND_REFCOUNT",
	windows.FSCTL_QUERY_ALLOCATED_RANGES:              "QUERY_ALLOCATED_RANGES",
	windows.FSCTL_QUERY_FILE_REGIONS:                  "QUERY_FILE_REGIONS",
	0x90074:                                           "MOVE_FILE",
	0x900e7:                                           "CREATE_USN_JOURNAL",
	0x900f8:                                           "DELETE_USN_JOURNAL",
	0x900f4:                                           "QUERY_USN_JOURNAL",
	0x900bb:                                           "READ_USN_JOURNAL",
	0x903ab:                                           "READ_UNPRIVILEGED_USN_JOURNAL",
	0x900b3:                                           "ENUM_USN_DATA",
	windows.FSCTL_READ_FILE_USN_DATA:                  "READ_FILE_USN_DATA",
	windows.FSCTL_WRITE_USN_CLOSE_RECORD:              "WRITE_USN_CLOSE_RECORD",
	0x90000:                                           "REQUEST_OPLOCK_LEVEL_1",
	0x90004:                                           "REQUEST_OPLOCK_LEVEL_2",
	0x90008:                                           "REQUEST_BATCH_OPLOCK",
	0x9005c:                                           "REQUEST_FILTER_OPLOCK",
	0x90240:                                           "REQUEST_OPLOCK",
	windows.FSCTL_SET_ZERO_DATA:                       "SET_ZERO_DATA",
	windows.FSCTL_SET_ZERO_ON_DEALLOCATION:            "SET_ZERO_ON_DEALLOCATION",
	windows.FSCTL_FILE_LEVEL_TRIM:                     "FILE_LEVEL_TRIM",
	windows.FSCTL_SET_SPARSE:                          "SET_SPARSE",
	windows.FSCTL_GET_COMPRESSION:                     "GET_COMPRESSION",
	windows.FSCTL_SET_COMPRESSION:                     "SET_COMPRESSION",
	windows.FSCTL_SET_ENCRYPTION:                      "SET_ENCRYPTION",
	windows.FSCTL_GET_INTEGRITY_INFORMATION:           "GET_INTEGRITY_INFORMATION",
	windows.FSCTL_SET_INTEGRITY_INFORMATION:           "SET_INTEGRITY_INFORMATION",
	windows.FSCTL_SET_INTEGRITY_INFORMATION_EX:      "SET_INTEGRITY_INFORMATION_EX",
	windows.FSCTL_DUPLICATE_EXTENTS_TO_FILE:         "DUPLICATE_EXTENTS_TO_FILE",
	windows.FSCTL_DUPLICATE_EXTENTS_TO_FILE_EX:      "DUPLICATE_EXTENTS_TO_FILE_EX",
	windows.FSCTL_OFFLOAD_READ:                      "OFFLOAD_READ",
	windows.FSCTL_OFFLOAD_WRITE:                     "OFFLOAD_WRITE",
	windows.FSCTL_SIS_COPYFILE:                      "SIS_COPYFILE",
	windows.FSCTL_REFS_STREAM_SNAPSHOT_MANAGEMENT:   "REFS_STREAM_SNAPSHOT_MANAGEMENT",
	windows.FSCTL_CREATE_OR_GET_OBJECT_ID:           "CREATE_OR_GET_OBJECT_ID",
	windows.FSCTL_GET_OBJECT_ID:                     "GET_OBJECT_ID",
	windows.FSCTL_SET_OBJECT_ID:                     "SET_OBJECT_ID",
	windows.FSCTL_SET_OBJECT_ID_EXTENDED:            "SET_OBJECT_ID_EXTENDED",
	windows.FSCTL_DELETE_OBJECT_ID:                  "DELETE_OBJECT_ID",
	windows.FSCTL_LMR_SET_LINK_TRACKING_INFORMATION: "LMR_SET_LINK_TRACKING_INFORMATION",
	windows.FSCTL_FIND_FILES_BY_SID:                 "FIND_FILES_BY_SID",
	windows.FSCTL_IS_PATHNAME_VALID:                 "IS_PATHNAME_VALID",
	windows.FSCTL_MARK_HANDLE:                       "MARK_HANDLE",
	windows.FSCTL_RECALL_FILE:                       "RECALL_FILE",
	0x90120:                                         "FILE_PREFETCH",
	0x90270:                                         "SET_PURGE_FAILURE_MODE",
}

// IoControlCodes describes the I/O control codes sent to the device drivers.
var IoControlCodes = Enumeration{
	0x0004d004: "SCSI_PASS_THROUGH",
	0x0004d014: "SCSI_PASS_THROUGH_DIRECT",
	0x0004d02c: "ATA_PASS_THROUGH",
	0x0004d030: "ATA_PASS_THROUGH_DIRECT",
	0x00070000: "DISK_GET_DRIVE_GEOMETRY",
	0x00070024: "DISK_IS_WRITABLE",
	0x00070048: "DISK_GET_PARTITION_INFO_EX",
	0x00070050: "DISK_GET_DRIVE_LAYOUT_EX",
	0x000700a0: "DISK_GET_DRIVE_GEOMETRY_EX",
	0x0007400c: "DISK_GET_DRIVE_LAYOUT",
	0x0007405c: "DISK_GET_LENGTH_INFO",
	0x0007c010: "DISK_SET_DRIVE_LAYOUT",
	0x0007c018: "DISK_FORMAT_TRACKS",
	0x0007c04c: "DISK_SET_PARTITION_INFO_EX",
	0x0007c054: "DISK_SET_DRIVE_LAYOUT_EX",
	0x0007c058: "DISK_CREATE_DISK",
	0x0007c0f4: "DISK_SET_DISK_ATTRIBUTES",
	0x0007c100: "DISK_DELETE_DRIVE_LAYOUT",
	0x002d1080: "STORAGE_GET_DEVICE_NUMBER",
	0x002d1400: "STORAGE_QUERY_PROPERTY",
	0x002d4808: "STORAGE_EJECT_MEDIA",
	0x002d9404: "STORAGE_MANAGE_DATA_SET_ATTRIBUTES",
	0x002d9640: "STORAGE_REINITIALIZE_MEDIA",
	0x002dd3c0: "STORAGE_PROTOCOL_COMMAND",
	0x0039006f: "KSEC_IPC_SET_FUNCTION_RETURN",
	0x0053c028: "VOLSNAP_SET_MAX_DIFF_AREA_SIZE",
	0x0053c038: "VOLSNAP_DELETE_SNAPSHOT",
	0x00560000: "VOLUME_GET_VOLUME_DISK_EXTENTS",
	0x0056c008: "VOLUME_ONLINE",
	0x0056c00c: "VOLUME_OFFLINE",
}

// IoControlAccessRights describes the I/O control code access rights.
var IoControlAccessRights = Enumeration{
	0: "ANY",
	1: "READ",
	2: "WRITE",
	3: "READ|WRITE",
}

// IoControlMethods describes the I/O control code buffering methods.
var IoControlMethods = Enumeration{
	0: "BUFFERED",
	1: "IN_DIRECT",
	2: "OUT_DIRECT",
	3: "NEITHER",
}

// WindowsHookTypes describes the WH_* hook procedure types.
var WindowsHookTypes = Enumeration{
	0xffffffff: "MSGFILTER",
	0:          "JOURNALRECORD",
	1:          "JOURNALPLAYBACK",
	2:          keyboardDevice,
	3:          "GETMESSAGE",
	4:          "CALLWNDPROC",
	5:          "CBT",
	6:          "SYSMSGFILTER",
	7:          mouseDevice,
	9:          "DEBUG",
	10:         "SHELL",
	11:         "FOREGROUNDIDLE",
	12:         "CALLWNDPROCRET",
	13:         "KEYBOARD_LL",
	14:         "MOUSE_LL",
}

const (
	keyboardDevice = "KEYBOARD"
	mouseDevice    = "MOUSE"
)

// hidUsagePageGeneric is the HID usage page of the keyboards, mice, and game controllers.
const hidUsagePageGeneric = 0x01

// HIDUsagePages describes the HID_USAGE_PAGE_* usage pages.
var HIDUsagePages = Enumeration{
	hidUsagePageGeneric: "GENERIC",
	0x02:                "SIMULATION",
	0x03:                "VR",
	0x04:                "SPORT",
	0x05:                "GAME",
	0x07:                keyboardDevice,
	0x08:                "LED",
	0x09:                "BUTTON",
	0x0a:                "ORDINAL",
	0x0b:                "TELEPHONY",
	0x0c:                "CONSUMER",
	0x0d:                "DIGITIZER",
	0x10:                "UNICODE",
	0x14:                "ALPHANUMERIC",
}

// HIDGenericUsages describes the HID_USAGE_GENERIC_* usages that identify the devices.
var HIDGenericUsages = Enumeration{
	0x01: "POINTER",
	0x02: mouseDevice,
	0x04: "JOYSTICK",
	0x05: "GAMEPAD",
	0x06: keyboardDevice,
	0x07: "KEYPAD",
	0x80: "SYSTEM_CTL",
}

// hidUsagePageName returns the name of the usage page. Vendors define
// their own pages, so the number is returned for the unknown ones.
func hidUsagePageName(page uint16) string {
	if name, ok := HIDUsagePages[uint32(page)]; ok {
		return name
	}
	return strconv.Itoa(int(page))
}

// hidUsageName returns the name of the usage. The usage has a different meaning
// in every page, so the number is returned outside the generic page.
func hidUsageName(page, usage uint16) string {
	if page == hidUsagePageGeneric {
		if name, ok := HIDGenericUsages[uint32(usage)]; ok {
			return name
		}
	}
	return strconv.Itoa(int(usage))
}

// DNSRecordTypes describes DNS record type values.
var DNSRecordTypes = Enumeration{
	windows.DNS_TYPE_A:       "A",
	windows.DNS_TYPE_NS:      "NS",
	windows.DNS_TYPE_MD:      "MD",
	windows.DNS_TYPE_MF:      "MF",
	windows.DNS_TYPE_CNAME:   "CNAME",
	windows.DNS_TYPE_SOA:     "SOA",
	windows.DNS_TYPE_MB:      "MB",
	windows.DNS_TYPE_MG:      "MG",
	windows.DNS_TYPE_MR:      "MR",
	windows.DNS_TYPE_NULL:    "NULL",
	windows.DNS_TYPE_WKS:     "WKS",
	windows.DNS_TYPE_PTR:     "PTR",
	windows.DNS_TYPE_HINFO:   "HINFO",
	windows.DNS_TYPE_MINFO:   "MINFO",
	windows.DNS_TYPE_MX:      "MX",
	windows.DNS_TYPE_TEXT:    "TEXT",
	windows.DNS_TYPE_RP:      "RP",
	windows.DNS_TYPE_AFSDB:   "AFSDB",
	windows.DNS_TYPE_X25:     "X25",
	windows.DNS_TYPE_ISDN:    "ISDN",
	windows.DNS_TYPE_NSAPPTR: "NSAPPTR",
	windows.DNS_TYPE_SIG:     "SIG",
	windows.DNS_TYPE_KEY:     "KEY",
	windows.DNS_TYPE_PX:      "PX",
	windows.DNS_TYPE_GPOS:    "GPOS",
	windows.DNS_TYPE_AAAA:    "AAAA",
	windows.DNS_TYPE_LOC:     "LOC",
	windows.DNS_TYPE_NXT:     "NXT",
	windows.DNS_TYPE_EID:     "EID",
	windows.DNS_TYPE_NIMLOC:  "NIMLOC",
	windows.DNS_TYPE_SRV:     "SRV",
	windows.DNS_TYPE_ATMA:    "ATMA",
	windows.DNS_TYPE_NAPTR:   "NAPTR",
	windows.DNS_TYPE_KX:      "KX",
	windows.DNS_TYPE_CERT:    "CERT",
	windows.DNS_TYPE_A6:      "A6",
	windows.DNS_TYPE_DNAME:   "DNAME",
	windows.DNS_TYPE_SINK:    "SINK",
	windows.DNS_TYPE_OPT:     "OPT",
	windows.DNS_TYPE_DS:      "DS",
	windows.DNS_TYPE_RRSIG:   "RRSIG",
	windows.DNS_TYPE_NSEC:    "NSEC",
	windows.DNS_TYPE_DNSKEY:  "DNSKEY",
	windows.DNS_TYPE_DHCID:   "DHCID",
	windows.DNS_TYPE_UINFO:   "UINFO",
	windows.DNS_TYPE_UID:     "UID",
	windows.DNS_TYPE_GID:     "GID",
	windows.DNS_TYPE_UNSPEC:  "UNSPEC",
	windows.DNS_TYPE_ADDRS:   "ADDRS",
	windows.DNS_TYPE_TKEY:    "TKEY",
	windows.DNS_TYPE_TSIG:    "TSIG",
	windows.DNS_TYPE_IXFR:    "IXFR",
	windows.DNS_TYPE_AXFR:    "AXFR",
	windows.DNS_TYPE_MAILB:   "MAILB",
	windows.DNS_TYPE_MAILA:   "MAILA",
	windows.DNS_TYPE_ANY:     "ANY",
	windows.DNS_TYPE_WINS:    "WINS",
	windows.DNS_TYPE_WINSR:   "WINSR",
}

// DNSResponseCodes describes DNS response codes.
var DNSResponseCodes = Enumeration{
	uint32(windows.DNS_ERROR_RCODE_NO_ERROR):        "NOERROR",
	uint32(windows.DNS_ERROR_RCODE_FORMAT_ERROR):    "FORMERR",
	uint32(windows.DNS_ERROR_RCODE_SERVER_FAILURE):  "SERVFAIL",
	uint32(windows.DNS_ERROR_RCODE_NAME_ERROR):      "NXDOMAIN",
	uint32(windows.DNS_ERROR_RCODE_NOT_IMPLEMENTED): "NOTIMP",
	uint32(windows.DNS_ERROR_RCODE_REFUSED):         "REFUSED",
	uint32(windows.DNS_ERROR_RCODE_YXDOMAIN):        "YXDOMAIN",
	uint32(windows.DNS_ERROR_RCODE_YXRRSET):         "YXRRSET",
	uint32(windows.DNS_ERROR_RCODE_NXRRSET):         "NXRRSET",
	uint32(windows.DNS_ERROR_RCODE_NOTAUTH):         "NOTAUTH",
	uint32(windows.DNS_ERROR_RCODE_NOTZONE):         "NOTZONE",
	uint32(windows.DNS_ERROR_RCODE_BADSIG):          "BADSIG",
	uint32(windows.DNS_ERROR_RCODE_BADKEY):          "BADKEY",
	uint32(windows.DNS_ERROR_RCODE_BADTIME):         "BADTIME",
	uint32(windows.DNS_ERROR_INVALID_NAME):          "BADNAME",
	uint32(windows.ERROR_INVALID_PARAMETER):         "INVALID",
	uint32(windows.DNS_INFO_NO_RECORDS):             "NXDOMAIN",
}

const (
	TokenElevationTypeDefault uint32 = iota + 1
	TokenElevationTypeFull
	TokenElevationTypeLimited
)

// PsTokenElevationTypes describes process token elevation types
var PsTokenElevationTypes = Enumeration{
	TokenElevationTypeDefault: "DEFAULT",
	TokenElevationTypeFull:    "FULL",
	TokenElevationTypeLimited: "LIMITED",
}

// StringToElevationType converts the elevation string to its type.
func StringToElevationType(s string) uint32 {
	switch s {
	case "DEFAULT":
		return TokenElevationTypeDefault
	case "FULL":
		return TokenElevationTypeFull
	case "LIMITED":
		return TokenElevationTypeLimited
	}
	return 0
}
