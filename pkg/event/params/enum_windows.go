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
	0x0b: "KEYBOARD",
	0x0c: "MAILSLOT",
	0x0d: "MIDI_IN",
	0x0e: "MIDI_OUT",
	0x0f: "MOUSE",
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
