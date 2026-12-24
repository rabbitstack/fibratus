//go:build windows
// +build windows

/*
 * Copyright 2019-2020 by Nedim Sabic Sabic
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
	"fmt"
	"time"

	"github.com/rabbitstack/fibratus/pkg/sys"
	peparser "github.com/saferwall/pe"
)

const (
	// Company represents the company name string file info entry in the resources table
	Company = "CompanyName"
	// FileDescription represents the file description entry in the resources table
	FileDescription = "FileDescription"
	// FileVersion represents the file version entry in the resources table
	FileVersion = "FileVersion"
	// OriginalFilename the name of the original executable in the resources table
	OriginalFilename = "OriginalFilename"
	// LegalCopyright represents the copyright notice in the resources directory table
	LegalCopyright = "LegalCopyright"
	// ProductName is the product name entry in the resources table
	ProductName = "ProductName"
	// ProductVersion is the product version entry in the resources table
	ProductVersion = "ProductVersion"
)

// Sec contains the section attributes.
type Sec struct {
	Name    string
	Size    uint32
	Entropy float64
	Md5     string
}

// String returns the stirng representation of the section.
func (s Sec) String() string {
	return fmt.Sprintf("Name: %s, Size: %d, Entropy: %f, Md5: %s", s.Name, s.Size, s.Entropy, s.Md5)
}

// PE contains various headers that identifies the format and characteristics of the executable files.
type PE struct {
	// NumberOfSections designates the total number of sections found withing the binary.
	NumberOfSections uint16 `json:"nsections"`
	// NumberOfSymbols represents the total number of symbols.
	NumberOfSymbols uint32 `json:"nsymbols"`
	// ImageBase designates the base address of the process' image.
	ImageBase string `json:"image_base"`
	// ImageBase designates the size of the process' image.
	ImageSize uint32 `json:"image_size"`
	// ImageBase designates the process' image checksum.
	ImageChecksum uint32 `json:"image_checksum"`
	// Entrypoint is the address of the entry point function.
	EntryPoint string `json:"entry_point"`
	// LinkTime represents the time that the image was created by the linker.
	LinkTime time.Time `json:"link_time"`
	// TimedateStamp represents the timedate stamp of the process' image.
	TimedateStamp uint32 `json:"timedate_stamp"`
	// Sections contains all distinct sections and their metadata.
	Sections []Sec `json:"sections"`
	// Symbols contains the list of imported symbols.
	Symbols []string `json:"symbols"`
	// Imports contains the imported libraries.
	Imports []string `json:"imports"`
	// VersionResources holds the version resources
	VersionResources map[string]string `json:"resources"`
	// Cert contains certificate information.
	Cert *sys.Cert `json:"cert"`
	// IsDriver indicates if the PE contains driver code.
	IsDriver bool `json:"is_driver"`
	// IsDLL indicates if the PE is a DLL.
	IsDLL bool `json:"is_dll"`
	// IsExecutable indicates if the PE is an executable image.
	IsExecutable bool `json:"is_executable"`
	// IsDotnet indicates if the PE contains CLR data.
	IsDotnet bool `json:"is_dotnet"`
	// Imphash represents the PE import hash.
	Imphash string `json:"imphash"`
	// Anomalies contains PE parsing anomalies.
	Anomalies []string `json:"anomalies"`
	// Is64 indicates if the PE was built on the 64 bits machine
	Is64 bool `json:"is_64"`
	// Exports contains exported function names indexed by RVA
	Exports map[uint32]string `json:"exports"`

	// isSigned determines if the PE contains a digital signature.
	isSigned *bool
	// isTrusted determines if the PE certificate chain is trusted.
	isTrusted *bool

	ntHeader peparser.ImageNtHeader

	// missing are the parts that weren't parsed. The PE restored from the
	// capture misses none, since there is no file to consult.
	missing Parts
}

// Parts returns the parts of the PE that were parsed.
func (pe *PE) Parts() Parts { return allParts &^ pe.missing }

// Lacks determines if some of the parts weren't parsed.
func (pe *PE) Lacks(parts Parts) bool { return pe.missing&parts != 0 }

func (pe *PE) IsSigned() bool  { return pe.isSigned != nil && *pe.isSigned }
func (pe *PE) IsTrusted() bool { return pe.isTrusted != nil && *pe.isTrusted }

// String returns the string representation of the PE metadata.
func (pe *PE) String() string {
	return fmt.Sprintf(`
		 Number of sections: %d
		 Number of symbols: %d
		 Image base: %s
		 Entrypoint: %s
		 Link time: %v
		 Sections: %v
		 Symbols: %v
		 Imports: %v
         Version resources: %v
		`,
		pe.NumberOfSections,
		pe.NumberOfSymbols,
		pe.ImageBase,
		pe.EntryPoint,
		pe.LinkTime,
		pe.Sections,
		pe.Symbols,
		pe.Imports,
		pe.VersionResources,
	)
}

// SignatureCallback returns the signature status, trust level and the certificate.
type SignatureCallback func() (bool, bool, *sys.Cert)

// IsSignatureVerified indicates if the PE signature was verified.
func (pe *PE) IsSignatureVerified() bool { return pe.isSigned != nil && pe.isTrusted != nil }

// VerifySignature invokes the provided closure to verify he PE signature.
func (pe *PE) VerifySignature(cb SignatureCallback) {
	exists, signed, cert := cb()
	pe.isSigned, pe.isTrusted, pe.Cert = &exists, &signed, cert
}

// Section returns the section with specified name.
func (pe *PE) Section(s string) *Sec {
	for _, sec := range pe.Sections {
		if sec.Name == s {
			return &sec
		}
	}
	return nil
}

func (pe *PE) addImport(i string) {
	pe.Imports = append(pe.Imports, i)
}

func (pe *PE) addSymbol(s string) {
	pe.Symbols = append(pe.Symbols, s)
}
