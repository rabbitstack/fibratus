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
	libytes "bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/golang/groupcache/singleflight"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"github.com/rabbitstack/fibratus/pkg/util/bytes"
	"github.com/rabbitstack/fibratus/pkg/util/format"
	log "github.com/sirupsen/logrus"
	"go.mozilla.org/pkcs7"
	"golang.org/x/sys/windows"
)

const (
	// WtdUIAll display all UI interface.
	WtdUIAll = 1
	// WtdUINone display no UI.
	WtdUINone = 2
	// WtdUINoBad do not display any negative UI
	WtdUINoBad = 3
	// WtdUINoGood do not display any positive UI
	WtdUINoGood = 4
	// WtdRevokeNone dictates that no additional revocation checking
	// will be done when the WtdRevokeNone flag is used in conjunction
	// with the HTTPSPROV_ACTION value set in the action parameter of the
	// WinVerifyTrust function. To ensure the WinVerifyTrust function does
	// not attempt any network retrieval when verifying code signatures,
	// WTD_CACHE_ONLY_URL_RETRIEVAL must be set in the ProviderFlags parameter.
	WtdRevokeNone = 0
	// WtdChoiceFile specifies the file object is verified by the trust provider.
	WtdChoiceFile = 1
	// WtdChoiceCatalog specifies the file object is verified through catalog by the trust provider.
	WtdChoiceCatalog = 2
	// WtdStateActionVerify verifies the trust of the object (typically a file)
	// that is specified by the UnionChoice member. The StateData member will
	// receive a handle to the state data. This handle must be freed by specifying
	// the WtdStateActionClose action in a subsequent call.
	WtdStateActionVerify = 0x00000001
	// WtdStateActionClose frees the StateData member previously allocated with
	// the WtdStateActionVerify action. This action must be specified for every use
	// of the WtdStateActionVerify action.
	WtdStateActionClose = 0x00000002
	// WtdSaferFlag is the trust provider flag
	WtdSaferFlag = 0x100
	// WtdCacheOnlyURLRetrieval use only the local cache for revocation checks. Prevents revocation
	// checks over the network.
	WtdCacheOnlyURLRetrieval = 0x1000
)

const (
	trustSignatureOk          = 0
	trustErrNoSignature       = 0x800b0100
	trustErrExplicitDistrust  = 0x800B0111
	trustErrSystem            = 0x80096001
	trustErrBadDigest         = 0x80096010
	trustErrSubjectNotTrusted = 0x800B0003
	trustErrTimestamp         = 0x80096005
	trustMalformedSignature   = 0x80096011
	cryptErrSecuritySettings  = 0x80092026
	certErrExpired            = 0x800B0101
)

// SignatureStatus defines the signature status
type SignatureStatus uint8

const (
	SignatureNotTrusted SignatureStatus = iota
	SignatureTrusted
	SignatureExpired
	SignatureBadDigest
	SignatureBadTimestamp
	SignatureMalformed
	SignatureEndpointError
)

func (s SignatureStatus) String() string {
	switch s {
	case SignatureNotTrusted:
		return "NotTrusted"
	case SignatureTrusted:
		return "Trusted"
	case SignatureExpired:
		return "Expired"
	case SignatureBadDigest:
		return "BadDigest"
	case SignatureBadTimestamp:
		return "BadTimestamp"
	case SignatureMalformed:
		return "Malformed"
	case SignatureEndpointError:
		return "EndpointError"
	default:
		return fmt.Sprintf("%d", uint8(s))
	}
}

// WintrustActionGenericVerifyV2 is the action that indicates the file or object should be verified by using the Authenticode policy provider.
var WintrustActionGenericVerifyV2 = windows.GUID{Data1: 0xaac56b, Data2: 0xcd44, Data3: 0x11d0, Data4: [8]byte{0x8c, 0xc2, 0x0, 0xc0, 0x4f, 0xc2, 0x95, 0xee}}

// wintrustDataSize covers only the C-visible prefix of WintrustData
var wintrustDataStructSize = uint32(unsafe.Offsetof(WintrustData{}.SignatureSettings) +
	unsafe.Sizeof(uintptr(0)))

// WintrustData structure is used when calling WinVerifyTrust
// to pass necessary information into the trust providers.
type WintrustData struct {
	Size                          uint32
	PolicyCallbackBuffer          uintptr
	SubjectInterfacePackageBuffer uintptr
	UIChoice                      uint32
	RevocationChecks              uint32
	UnionChoice                   uint32
	Union                         uintptr // C union
	StateAction                   uint32
	StateData                     windows.Handle
	URLReference                  uintptr
	ProviderFlags                 uint32
	UIContext                     uint32
	SignatureSettings             *WintrustSignatureSettings

	// keep every object that is referenced through a uintptr field reachable until Close
	fileInfo *WintrustFileInfo
	catInfo  *WintrustCatalogInfo
	pins     []any
}

// NewWintrustData creates a new instance of WintrustData prepared
// to verify file or catalog trust.
//
//go:noinline
func NewWintrustData(choice uint32) *WintrustData {
	return &WintrustData{
		Size:             wintrustDataStructSize,
		UnionChoice:      choice,
		UIChoice:         WtdUINone,
		RevocationChecks: WtdRevokeNone,
		StateAction:      WtdStateActionVerify,
		ProviderFlags:    WtdSaferFlag | WtdCacheOnlyURLRetrieval,
	}
}

func (t *WintrustData) verifyTrust() (SignatureStatus, error) {
	status, err := WinVerifyTrust(windows.InvalidHandle, &WintrustActionGenericVerifyV2, t)
	switch status {
	case trustSignatureOk:
		return SignatureTrusted, nil
	case trustErrNoSignature, trustErrExplicitDistrust, trustErrSubjectNotTrusted, cryptErrSecuritySettings:
		return SignatureNotTrusted, err
	case trustErrSystem:
		return SignatureEndpointError, err
	case trustErrBadDigest:
		return SignatureBadDigest, err
	case trustErrTimestamp:
		return SignatureBadTimestamp, err
	case trustMalformedSignature:
		return SignatureMalformed, err
	case certErrExpired:
		return SignatureExpired, err
	default:
		return SignatureNotTrusted, err
	}
}

// VerifyFile verifies the trust of the open file. The trust provider
// should perform the verification action without the user's assistance.
// This is achieved by providing INVALID_HANDLE_VALUE as a first parameter
// in the WinVerifyTrust call.
func (t *WintrustData) VerifyFile(fd uintptr, filename string) (SignatureStatus, error) {
	p, err := windows.UTF16PtrFromString(filename)
	if err != nil {
		return SignatureNotTrusted, err
	}
	t.fileInfo = &WintrustFileInfo{
		Size:       uint32(unsafe.Sizeof(WintrustFileInfo{})),
		FilePath:   p,
		FileHandle: fd,
	}
	t.Union = uintptr(unsafe.Pointer(t.fileInfo))
	return t.verifyTrust()
}

// VerifyCatalog verifies the trust of the file signed by catalog-based certificate.
func (t *WintrustData) VerifyCatalog(
	fd uintptr,
	filename string,
	catalogAdmin windows.Handle,
	catalogFile string,
	hash []byte,
	hashSize uint32,
) (SignatureStatus, error) {
	if hashSize == 0 || int(hashSize) > len(hash) {
		return SignatureNotTrusted, errors.New("invalid catalog member hash")
	}
	tag, err := windows.UTF16PtrFromString(format.BytesToHex(hash[:hashSize]))
	if err != nil {
		return SignatureNotTrusted, err
	}
	path, err := windows.UTF16PtrFromString(filename)
	if err != nil {
		return SignatureNotTrusted, err
	}
	catPath, err := windows.UTF16PtrFromString(catalogFile)
	if err != nil {
		return SignatureNotTrusted, err
	}

	catinfo := &WintrustCatalogInfo{
		Size:            uint32(unsafe.Sizeof(WintrustCatalogInfo{})),
		CatalogFilePath: uintptr(unsafe.Pointer(catPath)),
		MemberFilePath:  uintptr(unsafe.Pointer(path)),
		MemberFile:      windows.Handle(fd),
		MemberTag:       uintptr(unsafe.Pointer(tag)),
		FileHash:        uintptr(unsafe.Pointer(&hash[0])),
		FileHashSize:    hashSize,
		CatalogAdmin:    catalogAdmin,
	}

	t.catInfo = catinfo

	// everything the native side reads through a uintptr stays reachable until Close
	t.pins = []any{tag, path, catPath, hash, catinfo}
	t.Union = uintptr(unsafe.Pointer(catinfo))

	return t.verifyTrust()
}

// Close disposes state data by specifying the corresponding action.
func (t *WintrustData) Close() error {
	defer t.release()
	// nothing to free if verification never ran or never produced state
	if t.StateData == 0 {
		return nil
	}
	t.StateAction = WtdStateActionClose
	status, err := WinVerifyTrust(windows.InvalidHandle, &WintrustActionGenericVerifyV2, t)
	runtime.KeepAlive(t)
	if err != nil {
		return err
	}
	if status != 0 {
		return windows.GetLastError()
	}
	return nil
}

func (t *WintrustData) release() {
	t.Union = 0
	t.fileInfo, t.catInfo, t.pins = nil, nil, nil
}

// WintrustSignatureSettings structure can be used to specify the signatures on a file.
type WintrustSignatureSettings struct {
	Size                uint32
	Index               uint32
	Flags               uint32
	SecondarySignatures uint32
	SignatureIndex      uint32
	CryptoPolicy        uintptr // pointer to CERT_STRONG_SIGN_PARA structure
}

// WintrustFileInfo structure is used when calling WinVerifyTrust to verify an individual file.
type WintrustFileInfo struct {
	Size         uint32
	FilePath     *uint16 // file path to be verified
	FileHandle   uintptr // file handle to open file
	KnownSubject *windows.GUID
}

// WintrustCatalogInfo structure is used when calling WinVerifyTrust to verify a member of a Microsoft catalog.
type WintrustCatalogInfo struct {
	Size            uint32
	CatalogVersion  uint32
	CatalogFilePath uintptr
	MemberTag       uintptr
	MemberFilePath  uintptr
	MemberFile      windows.Handle
	FileHash        uintptr
	FileHashSize    uint32
	CatalogContext  uintptr
	CatalogAdmin    windows.Handle
}

// ErrNoCatalog is returned when no catalog contains the file's hash.
var ErrNoCatalog = errors.New("file is not catalog-signed")

// CatalogInfo mirrors the native CATALOG_INFO: DWORD cbStruct + WCHAR[MAX_PATH] (524 bytes).
// This structure is used by the CryptCatalogInfoFromContext function.
type CatalogInfo struct {
	Size uint32
	Name [windows.MAX_PATH]uint16
}

// CatalogFile returns the full path to the catalog file.
func (c *CatalogInfo) CatalogFile() string {
	return windows.UTF16ToString(c.Name[:])
}

var isWintrustDLLFound bool
var once sync.Once

// IsWintrustFound indicates if the Wintrust DLL is present in the system.
func IsWintrustFound() bool {
	once.Do(func() {
		isWintrustDLLFound = modwintrust.Load() == nil
		if !isWintrustDLLFound {
			log.Warn("unable to find wintrust.dll library. This will lead to " +
				"PE objects signature verification to be skipped possibly " +
				"causing false positive samples in detection rules relying on " +
				"module signature filter fields")
		}
	})
	return isWintrustDLLFound
}

// Cat represents the catalog that acts as a digital signature
// for an arbitrary collection of files. A catalog file contains
// a collection of cryptographic hashes, or thumbprints. Each thumbprint
// corresponds to a file that is included in the collection.
type Cat struct {
	admin       windows.Handle
	catalog     windows.Handle
	file        *os.File
	catalogFile *os.File
	catalogInfo CatalogInfo

	hash []byte
	size uint32
}

const initialHashBufSize uint32 = 32 // SHA-1 is 20, SHA-256 is 32; start at 32

// NewCatalog creates an instance of the catalog with default hash size.
// The Cat hands interior pointers (admin handle, hash size, CATALOG_INFO) to
// native code, so it must live on the heap rather than in the stack frame of
// an inlining caller.
//
//go:noinline
func NewCatalog() *Cat {
	return &Cat{size: initialHashBufSize, hash: make([]byte, initialHashBufSize)}
}

// Open opens the catalog and acquires the hash for the given file. If the
// file is catalog-signed, a valid catalog handle is stored internally. The
// file belongs to the caller and has to stay open until the catalog is closed.
func (c *Cat) Open(f *os.File) error {
	// acquire handle to a catalog administrator context
	if err := CryptCatalogAdminAcquireContext(&c.admin, nil, nil, 0, 0); err != nil {
		return err
	}
	c.file = f

	// calculate file hash
	err := CryptCatalogAdminCalcHashFromFileHandle(c.admin, f.Fd(), &c.size, &c.hash[0], 0)
	if err == windows.ERROR_INSUFFICIENT_BUFFER {
		// reallocate with the size the API asked for, rewind and retry
		c.hash = make([]byte, c.size)
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return err
		}
		err = CryptCatalogAdminCalcHashFromFileHandle(c.admin, f.Fd(), &c.size, &c.hash[0], 0)
	}
	if err != nil {
		return err
	}
	if c.size == 0 || int(c.size) > len(c.hash) {
		return errors.New("invalid catalog hash size")
	}

	// enumerate catalogs that contain the hash; none means not catalog-signed. This
	// opens the catalog, which every user can hold back
	canceled := LimitFileWait(func() {
		c.catalog = CryptCatalogAdminEnumCatalogFromHash(c.admin, &c.hash[0], c.size, 0, nil)
	})
	if c.catalog == 0 {
		if canceled {
			return ErrFileHeld
		}
		return ErrNoCatalog
	}

	c.catalogInfo.Size = uint32(unsafe.Sizeof(c.catalogInfo)) // 524
	if err := CryptCatalogInfoFromContext(c.catalog, &c.catalogInfo, 0); err != nil {
		return err
	}
	// nobody can hold back a file that is open already, so WinVerifyTrust won't wait
	c.catalogFile, err = OpenFile(c.catalogInfo.CatalogFile())
	return err
}

// IsCatalogSigned determines if the file is catalog-signed.
func (c *Cat) IsCatalogSigned() bool {
	return c.catalog != 0 && c.catalogInfo.CatalogFile() != ""
}

// Verify verifies the signature of the given file against the catalog.
func (c *Cat) Verify(filename string) (SignatureStatus, error) {
	if c.file == nil {
		return SignatureNotTrusted, errors.New("catalog is not opened")
	}
	defer runtime.KeepAlive(c.file)
	trust := NewWintrustData(WtdChoiceCatalog)
	defer trust.Close()
	return trust.VerifyCatalog(
		c.file.Fd(), filename, c.admin, c.catalogInfo.CatalogFile(), c.hash, c.size,
	)
}

// certKey is the cache key for parsed cert per catalog file. Keyed by path, size and modification time.
type certKey struct {
	path        string
	size, mtime int64
}

// certEntry is the outcome of parsing a catalog certificate.
type certEntry struct {
	cert    *Cert
	err     error
	expires time.Time // zero for successes, which only age out of the LRU
}

const (
	certsLRUSize = 1024
	// certErrTTL bounds how long a failure to parse a catalog is remembered.
	certErrTTL = 5 * time.Minute
)

var (
	catalogGroup     singleflight.Group
	catalogCertCache = expirable.NewLRU[certKey, *certEntry](certsLRUSize, nil, time.Hour)

	pkcs7ParseMu sync.Mutex
)

// ParsePKCS7 parses the DER/BER encoded PKCS#7 package. It is the single
// goroutine-safe wrapper around pkcs7.Parse for the whole process: the archived
// go.mozilla.org/pkcs7 is not concurrency-safe, so every caller must go through
// this mutex rather than keeping a lock of its own next to a direct call.
//
// A panic is reported as an error. Returning the zero values instead would hand
// the caller a nil *PKCS7 with a nil error, and the next field access on it
// would fault somewhere unrelated to the real cause.
func ParsePKCS7(data []byte) (p7 *pkcs7.PKCS7, err error) {
	pkcs7ParseMu.Lock()
	defer pkcs7ParseMu.Unlock()

	defer func() {
		if r := recover(); r != nil {
			p7, err = nil, fmt.Errorf("panic in PKCS#7 parsing: %v", r)
		}
	}()

	return pkcs7.Parse(data)
}

func lookupCert(k certKey) (*certEntry, bool) {
	e, ok := catalogCertCache.Get(k)
	if !ok {
		return nil, false
	}
	// failures carry a deadline shorter than the LRU TTL
	if !e.expires.IsZero() && time.Now().After(e.expires) {
		catalogCertCache.Remove(k)
		return nil, false
	}
	return e, true
}

func parseCatalogCert(f *os.File, size int64) (*Cert, error) {
	crt, err := io.ReadAll(io.NewSectionReader(f, 0, size))
	if err != nil {
		return nil, err
	}
	pkcs, err := ParsePKCS7(crt)
	if err != nil {
		return nil, err
	}

	if len(pkcs.Signers) == 0 {
		return nil, errors.New("catalog has no signers")
	}
	signer := pkcs.Signers[0].IssuerAndSerialNumber
	if signer.SerialNumber == nil {
		return nil, errors.New("catalog signer has no serial number")
	}

	for _, cert := range pkcs.Certificates {
		if cert.SerialNumber != nil &&
			cert.SerialNumber.Cmp(signer.SerialNumber) == 0 &&
			libytes.Equal(cert.RawIssuer, signer.IssuerName.FullBytes) {
			return NewCert(cert), nil
		}
	}
	return nil, errors.New("catalog signer certificate not found")
}

// ParseCertificate parses the catalog certificate.
func (c *Cat) ParseCertificate() (*Cert, error) {
	fi, err := c.catalogFile.Stat()
	if err != nil {
		return nil, err
	}

	size := fi.Size()
	mtime := fi.ModTime().Unix()
	key := certKey{strings.ToLower(c.catalogInfo.CatalogFile()), size, mtime}

	if e, ok := lookupCert(key); ok {
		return e.cert, e.err
	}

	v, _ := catalogGroup.Do(fmt.Sprint(key), func() (any, error) {
		if e, ok := lookupCert(key); ok {
			return e, e.err
		}
		cert, err := parseCatalogCert(c.catalogFile, size)
		e := &certEntry{cert: cert, err: err}
		if err != nil {
			var pathErr *fs.PathError
			if errors.As(err, &pathErr) {
				return e, nil // I/O failure is not cached
			}
			e.expires = time.Now().Add(certErrTTL)
		}
		catalogCertCache.Add(key, e)
		return e, nil
	})

	e := v.(*certEntry)
	return e.cert, e.err
}

func (c *Cat) Close() error {
	if c.catalogFile != nil {
		defer c.catalogFile.Close()
	}
	if c.admin != 0 {
		defer CryptCatalogAdminReleaseContext(c.admin, 0)
	}
	if c.admin != 0 && c.catalog != 0 {
		return CryptCatalogAdminReleaseCatalogContext(c.admin, c.catalog, 0)
	}
	return nil
}

// Cert represents certificate information embedded in the PE or catalog.
type Cert struct {
	// NotBefore specifies the certificate won't be valid before this timestamp.
	NotBefore time.Time `json:"not_before"`

	// NotAfter specifies the certificate won't be valid after this timestamp.
	NotAfter time.Time `json:"not_after"`

	// Issuer represents the certificate authority (CA) that charges customers to issue
	// certificates for them.
	Issuer string `json:"issuer"`

	// Subject indicates the subject of the certificate is the entity its public key is associated
	// with (i.e. the "owner" of the certificate).
	Subject string `json:"subject"`

	// SerialNumber represents the serial number MUST be a positive integer assigned
	// by the CA to each certificate. It MUST be unique for each certificate issued by
	// a given CA (i.e., the issuer name and serial number identify a unique certificate).
	// CAs MUST force the serialNumber to be a non-negative integer.
	// For convenience, we convert the big int to string.
	SerialNumber string `json:"serial_number"`
}

// formatPkixName renders a pkix.Name as "C, ST, L, O, CN".
func formatPkixName(name pkix.Name) string {
	var formattedName string
	if len(name.Country) > 0 {
		formattedName = name.Country[0]
	}

	if len(name.Province) > 0 {
		formattedName += ", " + name.Province[0]
	}

	if len(name.Locality) > 0 {
		formattedName += ", " + name.Locality[0]
	}

	if len(name.Organization) > 0 {
		formattedName += ", " + name.Organization[0]
	}

	formattedName += ", " + name.CommonName

	return formattedName
}

// NewCert builds the certificate info from the X.509 certificate.
func NewCert(cert *x509.Certificate) *Cert {
	return &Cert{
		SerialNumber: hex.EncodeToString(cert.SerialNumber.Bytes()),
		NotAfter:     cert.NotAfter,
		NotBefore:    cert.NotBefore,
		Issuer:       formatPkixName(cert.Issuer),
		Subject:      formatPkixName(cert.Subject),
	}
}

// Marshal writes certificate info into a raw buffer.
func (c *Cert) Marshal() []byte {
	b := make([]byte, 0)

	before := make([]byte, 0)
	before = c.NotBefore.AppendFormat(before, time.RFC3339Nano)
	b = append(b, bytes.WriteUint16(uint16(len(before)))...)
	b = append(b, before...)

	after := make([]byte, 0)
	after = c.NotAfter.AppendFormat(after, time.RFC3339Nano)
	b = append(b, bytes.WriteUint16(uint16(len(after)))...)
	b = append(b, after...)

	b = append(b, bytes.WriteUint16(uint16(len(c.SerialNumber)))...)
	b = append(b, c.SerialNumber...)
	b = append(b, bytes.WriteUint16(uint16(len(c.Subject)))...)
	b = append(b, c.Subject...)
	b = append(b, bytes.WriteUint16(uint16(len(c.Issuer)))...)
	b = append(b, c.Issuer...)

	return b
}

// Unmarshal decodes cert info from the raw buffer. This method
// assumes the certificate structure size was already read.
func (c *Cert) Unmarshal(b []byte, offset, certSize uint32) error {
	if certSize > uint32(len(b)) {
		return fmt.Errorf("invalid PE cert size. Got %d but max buffer size is %d", certSize, len(b))
	}

	// read not before
	l := bytes.ReadUint16(b[26+offset:])
	buf := b[28+offset:]
	offset += uint32(l)
	if len(buf) > 0 {
		c.NotBefore, _ = time.Parse(time.RFC3339Nano, string((*[1<<30 - 1]byte)(unsafe.Pointer(&buf[0]))[:l:l]))
	}

	// read not after
	l = bytes.ReadUint16(b[28+offset:])
	buf = b[30+offset:]
	offset += uint32(l)
	if len(buf) > 0 {
		c.NotAfter, _ = time.Parse(time.RFC3339Nano, string((*[1<<30 - 1]byte)(unsafe.Pointer(&buf[0]))[:l:l]))
	}

	// read serial
	l = bytes.ReadUint16(b[30+offset:])
	buf = b[32+offset:]
	offset += uint32(l)
	c.SerialNumber = string((*[1<<30 - 1]byte)(unsafe.Pointer(&buf[0]))[:l:l])

	// read subject
	l = bytes.ReadUint16(b[32+offset:])
	buf = b[34+offset:]
	offset += uint32(l)
	c.Subject = string((*[1<<30 - 1]byte)(unsafe.Pointer(&buf[0]))[:l:l])

	// read issuer
	l = bytes.ReadUint16(b[34+offset:])
	buf = b[36+offset:]
	c.Issuer = string((*[1<<30 - 1]byte)(unsafe.Pointer(&buf[0]))[:l:l])

	return nil
}
