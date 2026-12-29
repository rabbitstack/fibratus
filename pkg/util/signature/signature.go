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

package signature

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"expvar"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang/groupcache/singleflight"
	"github.com/rabbitstack/fibratus/pkg/sys"
	log "github.com/sirupsen/logrus"
)

// requestQueueSize is the signature request input channel size
const requestQueueSize = 2048

// urgentQueueSize bounds the requests of callers that wait for the result.
// There is one such caller per event handler or consumer.
const urgentQueueSize = 64

// maxInlineChecks bounds the number of signature checks that can run
// concurrently on caller goroutines when the request queue is saturated.
const maxInlineChecks = 2

var signatureAsyncRequestDrops = expvar.NewInt("signature.async.request.drops")

var signatureCiCount = expvar.NewInt("signature.ci.count")

var signatureCount = expvar.NewInt("signature.count")

var signatureCheckErrors = expvar.NewMap("signature.check.errors")

var signatureCacheHits = expvar.NewInt("signature.cache.hits")

var signatureCacheMisses = expvar.NewInt("signature.cache.misses")

var signatureEvictions = expvar.NewInt("signature.evictions")

var signatureInvalidations = expvar.NewMap("signature.invalidations")

var signatureCertParseErrors = expvar.NewMap("signature.cert.parse.errors")

var signatureAsyncRequestDeduped = expvar.NewInt("signature.async.request.deduped")

// Key stores the attributes used for mapping the executable/DLL to its signature info.
type Key struct {
	// Path is the normalized NT device path of the executable/DLL file.
	Path string

	// ImageSize is the mapped image size from IMAGE_INFO. Free discriminator.
	// Distinguishes builds with identical timestamps (rare but possible
	// with reproducible builds or timestamp stripping).
	ImageSize uint64

	// CheckSum is PE optional header checksum. Included when non-zero.
	// Many debug/internal builds leave this as 0.
	CheckSum uint32

	// TimeDateStamp is the PE optional header attribute. Written by the
	// linker and changes on every rebuild.
	TimeDateStamp uint32
}

func (k Key) String() string {
	var b bytes.Buffer
	b.Grow(len(k.Path) + 16)

	b.WriteString(k.Path)
	b.Write(binary.LittleEndian.AppendUint32(nil, k.CheckSum))
	b.Write(binary.LittleEndian.AppendUint64(nil, k.ImageSize))
	b.Write(binary.LittleEndian.AppendUint32(nil, k.TimeDateStamp))

	return hex.EncodeToString(b.Bytes())
}

// IsDegenerate returns true when the key lacks enough entropy to be
// a reliable discriminator. In this case fall through to a synchronous
// inline check rather than risking a stale cache hit.
func (k Key) IsDegenerate() bool {
	return k.TimeDateStamp == 0 && k.CheckSum == 0
}

// MakeKey produces a new signature store key.
func MakeKey(path string, imageSize uint64, checksum, timeDateStamp uint32) Key {
	return Key{
		Path:          strings.ToLower(path),
		ImageSize:     imageSize,
		CheckSum:      checksum,
		TimeDateStamp: timeDateStamp,
	}
}

// Request contains the data necessary for querying the module signature info.
type Request struct {
	Key      Key
	Response chan<- *Signature // caller can optionally wait
}

// signature is the signature of one build of the file. The path is known from the store.
type signature struct {
	imageSize     uint64
	checkSum      uint32
	timeDateStamp uint32
	sig           *Signature
}

func (s *signature) is(key Key) bool {
	return s.timeDateStamp == key.TimeDateStamp && s.checkSum == key.CheckSum && s.imageSize == key.ImageSize
}

// Signatures manages and caches DLL and executable signatures.
type Signatures struct {
	// signatures are grouped by the path, so the signatures of the changed file are
	// found without going through all of them. The path rarely has more than one.
	signatures map[string][]signature

	requests chan Request
	urgent   chan Request // somebody waits for the result
	certs    chan Request

	mux    sync.RWMutex
	purger *time.Ticker

	group singleflight.Group

	// inline bounds concurrent checks run on caller goroutines
	inline chan struct{}

	// pending tracks keys that are enqueued or being checked
	pending sync.Map

	stop chan struct{}
}

var sigs *Signatures
var once sync.Once

// sigTTL maximum time for the signature to remain in the
// internal store before it is purged.
var sigTTL = 10 * time.Minute

// heldTTL is how long the signature remains in the store if
// another program held back the file or its catalog.
var heldTTL = 10 * time.Second

// GetSignatures creates a new signatures singleton.
func GetSignatures() *Signatures {
	once.Do(func() {
		sigs = newSignatures()
	})

	return sigs
}

// InitStore eagerly initializes the signature store and its worker pool.
func InitStore() {
	once.Do(func() {
		sigs = newSignatures()
	})
}

func newSignatures() *Signatures {
	sigs = &Signatures{
		signatures: make(map[string][]signature, 512),
		purger:     time.NewTicker(time.Minute),
		requests:   make(chan Request, requestQueueSize),
		urgent:     make(chan Request, urgentQueueSize),
		certs:      make(chan Request, requestQueueSize),
		inline:     make(chan struct{}, maxInlineChecks),
		stop:       make(chan struct{}),
	}

	workerCount := 2
	if runtime.NumCPU() >= 16 {
		workerCount = 4
	}
	for range workerCount {
		go sigs.runWorker()
	}

	go sigs.runGC()

	return sigs
}

// Close shuts down the GC and worker goroutines. Call during graceful shutdown.
func (s *Signatures) Close() {
	s.purger.Stop()
	close(s.stop)
}

// DoRequest submits a signature check and blocks until the result is ready.
// Use this when the caller must make an allow/deny decision such as
// in the field accessors.
func (s *Signatures) DoRequest(key Key) *Signature {
	if key.IsDegenerate() {
		// degenerate keys bypass the cache entirely. We still want
		// LockOSThread on a worker, so route through the channel.
		// Fall through to the channel path below.
	} else {
		// hot path returns immediately if the signature is already resolved
		if sig := s.get(key); sig != nil {
			if sig.IsTrusted() && !sig.HasCertificate() && !sig.certTried.Load() {
				select {
				case s.certs <- Request{Key: key}:
				default:
				}
			}
			return sig
		}
	}

	ch := make(chan *Signature, 1)
	select {
	case s.urgent <- Request{Key: key, Response: ch}:
	default:
		// queue full: fall back to inline check rather than
		// dropping a decision that has a security consequence.
		// Also, bound concurrent inline checks with a semaphore
		signatureAsyncRequestDrops.Add(1)
		select {
		case s.inline <- struct{}{}:
			defer func() { <-s.inline }()
		case <-s.stop:
			return newUncheckedSignature(key.Path)
		}
		return s.resolve(key)
	}
	r := <-ch
	return r
}

// DoRequestAsync submits a fire-and-forget signature check. The callback
// returns immediately and the result lands in the cache when ready.
// This is useful for the module-load hot path where we don't need
// to block the event.
func (s *Signatures) DoRequestAsync(key Key) {
	if s.contains(key) {
		return
	}

	if _, loaded := s.pending.LoadOrStore(key, struct{}{}); loaded {
		signatureAsyncRequestDeduped.Add(1)
		return
	}

	select {
	case s.requests <- Request{Key: key}:
	default:
		s.pending.Delete(key) // release the claim so a later event can retry
		// drop rather than block the event processing thread
		signatureAsyncRequestDrops.Add(1)
	}
}

// GetSignature retrieves the signature by the key. If
// the signature exists, its accessed timestamp is updated
// to prevent it being purged by the gc. If the signature is
// not found in the store, this method returns nil.
func (s *Signatures) GetSignature(key Key) *Signature {
	return s.get(key)
}

// RemoveSignature removes the signature from the store for the specified path.
func (s *Signatures) RemoveSignature(path string) {
	p := strings.ToLower(path)

	// most of the changed files have no signature in the store
	s.mux.RLock()
	_, ok := s.signatures[p]
	s.mux.RUnlock()
	if !ok {
		return
	}

	s.mux.Lock()
	n := int64(len(s.signatures[p]))
	delete(s.signatures, p)
	s.mux.Unlock()

	signatureCount.Add(-n)
	signatureInvalidations.Add(p, n)
}

// PutSignature puts the signature where the signature type and level are
// typically attributed to trusted signatures. For this reason, we can skip
// WinTrust verification and directly proceed to certificate parsing.
func (s *Signatures) PutSignature(key Key, sigType Type, sigLevel Level) {
	if s.contains(key) {
		return
	}

	s.put(key, newSignature(key.Path, sigType, sigLevel))
	s.pending.Delete(key)
	signatureCount.Add(1)
	signatureCiCount.Add(1)

	select {
	case s.certs <- Request{Key: key}:
	default:
	}
}

// get is the shared read path. RLock allows many concurrent readers.
// The keepalive write is atomic so we never need to upgrade to a write lock.
func (s *Signatures) get(key Key) *Signature {
	sig := s.peek(key)
	if sig != nil {
		sig.keepalive() // atomic write, no lock needed
		signatureCacheHits.Add(1)
	}
	return sig
}

// peek looks up the signature without touching the access timestamp
// or the hit counter.
func (s *Signatures) peek(key Key) *Signature {
	s.mux.RLock()
	defer s.mux.RUnlock()
	entries := s.signatures[key.Path]
	for i := range entries {
		if entries[i].is(key) {
			return entries[i].sig
		}
	}
	return nil
}

// put stores the signature and replaces the one with the same key.
func (s *Signatures) put(key Key, sig *Signature) {
	s.mux.Lock()
	defer s.mux.Unlock()
	entries := s.signatures[key.Path]
	for i := range entries {
		if entries[i].is(key) {
			entries[i].sig = sig
			return
		}
	}
	s.signatures[key.Path] = append(entries, signature{key.ImageSize, key.CheckSum, key.TimeDateStamp, sig})
}

// contains returns true if the signature with the given key exists in the store.
// If the signature doesn't exist, this method returns false.
func (s *Signatures) contains(key Key) bool {
	return s.get(key) != nil
}

// resolve returns the cached signature for the key, or verifies the
// module and stores the result. Concurrent callers for the same key
// share a single verification. The call blocks until the result is
// available.
func (s *Signatures) resolve(key Key) *Signature {
	if sig := s.get(key); sig != nil {
		s.pending.Delete(key)
		return sig
	}

	// singleflight.Do ensures that if N goroutines miss the same key
	// concurrently, only one of them does the PE/catalog work, while the
	// rest block and share the result. This is critical during process
	// startup when many threads load the same DLL simultaneously
	v, _ := s.group.Do(key.String(), func() (any, error) {
		// previous flight may have finished just before this one started
		if sig := s.peek(key); sig != nil {
			return sig, nil
		}

		sig := newUncheckedSignature(key.Path)
		err := sig.check()
		if err != nil {
			signatureCheckErrors.Add(err.Error(), 1)
		}
		if errors.Is(err, sys.ErrFileHeld) {
			// holding back a file for a moment must not make it look unsigned for long
			time.AfterFunc(heldTTL, func() { s.RemoveSignature(key.Path) })
		}

		// store and count once per check, not once per sharer
		s.put(key, sig)
		signatureCount.Add(1)
		signatureCacheMisses.Add(1)

		s.pending.Delete(key)
		return sig, nil
	})

	return v.(*Signature)
}

func (s *Signatures) runWorker() {
	// pin this goroutine to its OS thread for the lifetime of the worker.
	// WinVerifyTrust has COM STA thread affinity and all calls must happen
	// on a thread where CoInitializeEx has been called.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	for {
		// The rule engine holds up all events while it waits. Its requests
		// overtake the modules that are checked in advance.
		select {
		case req := <-s.urgent:
			s.processRequest(req)
			continue
		default:
		}
		select {
		case req := <-s.urgent:
			s.processRequest(req)
		case req := <-s.requests:
			s.processRequest(req)
		case req := <-s.certs:
			sig := s.get(req.Key)
			// the rule that needs the certificate may have been faster
			if sig == nil || sig.certTried.Load() {
				continue
			}
			sig.LoadCert()
		case <-s.stop:
			return
		}
	}
}

func (s *Signatures) processRequest(req Request) {
	sign := s.resolve(req.Key)
	if req.Response != nil {
		req.Response <- sign
	}
}

// gc removes entries that have not been accessed within sigTTL.
// It reads the accessed timestamp via an atomic load, so it does not
// need to hold the write lock while computing ages.
func (s *Signatures) runGC() {
	for {
		select {
		case <-s.purger.C:
			s.gcSignatures()
		case <-s.stop:
			return
		}
	}
}

func (s *Signatures) gcSignatures() {
	now := time.Now()
	expired := func(sig signature) bool { return now.Sub(sig.sig.lastAccessed()) > sigTTL }

	// collect stale paths under a read lock to minimize write-lock hold time
	s.mux.RLock()
	var stale []string
	for path, entries := range s.signatures {
		if slices.ContainsFunc(entries, expired) {
			stale = append(stale, path)
		}
	}
	s.mux.RUnlock()

	if len(stale) == 0 {
		return
	}

	s.mux.Lock()
	for _, path := range stale {
		// re-check under the write lock: the entry may have been
		// refreshed between the RUnlock above and this Lock
		entries := s.signatures[path]
		fresh := slices.DeleteFunc(entries, expired)
		if len(fresh) == 0 {
			delete(s.signatures, path)
		} else {
			s.signatures[path] = fresh
		}
		if n := int64(len(entries) - len(fresh)); n > 0 {
			log.Debugf("evicting signature for %s", path)
			signatureCount.Add(-n)
			signatureEvictions.Add(n)
		}
	}
	s.mux.Unlock()
}

// check determines if the executable image or DLL is signed and trusted.
// It first parses the PE security directory to look for the signature
// information. If the certificate is not embedded inside the PE object
// then this method will try to locate the hash in the catalog file.
// If the signature is not present, this function returns ErrNoSignature
// error. On the contrary, the signature chain trust is verified and
// the catalog certificates are parsed.
func (s *Signature) check() error {
	if s == nil {
		return ErrNilSignature
	}

	f, err := sys.OpenFile(s.Path)
	if err != nil {
		return err
	}
	defer f.Close()

	// check if the signature is embedded in PE
	signed, cert, err := parseSecurityDirectory(f)
	if err != nil {
		return err
	}

	if signed {
		s.setExists()
		s.setType(TypeEmbedded)
		s.setCert(cert)
		if !sys.IsWintrustFound() {
			return ErrWintrustUnavailable
		}
		return s.verifyFile(f)
	}

	if !sys.IsWintrustFound() {
		return ErrWintrustUnavailable
	}

	// maybe the signature is in the catalog?
	catalog := sys.NewCatalog()
	defer catalog.Close()
	err = catalog.Open(f)
	if errors.Is(err, sys.ErrFileHeld) {
		return err
	}
	if err != nil || !catalog.IsCatalogSigned() {
		return ErrNoSignature
	}
	s.setExists()
	s.setType(TypeCatalogCached)

	if err := s.verifyCatalog(catalog); err != nil {
		return err
	}
	cert, err = catalog.ParseCertificate()
	if err != nil {
		signatureCertParseErrors.Add(err.Error(), 1)
		return err
	}
	s.setCert(cert)

	return nil
}
