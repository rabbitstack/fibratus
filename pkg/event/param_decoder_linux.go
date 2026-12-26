//go:build linux

/*
 * Copyright 2026 by Nedim Sabic Sabic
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

package event

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"unicode"

	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/pkg/event/params"
	"golang.org/x/sys/unix"
)

// ErrShortBuffer is reported when a read would go past the end of the
// event buffer. It is sticky. Once set, every subsequent read is a no-op
// that returns the zero value, so callers can check Err() once at the end.
var ErrShortBuffer = errors.New("event buffer too short")

// Cursor tracks the read position inside a raw event record and advances
// it as fields are consumed.
type Cursor struct {
	r    *ebpf.EventRecord
	off  uint16
	size uint16 // total length of the record
	err  error

	family uint16 // address family of the current socket
	path   string // the last path
}

// NewCursor returns a cursor positioned at the given offset of the record.
func NewCursor(r *ebpf.EventRecord, off uint16) *Cursor {
	c := new(Cursor)
	c.Reset(r, off)
	return c
}

// Reset rebinds the cursor to a new record so a single Cursor can be pooled
// and reused across events without allocating.
func (c *Cursor) Reset(r *ebpf.EventRecord, off uint16) {
	*c = Cursor{r: r, off: off, size: r.Header.Len}
	if off > c.size {
		c.fail()
	}
}

// Offset returns the current position.
func (c *Cursor) Offset() uint16 { return c.off }

// Remaining returns how many bytes are left in the record.
func (c *Cursor) Remaining() uint16 { return c.size - c.off }

// Err returns the first error encountered, if any.
func (c *Cursor) Err() error { return c.err }

// need reports whether n more bytes are available, flagging the cursor
// as failed otherwise.
func (c *Cursor) need(n uint16) bool {
	if c.err != nil {
		return false
	}
	if n > c.size-c.off {
		c.fail()
		return false
	}
	return true
}

func (c *Cursor) fail() {
	if c.err == nil {
		c.err, c.off = ErrShortBuffer, c.size
	}
}

// U16 reads an unsigned 16-bit integer.
func (c *Cursor) U16() uint16 {
	if !c.need(2) {
		return 0
	}
	v := c.r.ReadUint16(c.off)
	c.off += 2
	return v
}

// U32 reads an unsigned 32-bit integer.
func (c *Cursor) U32() uint32 {
	if !c.need(4) {
		return 0
	}
	v := c.r.ReadUint32(c.off)
	c.off += 4
	return v
}

// U64 reads an unsigned 64-bit integer.
func (c *Cursor) U64() uint64 {
	if !c.need(8) {
		return 0
	}
	v := c.r.ReadUint64(c.off)
	c.off += 8
	return v
}

// I32 reads a signed 32-bit integer.
func (c *Cursor) I32() int32 { return int32(c.U32()) }

// Bytes reads the next n bytes. The result aliases the record.
func (c *Cursor) Bytes(n uint16) []byte {
	if !c.need(n) {
		return nil
	}
	b := c.r.ReadBytes(c.off, n)
	c.off += n
	return b
}

// Str reads a NUL-terminated string.
func (c *Cursor) Str() string {
	if !c.need(1) {
		return ""
	}
	s, next := c.r.ReadString(c.off)
	c.off = next
	return s
}

// Strs reads a sequence of NUL-terminated strings preceded by its uint16 size.
func (c *Cursor) Strs() []string {
	off := c.off
	if n := c.U16(); !c.need(n) {
		return nil
	}
	s, next := c.r.ReadStrings(off)
	c.off = next
	return s
}

// The types of the DNS records whose data is an address. All others have text.
const (
	dnsTypeA    = 1
	dnsTypeAAAA = 28
)

// DNSAnswers reads the data of a sequence of DNS records preceded by its uint16 size.
func (c *Cursor) DNSAnswers() []string {
	n := c.U16()
	if !c.need(n) {
		return nil
	}
	var answers []string
	records := Cursor{r: c.r, off: c.off, size: c.off + n}
	for records.Remaining() > 0 {
		typ := records.U16()
		data := records.Bytes(records.U16())
		if records.Err() != nil {
			c.fail()
			return nil
		}
		switch typ {
		case dnsTypeA, dnsTypeAAAA:
			answers = append(answers, net.IP(data).String())
		default:
			answers = append(answers, printable(data))
		}
	}
	c.off += n
	return answers
}

// printable returns the text without control characters. It comes from the network, so
// it must not be able to mess with the terminals and logs it ends up in.
func printable(text []byte) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, string(text))
}

// Release drops the reference to the record so a pooled cursor does not
// keep the event buffer alive.
func (c *Cursor) Release() { *c = Cursor{} }

// ParamDecoder parses parameters from the event record.
type ParamDecoder struct {
	cur Cursor
}

var decoderPool = sync.Pool{
	New: func() any { return new(ParamDecoder) },
}

// AcquireDecoder borrows a decoder from the pool.
func AcquireDecoder() *ParamDecoder {
	return decoderPool.Get().(*ParamDecoder)
}

// Release resets the cursor state.
func (d *ParamDecoder) Release() { d.cur.Release() }

// ReleaseDecoder returns a decoder to the pool. The decoder must not be
// used afterwards.
func ReleaseDecoder(d *ParamDecoder) {
	d.Release()
	decoderPool.Put(d)
}

// Decode reads the event parameter schema and drives the decoding with the
// cursor-based position tracking.
func (d *ParamDecoder) Decode(r *ebpf.EventRecord, e *Event) error {
	if !e.Type.IsKnown() {
		return errors.New("invalid event type")
	}

	schema := table[e.Type].Params
	if len(schema) == 0 {
		return fmt.Errorf("parameters schema not defined for event type %s", e.Type)
	}

	d.cur.Reset(r, ebpf.ParamsOffset)

	for i := range schema {
		p := &schema[i]
		if p.FromRecord != nil {
			e.Params.Set(i, p.FromRecord(r))
			continue
		}
		v := d.read(p.WireFormat)
		if err := d.cur.Err(); err != nil {
			return err
		}
		if p.Optional && isZero(v) {
			continue
		}
		e.Params.Set(i, v)
	}

	return nil
}

// read consumes the value with the given format. The null value is returned if
// the parameter is absent.
func (d *ParamDecoder) read(format params.WireFormat) params.Value {
	c := &d.cur
	switch format {
	case params.WireU16:
		return params.U16(c.U16())
	case params.WireU32:
		return params.U32(c.U32())
	case params.WireU64:
		return params.U64(c.U64())
	case params.WireI32:
		return params.I32(c.I32())
	case params.WireOptI32:
		if v := c.I32(); v >= 0 {
			return params.I64(int64(v))
		}
	case params.WireString:
		if s := c.Str(); s != "" {
			return params.Str(s)
		}
	case params.WirePath:
		if s := c.Str(); s != "" {
			if c.r.Header.Flags&ebpf.FlagUserPath != 0 {
				s = filepath.Clean(s)
			}
			c.path = s
			return params.Str(s)
		}
	case params.WireLinkTarget:
		if s := c.Str(); s != "" {
			if !filepath.IsAbs(s) {
				return params.Str(filepath.Join(filepath.Dir(c.path), s))
			}
			return params.Str(filepath.Clean(s))
		}
	case params.WireStrings:
		return params.Str(strings.Join(c.Strs(), " "))
	case params.WireFamily:
		c.family = c.U16()
		return params.U16(c.family)
	case params.WireIP:
		switch c.family {
		case unix.AF_INET:
			return params.IPv4LE(c.U32())
		case unix.AF_INET6:
			return params.IPAddr(c.Bytes(16))
		}
	case params.WirePort:
		switch c.family {
		case unix.AF_INET, unix.AF_INET6:
			return params.U16(c.U16())
		}
	case params.WireDNSAnswers:
		if answers := c.DNSAnswers(); len(answers) > 0 {
			return params.StrSlice(answers)
		}
	}
	return params.Value{}
}

// isZero reports whether the value is the number zero or the unspecified address.
func isZero(v params.Value) bool {
	if v.Kind() == params.KindIP {
		return v.IP().IsUnspecified()
	}
	return v.Uint64() == 0
}
