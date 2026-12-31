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
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/rabbitstack/fibratus/pkg/event/params"
	"github.com/rabbitstack/fibratus/pkg/sys/etw"
	"github.com/rabbitstack/fibratus/pkg/util/va"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

func buildBuf(parts ...any) []byte {
	var b bytes.Buffer
	for _, p := range parts {
		switch v := p.(type) {
		case []byte:
			b.Write(v)
		case string:
			u := append(utf16.Encode([]rune(v)), 0)
			_ = binary.Write(&b, binary.LittleEndian, u)
		default:
			_ = binary.Write(&b, binary.LittleEndian, v)
		}
	}
	return b.Bytes()
}

func newTestCursor(buf []byte) *Cursor {
	if len(buf) == 0 {
		// initEventRecord indexes buf[0]; with no data the record is never
		// touched because need() fails first
		return NewCursor(nil, 0)
	}
	return NewCursor(initEventRecord(0, 0, buf), uint16(len(buf)))
}

func TestCursorScalars(t *testing.T) {
	buf := []byte{
		0xAB,
		0x34, 0x12,
		0x78, 0x56, 0x34, 0x12,
		0xF0, 0xDE, 0xBC, 0x9A, 0x78, 0x56, 0x34, 0x12,
	}
	c := newTestCursor(buf)

	assert.Equal(t, uint16(15), c.Remaining())
	assert.Equal(t, uint8(0xAB), c.U8())
	assert.Equal(t, uint16(1), c.Offset())
	assert.Equal(t, uint16(0x1234), c.U16())
	assert.Equal(t, uint16(3), c.Offset())
	assert.Equal(t, uint32(0x12345678), c.U32())
	assert.Equal(t, uint16(7), c.Offset())
	assert.Equal(t, uint64(0x123456789ABCDEF0), c.U64())
	assert.Equal(t, uint16(15), c.Offset())
	assert.Equal(t, uint16(0), c.Remaining())
	assert.NoError(t, c.Err())
}

func TestCursorEmptyBuffer(t *testing.T) {
	c := newTestCursor(nil)
	assert.Equal(t, uint16(0), c.Remaining())
	assert.Equal(t, uint8(0), c.U8())
	assert.ErrorIs(t, c.Err(), ErrShortBuffer)
}

func TestCursorShortReads(t *testing.T) {
	tests := []struct {
		name string
		size int
		read func(c *Cursor) any
		zero any
	}{
		{"U8", 0, func(c *Cursor) any { return c.U8() }, uint8(0)},
		{"U16", 1, func(c *Cursor) any { return c.U16() }, uint16(0)},
		{"U32", 3, func(c *Cursor) any { return c.U32() }, uint32(0)},
		{"U64", 7, func(c *Cursor) any { return c.U64() }, uint64(0)},
		{"Ansi", 0, func(c *Cursor) any { return c.Ansi() }, ""},
		{"UTF16", 1, func(c *Cursor) any { return c.UTF16() }, ""},
		{"UTF16Trailer", 1, func(c *Cursor) any { return c.UTF16Trailer() }, ""},
		{"NTUnicode", 1, func(c *Cursor) any { return c.NTUnicode() }, ""},
		{"SID", 0, func(c *Cursor) any { return c.SID(false) }, []byte(nil)},
		{"Bytes", 3, func(c *Cursor) any { return c.Bytes(4) }, []byte(nil)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestCursor(make([]byte, tt.size))
			assert.Equal(t, tt.zero, tt.read(c))
			assert.ErrorIs(t, c.Err(), ErrShortBuffer)
			assert.Equal(t, uint16(0), c.Offset(), "offset must not move on a failed read")
		})
	}
}

func TestCursorErrorIsSticky(t *testing.T) {
	c := newTestCursor([]byte{1, 2, 3, 4, 5})

	require.Equal(t, uint32(0x04030201), c.U32())
	require.NoError(t, c.Err())

	// only one byte left, a U16 must fail
	assert.Equal(t, uint16(0), c.U16())
	assert.ErrorIs(t, c.Err(), ErrShortBuffer)
	off := c.Offset()

	// even though one byte is still available, every later read is a no-op
	assert.Equal(t, uint8(0), c.U8())
	assert.Equal(t, uint32(0), c.U32())
	assert.Nil(t, c.Bytes(1))
	c.Skip(1)
	assert.Equal(t, off, c.Offset())
	assert.ErrorIs(t, c.Err(), ErrShortBuffer)
}

func TestCursorSeek(t *testing.T) {
	c := newTestCursor([]byte{10, 20, 30, 40})

	c.Seek(2)
	assert.Equal(t, uint8(30), c.U8())

	// seeking back is allowed
	c.Seek(0)
	assert.Equal(t, uint8(10), c.U8())

	// seeking to exactly size is legal (nothing left to read)
	c.Seek(4)
	assert.Equal(t, uint16(0), c.Remaining())
	assert.NoError(t, c.Err())

	// past the end is not
	c.Seek(5)
	assert.ErrorIs(t, c.Err(), ErrShortBuffer)
	assert.Equal(t, uint16(4), c.Offset())
}

func TestCursorSkip(t *testing.T) {
	c := newTestCursor([]byte{1, 2, 3, 4, 5, 6})
	c.Skip(0)
	assert.Equal(t, uint16(0), c.Offset())
	c.Skip(4)
	assert.Equal(t, uint16(4), c.Offset())
	assert.Equal(t, uint8(5), c.U8())
	c.Skip(2) // only 1 left
	assert.ErrorIs(t, c.Err(), ErrShortBuffer)
	assert.Equal(t, uint16(5), c.Offset())
}

func TestCursorAlign(t *testing.T) {
	tests := []struct {
		name    string
		start   uint16
		align   uint16
		want    uint16
		wantErr bool
	}{
		{"already aligned", 8, 8, 8, false},
		{"offset 1 to 8", 1, 8, 8, false},
		{"offset 7 to 8", 7, 8, 8, false},
		{"offset 9 to 8", 9, 8, 16, false},
		{"offset 3 to 4", 3, 4, 4, false},
		{"offset 0", 0, 8, 0, false},
		{"align 1 is a no-op", 5, 1, 5, false},
		{"align 0 is a no-op", 5, 0, 5, false},
		{"padding past the end", 17, 8, 17, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newTestCursor(make([]byte, 20))
			c.Seek(tt.start)
			require.NoError(t, c.Err())
			c.Align(tt.align)
			assert.Equal(t, tt.want, c.Offset())
			if tt.wantErr {
				assert.ErrorIs(t, c.Err(), ErrShortBuffer)
			} else {
				assert.NoError(t, c.Err())
			}
		})
	}
}

func TestCursorNetworkSendV4(t *testing.T) {
	buf := []byte{
		160, 48, 0, 0,
		28, 0, 0, 0,
		172, 64, 148, 235,
		192, 168, 1, 44,
		1, 187, 240, 112,
		106, 198, 40, 0,
		107, 198, 40, 0,
		0, 0, 0, 0,
		0, 0, 0, 0,
	}
	c := newTestCursor(buf)

	assert.Equal(t, uint32(12448), c.U32())
	assert.Equal(t, uint32(28), c.U32())
	assert.Equal(t, "172.64.148.235", net.IP(c.Bytes(4)).String())
	assert.Equal(t, "192.168.1.44", net.IP(c.Bytes(4)).String())
	// ports are in network byte order
	assert.Equal(t, uint16(443), binary.BigEndian.Uint16(c.Bytes(2)))
	assert.Equal(t, uint16(61552), binary.BigEndian.Uint16(c.Bytes(2)))

	assert.Equal(t, uint16(20), c.Offset())
	assert.Equal(t, uint16(16), c.Remaining())
	c.Skip(c.Remaining())
	assert.Equal(t, uint16(0), c.Remaining())
	assert.NoError(t, c.Err())
}

func TestCursorNetworkRecvV6(t *testing.T) {
	buf := []byte{
		8, 20, 0, 0,
		127, 0, 0, 0,
		255, 2, 0, 0,
		0, 0, 0, 0,
		0, 0, 0, 0,
		0, 0, 0, 12,
		254, 128, 0, 0,
		0, 0, 0, 0,
		0, 0, 0, 0,
		0, 0, 0, 1, 7, 108,
		221, 221, 0, 0, 0, 0,
		0, 0, 0, 0,
	}
	c := newTestCursor(buf)

	assert.Equal(t, uint32(5128), c.U32())
	assert.Equal(t, uint32(127), c.U32())
	assert.Equal(t, "ff02::c", net.IP(c.Bytes(16)).String())
	assert.Equal(t, "fe80::1", net.IP(c.Bytes(16)).String())
	assert.Equal(t, uint16(1900), binary.BigEndian.Uint16(c.Bytes(2)))
	assert.Equal(t, uint16(56797), binary.BigEndian.Uint16(c.Bytes(2)))
	assert.Equal(t, uint16(8), c.Remaining())
	assert.NoError(t, c.Err())
}

// Layout taken from TestDecodeNetwork/Connect (ConnectTCPv4).
func TestCursorNetworkConnectV4Truncated(t *testing.T) {
	buf := []byte{
		160, 48, 0, 0,
		0, 0, 0, 0,
		151, 101, 193, 91,
		192, 168, 1, 44,
		1, 187, 241, 235,
		0, 0, 1, 0,
		255, 255, 0, 0,
		8, 0, 9, 0,
		0, 0, 0, 0,
		0, 0, 0, 0,
	}
	c := newTestCursor(buf)
	assert.Equal(t, uint32(12448), c.U32())
	c.Skip(4)
	assert.Equal(t, "151.101.193.91", net.IP(c.Bytes(4)).String())

	// a truncated copy of the same record must fail cleanly
	short := newTestCursor(buf[:10])
	short.Skip(8)
	assert.Nil(t, short.Bytes(4))
	assert.ErrorIs(t, short.Err(), ErrShortBuffer)
}

func TestCursorFileCreate(t *testing.T) {
	const path = `\Device\HarddiskVolume3\WINDOWS\AppCompat\Programs\Amcache.hve`
	buf := buildBuf(
		uint64(0xffffd78d965e07c8), // irp
		uint64(0xffffd78d920b6650), // file object
		uint32(6536),               // tid
		uint32(0x03008024),         // create options
		uint32(128),                // attributes
		uint32(0),                  // share access
		path,
	)
	c := newTestCursor(buf)

	assert.Equal(t, uint64(0xffffd78d965e07c8), c.U64())
	assert.Equal(t, uint64(0xffffd78d920b6650), c.U64())
	assert.Equal(t, uint32(6536), c.U32())
	assert.Equal(t, uint32(0x03008024), c.U32())
	assert.Equal(t, uint32(128), c.U32())
	assert.Equal(t, uint32(0), c.U32())
	assert.Equal(t, path, c.UTF16())
	assert.Equal(t, uint16(0), c.Remaining(), "cursor must advance past the NUL terminator")
	assert.NoError(t, c.Err())
}

func TestCursorUTF16MultipleStrings(t *testing.T) {
	c := newTestCursor(buildBuf("first", "", "third", uint8(0x7F)))

	assert.Equal(t, "first", c.UTF16())
	assert.Equal(t, "", c.UTF16())
	assert.Equal(t, "third", c.UTF16())
	assert.Equal(t, uint8(0x7F), c.U8())
	assert.NoError(t, c.Err())
}

func TestCursorUTF16Trailer(t *testing.T) {
	const path = `\Device\HarddiskVolume3\Windows\System32\CatRoot\foo.cat`
	buf := buildBuf(uint64(0xffffb58b9e124750), path)
	c := newTestCursor(buf)

	assert.Equal(t, uint64(0xffffb58b9e124750), c.U64())
	assert.Equal(t, path, c.UTF16Trailer())
	assert.Equal(t, uint16(0), c.Remaining(), "trailer consumes everything up to the end")
	assert.Equal(t, uint16(len(buf)), c.Offset())
	assert.NoError(t, c.Err())
}

func TestCursorAnsi(t *testing.T) {
	c := newTestCursor([]byte{'a', 'b', 'c', 0, 'x', 0, 0xFF})

	assert.Equal(t, "abc", c.Ansi())
	assert.Equal(t, uint16(4), c.Offset())
	assert.Equal(t, "x", c.Ansi())
	assert.Equal(t, uint16(6), c.Offset())
	assert.Equal(t, uint8(0xFF), c.U8())
	assert.NoError(t, c.Err())
}

func TestCursorSID(t *testing.T) {
	// S-1-5-18 (LocalSystem): revision 1, 1 sub-authority, NT authority, sub-authority 18
	sid := []byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}
	c := newTestCursor(append(append([]byte{}, sid...), 0xAA))

	got := c.SID(false)
	assert.Equal(t, sid, got)
	assert.Equal(t, uint16(len(sid)), c.Offset())
	assert.Equal(t, uint8(0xAA), c.U8())
	assert.NoError(t, c.Err())
}

func TestCursorBytesAreCopied(t *testing.T) {
	c := newTestCursor([]byte{1, 2, 3, 4})

	b := c.Bytes(4)
	require.Equal(t, []byte{1, 2, 3, 4}, b)
	b[0] = 99

	// scribbling over the returned slice must not touch the event buffer
	c.Seek(0)
	assert.Equal(t, []byte{1, 2, 3, 4}, c.Bytes(4))
}

func TestCursorBytesZeroLength(t *testing.T) {
	c := newTestCursor([]byte{1})
	b := c.Bytes(0)
	assert.Empty(t, b)
	assert.NoError(t, c.Err())
	assert.Equal(t, uint16(0), c.Offset())
}

func TestCursorBytesU16(t *testing.T) {
	t.Run("length prefixed", func(t *testing.T) {
		c := newTestCursor(buildBuf(uint16(3), []byte{7, 8, 9}, uint8(1)))
		assert.Equal(t, []byte{7, 8, 9}, c.BytesU16())
		assert.Equal(t, uint16(5), c.Offset())
		assert.Equal(t, uint8(1), c.U8())
		assert.NoError(t, c.Err())
	})
	t.Run("zero length", func(t *testing.T) {
		c := newTestCursor(buildBuf(uint16(0), uint8(1)))
		assert.Nil(t, c.BytesU16())
		assert.NoError(t, c.Err())
		assert.Equal(t, uint16(2), c.Offset())
	})
	t.Run("length exceeds buffer", func(t *testing.T) {
		c := newTestCursor(buildBuf(uint16(10), []byte{1, 2}))
		assert.Nil(t, c.BytesU16())
		assert.ErrorIs(t, c.Err(), ErrShortBuffer)
	})
	t.Run("missing length", func(t *testing.T) {
		c := newTestCursor([]byte{5})
		assert.Nil(t, c.BytesU16())
		assert.ErrorIs(t, c.Err(), ErrShortBuffer)
	})
}

func TestCursorAddresses(t *testing.T) {
	addrs := []va.Address{0xfffff805bdfe0c94, 0xfffff805bde589af, 0x7ffd09724514, 0x7ff6249225e3}
	buf := buildBuf(uint64(250273540393), uint32(3852), uint32(7584))
	for _, a := range addrs {
		buf = append(buf, buildBuf(uint64(a))...)
	}
	c := newTestCursor(buf)

	assert.Equal(t, uint64(250273540393), c.U64())
	assert.Equal(t, uint32(3852), c.U32())
	assert.Equal(t, uint32(7584), c.U32())

	var cs va.Callstack
	got := c.Addresses(cs)
	assert.Equal(t, addrs, got)
	assert.Equal(t, uint16(0), c.Remaining())
	assert.NoError(t, c.Err())
}

func TestCursorReset(t *testing.T) {
	c := newTestCursor([]byte{1, 2})
	c.v6 = true
	c.U32() // fails
	require.Error(t, c.Err())

	r := initEventRecord(0, 0, []byte{9, 8, 7, 6})
	c.Reset(r, 4)

	assert.NoError(t, c.Err())
	assert.False(t, c.v6)
	assert.Equal(t, uint16(0), c.Offset())
	assert.Equal(t, uint16(4), c.Remaining())
	assert.Equal(t, uint32(0x06070809), c.U32())
	assert.NoError(t, c.Err())
}

func TestCursorRelease(t *testing.T) {
	c := newTestCursor([]byte{1, 2, 3, 4})
	c.U16()
	c.Release()

	assert.Nil(t, c.r)
	assert.Equal(t, uint16(0), c.Offset())
	assert.Equal(t, uint16(0), c.Remaining())
	assert.NoError(t, c.Err())

	// a released cursor must fail safely instead of dereferencing the nil record
	assert.NotPanics(t, func() { _ = c.U8() })
	assert.ErrorIs(t, c.Err(), ErrShortBuffer)
}

func TestCursorPooledReuse(t *testing.T) {
	c := NewCursor(nil, 0)
	for i := 0; i < 3; i++ {
		buf := buildBuf(uint32(i), "x")
		c.Reset(initEventRecord(0, 0, buf), uint16(len(buf)))
		assert.Equal(t, uint32(i), c.U32())
		assert.Equal(t, "x", c.UTF16())
		assert.NoError(t, c.Err())
		c.Release()
	}
}

func TestCursorScalarReadsDoNotAllocate(t *testing.T) {
	buf := make([]byte, 15)
	r := initEventRecord(0, 0, buf)
	c := NewCursor(r, uint16(len(buf)))

	allocs := testing.AllocsPerRun(100, func() {
		c.Reset(r, uint16(len(buf)))
		_ = c.U8()
		_ = c.U16()
		_ = c.U32()
		_ = c.U64()
	})
	assert.Zero(t, allocs)
}

func TestCursorOffsetOverflow(t *testing.T) {
	c := NewCursor(nil, 0xFFFF)
	c.Skip(2)
	require.NoError(t, c.Err())

	c.Skip(0xFFFF)
	assert.ErrorIs(t, c.Err(), ErrShortBuffer)
	assert.Equal(t, uint16(2), c.Offset())
}

func stackWalkBuf(addrs []va.Address) []byte {
	buf := buildBuf(uint64(250273540393), uint32(3852), uint32(7584))
	for _, a := range addrs {
		buf = append(buf, buildBuf(uint64(a))...)
	}
	return buf
}

func TestCursorAddressesFullStackWalk(t *testing.T) {
	addrs := []va.Address{
		0xfffff805bdfe0c94, 0xfffff805bde589af, 0xfffff805bdf22f86, 0xfffff80550ff6d24,
		0xfffff8054f82baaf, 0xfffff8054f82b1a0, 0xfffff8054f8968e0, 0xfffff805bdfa953b,
		0xfffff805bdfa94b3, 0xfffff805be49a83b, 0xfffff805be4988da, 0xfffff805be4965e3,
		0xfffff805be49cac4, 0xfffff805be2bd955,
		0x7ffd09724514, 0x7ffd0619331f, 0x7ff6248a6069, 0x7ff62492256d, 0x7ff6249225e3,
	}
	buf := stackWalkBuf(addrs)
	c := newTestCursor(buf)
	c.Skip(16)

	var cs va.Callstack
	got := c.Addresses(cs)

	assert.Equal(t, addrs, got)
	assert.Equal(t, uint16(16+19*8), c.Offset())
	assert.Equal(t, uint16(0), c.Remaining())
	assert.NoError(t, c.Err())
}

func TestCursorAddressesNoFrames(t *testing.T) {
	c := newTestCursor(stackWalkBuf(nil))
	c.Skip(16)

	var cs va.Callstack
	got := c.Addresses(cs)

	assert.Empty(t, got)
	assert.Equal(t, uint16(16), c.Offset())
	assert.NoError(t, c.Err())
}

func TestCursorAddressesReusesPooledSlice(t *testing.T) {
	addrs := []va.Address{0xfffff805bdfe0c94, 0x7ff6249225e3}
	c := newTestCursor(stackWalkBuf(addrs))
	c.Skip(16)

	cs := make(va.Callstack, 0, 32)
	got := c.Addresses(cs)

	require.Equal(t, addrs, got)
	assert.Same(t, &cs[:1][0], &got[0], "returned slice must share the pooled backing array")
}

func TestCursorAddressesAfterError(t *testing.T) {
	c := newTestCursor(stackWalkBuf([]va.Address{0xfffff805bdfe0c94}))
	c.Skip(100) // fails
	require.ErrorIs(t, c.Err(), ErrShortBuffer)

	var cs va.Callstack
	assert.Nil(t, c.Addresses(cs))
	assert.Equal(t, uint16(0), c.Offset())
	assert.ErrorIs(t, c.Err(), ErrShortBuffer)
}

func TestCursorAddressesPastDeclaredSize(t *testing.T) {
	addrs := []va.Address{0xfffff805bdfe0c94, 0xfffff805bde589af, 0x7ffd09724514, 0x7ff6249225e3}
	buf := stackWalkBuf(addrs)
	r := initEventRecord(0, 0, buf)

	// only the header and the first two frames are declared
	c := NewCursor(r, 16+2*8)
	c.Skip(16)

	var cs va.Callstack
	assert.Nil(t, c.Addresses(cs))
	assert.ErrorIs(t, c.Err(), ErrShortBuffer)
	assert.LessOrEqual(t, c.Offset(), uint16(16+2*8), "offset must never pass the declared size")
}

func TestDecodeRegistry(t *testing.T) {
	var tests = []struct {
		name       string
		buf        []byte
		assertions func(t *testing.T, e *Event)
	}{
		{name: "RegSetValue",
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 3, e.Params.Len())
				assert.Equal(t, "StartTime", e.Params.GetStringByName(params.RegValue))
				assert.Equal(t, uint32(0), e.Params.GetUint32ByName(params.NTStatus))
				assert.Equal(t, uint64(0xffffde0e05e45330), e.Params.GetUint64ByName(params.RegKCB))
			},
			buf: []byte{
				116, 104, 52, 53, 29, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
				48, 83, 228, 5, 14, 222, 255, 255,
				83, 0, 116, 0, 97, 0, 114, 0, 116, 0, 84, 0, 105, 0,
				109, 0, 101, 0, 0, 0},
		},
		{
			name: "RegCreateKey",
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 3, e.Params.Len())
				assert.Equal(t, `Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\Capabilities`, e.Params.GetStringByName(params.RegPath))
				assert.Equal(t, uint32(0), e.Params.GetUint32ByName(params.NTStatus))
				assert.Equal(t, uint64(0xffffb58b742ff990), e.Params.GetUint64ByName(params.RegKCB))
			},
			buf: []byte{
				248, 104, 16, 11, 5, 0, 0, 0,
				0, 0, 0, 0, 0, 0, 0, 0,
				144, 249, 47, 116, 139, 181, 255, 255,
				83, 0, 111, 0, 102, 0, 116, 0,
				119, 0, 97, 0, 114, 0, 101, 0,
				92, 0,
				77, 0, 105, 0, 99, 0, 114, 0, 111, 0, 115, 0,
				111, 0, 102, 0, 116, 0,
				92, 0,
				87, 0, 105, 0, 110, 0, 100, 0, 111, 0, 119, 0,
				115, 0,
				92, 0,
				67, 0, 117, 0, 114, 0, 114, 0, 101, 0, 110, 0,
				116, 0, 86, 0, 101, 0, 114, 0, 115, 0, 105, 0,
				111, 0, 110, 0,
				92, 0,
				67, 0, 97, 0, 112, 0, 97, 0, 98, 0, 105, 0,
				108, 0, 105, 0, 116, 0, 121, 0,
				65, 0, 99, 0, 99, 0, 101, 0, 115, 0, 115, 0,
				77, 0, 97, 0, 110, 0, 97, 0, 103, 0, 101, 0,
				114, 0,
				92, 0,
				67, 0, 97, 0, 112, 0, 97, 0, 98, 0, 105, 0,
				108, 0, 105, 0, 116, 0, 105, 0, 101, 0, 115, 0,
				0, 0,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := initEventRecord(0, 0, tt.buf)
			typ, ok := ParseType(tt.name)
			require.True(t, ok)
			e := &Event{Type: typ, Params: NewParams(typ)}
			require.NoError(t, DecodeParams(r, e))
			tt.assertions(t, e)
		})
	}
}

func TestDecodeRegSetValueInternal(t *testing.T) {
	buf := []byte{
		224, 238, 210, 196, 139, 181, 255, 255,
		0, 0, 0, 0,
		1, 0, 0, 0,
		108, 0, 0, 0,
		0, 0,
		85, 0, 82, 0, 73, 0, 0, 0,
		108, 0,
		92, 0,
		77, 0, 105, 0, 99, 0, 114, 0, 111, 0, 115, 0,
		111, 0, 102, 0, 116, 0,
		92, 0,
		87, 0, 105, 0, 110, 0, 100, 0, 111, 0, 119, 0,
		115, 0,
		92, 0,
		70, 0, 108, 0, 105, 0, 103, 0, 104, 0, 116, 0,
		105, 0, 110, 0, 103, 0,
		92, 0,
		79, 0, 110, 0, 101, 0,
		83, 0, 101, 0, 116, 0, 116, 0, 105, 0, 110, 0,
		103, 0, 115, 0,
		92, 0,
		82, 0, 101, 0, 102, 0, 114, 0, 101, 0, 115, 0,
		104, 0,
		67, 0, 97, 0, 99, 0, 104, 0, 101, 0,
		0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	}

	r := initEventRecord(0, 0, buf)
	e := &Event{Type: RegSetValueInternal, Params: NewParams(RegSetValueInternal)}
	require.NoError(t, DecodeParams(r, e))

	assert.Equal(t, 6, e.Params.Len())
	assert.Equal(t, "URI", e.Params.GetStringByName(params.RegValue))
	assert.Equal(t, uint32(0), e.Params.GetUint32ByName(params.NTStatus))
	assert.Equal(t, `\Microsoft\Windows\Flighting\OneSettings\RefreshCache`, e.Params.GetStringByName(params.RegData))
	assert.Equal(t, "REG_SZ", e.GetParamAsString(params.RegValueType))
	assert.Equal(t, uint64(0xffffb58bc4d2eee0), e.Params.GetUint64ByName(params.RegKeyHandle))
}

func TestDecodeFile(t *testing.T) {
	var tests = []struct {
		name       string
		opcode     uint8
		event      *Event
		buf        []byte
		assertions func(t *testing.T, e *Event)
	}{
		{
			name: "CreateFile", opcode: CreateFileID,
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 9, e.Params.Len())
				assert.Equal(t, uint64(0xffffd78d965e07c8), e.Params.GetUint64ByName(params.FileIrpPtr))
				assert.Equal(t, uint64(0xffffd78d920b6650), e.Params.GetUint64ByName(params.FileObject))
				assert.Equal(t, `\Device\HarddiskVolume3\WINDOWS\AppCompat\Programs\Amcache.hve`, e.Params.GetStringByName(params.FilePath))
				assert.Equal(t, "NORMAL", e.GetParamAsString(params.FileAttributes))
				assert.Equal(t, "SEQUENTIAL_ONLY|SYNCHRONOUS_IO_NONALERT|NO_COMPRESSION", e.GetParamAsString(params.FileCreateOptions))
				assert.Equal(t, uint32(6536), e.Params.GetTid())
				assert.Equal(t, "OPEN_IF", e.GetParamAsString(params.FileOperation))
			},
			event: &Event{Params: NewParams(CreateFile), Type: CreateFile},
			buf: []byte{
				200, 7, 94, 150, 141, 215, 255, 255,
				80, 102, 11, 146, 141, 215, 255, 255,
				136, 25, 0, 0,
				36, 128, 0, 3,
				128, 0, 0, 0,
				0, 0, 0, 0,

				92, 0,
				68, 0, 101, 0, 118, 0, 105, 0, 99, 0, 101, 0,
				92, 0,
				72, 0, 97, 0, 114, 0, 100, 0, 100, 0, 105, 0,
				115, 0, 107, 0,
				86, 0, 111, 0, 108, 0, 117, 0, 109, 0, 101, 0,
				51, 0,
				92, 0,
				87, 0, 73, 0, 78, 0, 68, 0, 79, 0, 87, 0,
				83, 0,
				92, 0,
				65, 0, 112, 0, 112, 0,
				67, 0, 111, 0, 109, 0, 112, 0, 97, 0, 116, 0,
				92, 0,
				80, 0, 114, 0, 111, 0, 103, 0, 114, 0, 97, 0,
				109, 0, 115, 0,
				92, 0,
				65, 0, 109, 0, 99, 0, 97, 0, 99, 0, 104, 0,
				101, 0, 46, 0, 104, 0, 118, 0, 101, 0,
				0, 0,
			},
		},
		{
			name: "FileOpEnd", opcode: FileOpEndID,
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 3, e.Params.Len())
				assert.Equal(t, uint64(0xffffd78d973df0f8), e.Params.GetUint64ByName(params.FileIrpPtr))
				assert.Equal(t, uint32(0), e.Params.GetUint32ByName(params.NTStatus))
				assert.Equal(t, uint64(0x28), e.Params.GetUint64ByName(params.FileExtraInfo))
			},
			event: &Event{Params: NewParams(FileOpEnd), Type: FileOpEnd},
			buf: []byte{
				248, 240, 61, 151, 141, 215, 255, 255,
				40, 0, 0, 0,
				0, 0, 0, 0,
				0, 0, 0, 0,
			},
		},
		{
			name: "MapViewOfSection", opcode: MapViewOfSectionID,
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 8, e.Params.Len())
				assert.Equal(t, uint64(0xffffb58b75fb7e10), e.Params.GetUint64ByName(params.FileKey))
				assert.Equal(t, uint64(0), e.Params.GetUint64ByName(params.FileOffset))
				assert.Equal(t, uint32(1716), e.Params.GetUint32ByName(params.ProcessID))
				assert.Equal(t, "READONLY", e.GetParamAsString(params.MemProtect))
				assert.Equal(t, "PAGEFILE", e.GetParamAsString(params.FileViewSectionType))
				assert.Equal(t, uint64(0x191ab210000), e.Params.GetUint64ByName(params.FileViewBase))
				assert.Equal(t, uint64(4096), e.Params.GetUint64ByName(params.FileViewSize))
			},
			event: &Event{Params: NewParams(MapViewOfSection), Type: MapViewOfSection},
			buf: []byte{
				0, 0, 33, 171, 145, 1, 0, 0,
				16, 126, 251, 117, 139, 181, 255, 255,
				0, 0, 0, 0, 0, 0, 193, 0,
				0, 16, 0, 0, 0, 0, 0, 0,
				0, 0, 0, 0, 0, 0, 0, 0,
				180, 6, 0, 0,
			},
		},
		{
			name: "UnmapViewOfSection", opcode: UnmapViewOfSectionID,
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 8, e.Params.Len())
				assert.Equal(t, uint64(0xffffb58bc1f91010), e.Params.GetUint64ByName(params.FileKey))
				assert.Equal(t, uint64(0), e.Params.GetUint64ByName(params.FileOffset))
				assert.Equal(t, uint32(12448), e.Params.GetUint32ByName(params.ProcessID))
				assert.Equal(t, "READWRITE", e.GetParamAsString(params.MemProtect))
				assert.Equal(t, "PAGEFILE", e.GetParamAsString(params.FileViewSectionType))
				assert.Equal(t, uint64(0x1675e410000), e.Params.GetUint64ByName(params.FileViewBase))
				assert.Equal(t, uint64(921600), e.Params.GetUint64ByName(params.FileViewSize))
			},
			event: &Event{Params: NewParams(UnmapViewOfSection), Type: UnmapViewOfSection},
			buf: []byte{
				0, 0, 65, 94, 103, 1, 0, 0,
				16, 16, 249, 193, 139, 181, 255, 255,
				0, 0, 0, 0, 0, 0, 196, 0,
				0, 16, 14, 0, 0, 0, 0, 0,
				0, 0, 0, 0, 0, 0, 0, 0,
				160, 48, 0, 0,
			},
		},
		{
			name: "SetFileInformation", opcode: SetFileInformationID,
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 6, e.Params.Len())
				assert.Equal(t, "Allocation", e.GetParamAsString(params.FileInfoClass))
				assert.Equal(t, uint64(524288), e.Params.GetUint64ByName(params.FileExtraInfo))
				assert.Equal(t, uint64(0xffffb58b80ccc180), e.Params.GetUint64ByName(params.FileKey))
				assert.Equal(t, uint64(0xffffd78d76403780), e.Params.GetUint64ByName(params.FileObject))
				assert.Equal(t, uint64(0xffffd78d9b6470f8), e.Params.GetUint64ByName(params.FileIrpPtr))
				assert.Equal(t, uint32(16404), e.Params.GetTid())
			},
			event: &Event{Params: NewParams(SetFileInformation), Type: SetFileInformation},
			buf: []byte{
				248, 112, 100, 155, 141, 215, 255, 255,
				128, 55, 64, 118, 141, 215, 255, 255,
				128, 193, 204, 128, 139, 181, 255, 255,
				0, 0, 8, 0, 0, 0, 0, 0,
				20, 64, 0, 0,
				19, 0, 0, 0,
			},
		},
		{
			name: "FsControlFile", opcode: FsControlFileID,
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 11, e.Params.Len())
				assert.Equal(t, uint32(0x900a4), e.Params.GetUint32ByName(params.IoControlCode))
				assert.Equal(t, "SET_REPARSE_POINT", e.GetParamAsString(params.IoControlName))
				assert.Equal(t, uint64(0), e.Params.GetUint64ByName(params.FileExtraInfo))
				assert.Equal(t, uint64(0xffffa38064387990), e.Params.GetUint64ByName(params.FileKey))
				assert.Equal(t, uint64(0xffffb388ae8210f0), e.Params.GetUint64ByName(params.FileObject))
				assert.Equal(t, uint64(0xffffb388a894f388), e.Params.GetUint64ByName(params.FileIrpPtr))
				assert.Equal(t, uint32(28476), e.Params.GetTid())
			},
			event: &Event{Params: NewParams(FsControlFile), Type: FsControlFile},
			buf: []byte{
				136, 243, 148, 168, 136, 179, 255, 255,
				240, 16, 130, 174, 136, 179, 255, 255,
				144, 121, 56, 100, 128, 163, 255, 255,
				0, 0, 0, 0, 0, 0, 0, 0,
				60, 111, 0, 0,
				164, 0, 9, 0,
			},
		},
		{
			name: "DeleteFile", opcode: DeleteFileID,
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 6, e.Params.Len())
				assert.Equal(t, "Disposition Extended", e.GetParamAsString(params.FileInfoClass))
				assert.Equal(t, uint64(1), e.Params.GetUint64ByName(params.FileExtraInfo))
				assert.Equal(t, uint64(0xffffb58bc5e64180), e.Params.GetUint64ByName(params.FileKey))
				assert.Equal(t, uint64(0xffffd78d9b6c7d80), e.Params.GetUint64ByName(params.FileObject))
				assert.Equal(t, uint64(0xffffd78d7c5860f8), e.Params.GetUint64ByName(params.FileIrpPtr))
				assert.Equal(t, uint32(13656), e.Params.GetTid())
			},
			event: &Event{Params: NewParams(DeleteFile), Type: DeleteFile},
			buf: []byte{
				248, 96, 88, 124, 141, 215, 255, 255,
				128, 125, 108, 155, 141, 215, 255, 255,
				128, 65, 230, 197, 139, 181, 255, 255,
				1, 0, 0, 0, 0, 0, 0, 0,
				88, 53, 0, 0,
				64, 0, 0, 0,
			},
		},
		{
			name: "CleanupFile", opcode: CleanupFileID,
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 4, e.Params.Len())
				assert.Equal(t, uint64(0xffffb58b9268d180), e.Params.GetUint64ByName(params.FileKey))
				assert.Equal(t, uint64(0xffffd78d9b4552b0), e.Params.GetUint64ByName(params.FileObject))
				assert.Equal(t, uint64(0xffffd78d7ca0b0f8), e.Params.GetUint64ByName(params.FileIrpPtr))
				assert.Equal(t, uint32(3096), e.Params.GetTid())
			},
			event: &Event{Params: NewParams(CleanupFile), Type: CleanupFile},
			buf: []byte{
				248, 176, 160, 124, 141, 215, 255, 255,
				176, 82, 69, 155, 141, 215, 255, 255,
				128, 209, 104, 146, 139, 181, 255, 255,
				24, 12, 0, 0,
			},
		},
		{
			name: "WriteFile", opcode: WriteFileID,
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 6, e.Params.Len())
				assert.Equal(t, uint64(0xffffb58b74e78b10), e.Params.GetUint64ByName(params.FileKey))
				assert.Equal(t, uint64(0xffffd78d6970ae80), e.Params.GetUint64ByName(params.FileObject))
				assert.Equal(t, uint64(0xffffd78d9a786a08), e.Params.GetUint64ByName(params.FileIrpPtr))
				assert.Equal(t, uint32(392), e.Params.GetTid())
				assert.Equal(t, uint64(573440), e.Params.GetUint64ByName(params.FileOffset))
				assert.Equal(t, uint32(81920), e.Params.GetUint32ByName(params.FileIoSize))
			},
			event: &Event{Params: NewParams(WriteFile), Type: WriteFile},
			buf: []byte{
				0, 192, 8, 0, 0, 0, 0, 0,
				8, 106, 120, 154, 141, 215, 255, 255,
				128, 174, 112, 105, 141, 215, 255, 255,
				16, 139, 231, 116, 139, 181, 255, 255,
				136, 1, 0, 0,
				0, 64, 1, 0,
				1, 10, 6, 0,
				0, 0, 0, 0,
			},
		},
		{name: "EnumDirectory", opcode: EnumDirectoryID,
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 6, e.Params.Len())
				assert.Equal(t, uint64(0xffffde0dfb917590), e.Params.GetUint64ByName(params.FileKey))
				assert.Equal(t, uint64(0xffff8084cb43c990), e.Params.GetUint64ByName(params.FileObject))
				assert.Equal(t, `git"*`, e.Params.GetStringByName(params.FileName))
				assert.Equal(t, uint64(0xffff8084da3e7788), e.Params.GetUint64ByName(params.FileIrpPtr))
				assert.Equal(t, uint32(12860), e.Params.GetTid())
			},
			event: &Event{Params: NewParams(EnumDirectory), Type: EnumDirectory},
			buf: []byte{
				136, 119, 62, 218, 132, 128, 255, 255,
				144, 201, 67, 203, 132, 128, 255, 255,
				144, 117, 145, 251, 13, 222, 255, 255,
				60, 50, 0, 0, 116, 2, 0, 0,
				79, 0, 0, 0, 0, 0, 0, 0,
				103, 0, 105, 0, 116, 0, 34, 0, 42, 0, 0, 0,
			},
		},
		{
			name: "FileRundown", opcode: FileRundownID,
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 2, e.Params.Len())
				assert.Equal(t, `\Device\HarddiskVolume3\Windows\System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\Microsoft-Windows-TerminalServices-AppServerClient-Opt-WOW64-Package~31bf3856ad364e35~wow64~~10.0.26100.8115.cat`, e.Params.GetStringByName(params.FilePath))
			},
			event: &Event{Params: NewParams(FileRundown), Type: FileRundown},
			buf: []byte{
				80, 71, 18, 158, 139, 181, 255, 255,
				92, 0, 68, 0, 101, 0, 118, 0,
				105, 0, 99, 0, 101, 0, 92, 0,
				72, 0, 97, 0, 114, 0, 100, 0,
				100, 0, 105, 0, 115, 0, 107, 0,
				86, 0, 111, 0, 108, 0, 117, 0,
				109, 0, 101, 0, 51, 0, 92, 0,
				87, 0, 105, 0, 110, 0, 100, 0,
				111, 0, 119, 0, 115, 0, 92, 0,
				83, 0, 121, 0, 115, 0, 116, 0,
				101, 0, 109, 0, 51, 0, 50, 0,
				92, 0, 67, 0, 97, 0, 116, 0,
				82, 0, 111, 0, 111, 0, 116, 0,
				92, 0,
				123, 0, 70, 0, 55, 0, 53, 0, 48, 0,
				69, 0, 54, 0, 67, 0, 51, 0, 45, 0,
				51, 0, 56, 0, 69, 0, 69, 0, 45, 0,
				49, 0, 49, 0, 68, 0, 49, 0, 45, 0,
				56, 0, 53, 0, 69, 0, 53, 0, 45, 0,
				48, 0, 48, 0, 67, 0, 48, 0, 52, 0,
				70, 0, 67, 0, 50, 0, 57, 0, 53, 0,
				69, 0, 69, 0, 125, 0,
				92, 0,
				77, 0, 105, 0, 99, 0, 114, 0, 111, 0,
				115, 0, 111, 0, 102, 0, 116, 0, 45, 0,
				87, 0, 105, 0, 110, 0, 100, 0, 111, 0,
				119, 0, 115, 0, 45, 0,
				84, 0, 101, 0, 114, 0, 109, 0, 105, 0,
				110, 0, 97, 0, 108, 0,
				83, 0, 101, 0, 114, 0, 118, 0, 105, 0,
				99, 0, 101, 0, 115, 0, 45, 0,
				65, 0, 112, 0, 112, 0, 83, 0, 101, 0,
				114, 0, 118, 0, 101, 0, 114, 0,
				67, 0, 108, 0, 105, 0, 101, 0, 110, 0,
				116, 0, 45, 0,
				79, 0, 112, 0, 116, 0, 45, 0,
				87, 0, 79, 0, 87, 0, 54, 0, 52, 0,
				45, 0,
				80, 0, 97, 0, 99, 0, 107, 0, 97, 0,
				103, 0, 101, 0,
				126, 0, 51, 0, 49, 0, 98, 0, 102, 0,
				51, 0, 56, 0, 53, 0, 54, 0, 97, 0,
				100, 0, 51, 0, 54, 0, 52, 0, 101, 0,
				51, 0, 53, 0, 126, 0,
				119, 0, 111, 0, 119, 0, 54, 0, 52, 0,
				126, 0, 126, 0,
				49, 0, 48, 0, 46, 0, 48, 0, 46, 0,
				50, 0, 54, 0, 49, 0, 48, 0, 48, 0,
				46, 0, 56, 0, 49, 0, 49, 0, 53, 0,
				46, 0,
				99, 0, 97, 0, 116, 0,
				0, 0,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := initEventRecord(tt.opcode, 0, tt.buf)
			require.NoError(t, DecodeParams(r, tt.event))
			tt.assertions(t, tt.event)
		})
	}
}

func TestDecodeFsControlCode(t *testing.T) {
	var tests = []struct {
		code       uint32
		name       string
		deviceType string
		access     string
		function   uint32
		method     string
	}{
		{0x900a4, "SET_REPARSE_POINT", "FILE_SYSTEM", "ANY", 41, "BUFFERED"},
		{0x980c8, "SET_ZERO_DATA", "FILE_SYSTEM", "WRITE", 50, "BUFFERED"},
		{0x9c040, "SET_COMPRESSION", "FILE_SYSTEM", "READ|WRITE", 16, "BUFFERED"},
		{0x940cf, "QUERY_ALLOCATED_RANGES", "FILE_SYSTEM", "READ", 51, "NEITHER"},
		{0x1400ec, "LMR_SET_LINK_TRACKING_INFORMATION", "NETWORK_FILE_SYSTEM", "ANY", 59, "BUFFERED"},
		{0x93ffc, "", "FILE_SYSTEM", "ANY", 4095, "BUFFERED"},
		{0xffffffff, "", "", "READ|WRITE", 0xfff, "NEITHER"},
	}

	for _, tt := range tests {
		t.Run(fmt.Sprintf("%#x", tt.code), func(t *testing.T) {
			buf := buildBuf(uint64(1), uint64(2), uint64(3), uint64(0), uint32(4), tt.code)
			e := &Event{Type: FsControlFile, Params: NewParams(FsControlFile)}
			require.NoError(t, DecodeParams(initEventRecord(FsControlFileID, 0, buf), e))

			assert.Equal(t, tt.code, e.Params.GetUint32ByName(params.IoControlCode))
			assert.Equal(t, tt.name, e.GetParamAsString(params.IoControlName))
			assert.Equal(t, tt.deviceType, e.GetParamAsString(params.DeviceType))
			assert.Equal(t, tt.access, e.GetParamAsString(params.IoControlAccess))
			assert.Equal(t, tt.function, e.Params.GetUint32ByName(params.IoControlFunction))
			assert.Equal(t, tt.method, e.GetParamAsString(params.IoControlMethod))
		})
	}
}

func TestDecodeProcess(t *testing.T) {
	buf := []byte{
		192, 48, 161, 124, 141, 215, 255, 255,
		124, 78, 0, 0,
		128, 52, 0, 0,
		1, 0, 0, 0,
		3, 1, 0, 0,
		0, 96, 231, 68, 3, 0, 0, 0,
		0, 0, 0, 0,
		160, 162, 152, 216, 139, 181, 255, 255,
		0, 0, 0, 0, 0, 0, 0, 0,

		1, 5, 0, 0, 0, 0, 0, 5,
		21, 0, 0, 0,
		226, 73, 191, 35, 149, 112, 61, 68,
		44, 66, 142, 178, 234, 3, 0, 0,

		99, 111, 110, 104, 111, 115, 116, 46, 101, 120, 101, 0,

		92, 0, 63, 0, 63, 0, 92, 0,
		67, 0, 58, 0, 92, 0, 87, 0, 73, 0, 78, 0, 68, 0, 79, 0, 87, 0, 83, 0,
		92, 0, 115, 0, 121, 0, 115, 0, 116, 0, 101, 0, 109, 0, 51, 0, 50, 0,
		92, 0, 99, 0, 111, 0, 110, 0, 104, 0, 111, 0, 115, 0, 116, 0, 46, 0,
		101, 0, 120, 0, 101, 0,

		32, 0, 48, 0, 120, 0, 102, 0, 102, 0, 102, 0, 102, 0, 102, 0, 102, 0, 102, 0,
		32, 0, 45, 0, 70, 0, 111, 0, 114, 0, 99, 0, 101, 0, 86, 0, 49, 0,

		0, 0, 0, 0, 0, 0, 0, 0,
	}

	r := initEventRecord(0, 0, buf)
	e := &Event{Type: CreateProcess, Params: NewParams(CreateProcess)}
	require.NoError(t, DecodeParams(r, e))

	assert.Equal(t, 11, e.Params.Len())
	assert.Equal(t, `\??\C:\WINDOWS\system32\conhost.exe 0xfffffff -ForceV1`, e.Params.GetStringByName(params.Cmdline))
	assert.Equal(t, uint64(0x344e76000), e.Params.GetUint64ByName(params.DTB))
	assert.Equal(t, uint32(0x103), e.Params.GetUint32ByName(params.ExitStatus))
	assert.Equal(t, uint64(0xffffd78d7ca130c0), e.Params.GetUint64ByName(params.ProcessObject))
	assert.Equal(t, "conhost.exe", e.Params.GetStringByName(params.ProcessName))
	assert.Equal(t, uint32(20092), e.Params.GetPid())
	assert.Equal(t, uint32(13440), e.Params.GetPpid())
	assert.Equal(t, uint32(13440), e.Params.GetUint32ByName(params.ProcessRealParentID))
	assert.Equal(t, uint32(1), e.Params.GetUint32ByName(params.SessionID))
	assert.Equal(t, "S-1-5-21-599738850-1144877205-2995667500-1002", e.GetParamAsString(params.UserSID))
}

func TestDecodeProcessInternal(t *testing.T) {
	buf := []byte{
		88, 77, 0, 0,
		13, 195, 0, 0,
		0, 0, 0, 0,

		102, 161, 153, 7, 34, 222, 220, 1,

		172, 26, 0, 0,
		11, 195, 0, 0,
		0, 0, 0, 0,

		1, 0, 0, 0,
		0, 0, 0, 0,
		2, 0, 0, 0,
		1, 0, 0, 0,
		1, 1, 0, 0,

		0, 0, 0, 16,
		0, 48, 0, 0,

		92, 0,
		68, 0, 101, 0, 118, 0, 105, 0, 99, 0, 101, 0,
		92, 0,
		72, 0, 97, 0, 114, 0, 100, 0, 100, 0, 105, 0,
		115, 0, 107, 0,
		86, 0, 111, 0, 108, 0, 117, 0, 109, 0, 101, 0,
		51, 0,
		92, 0,
		80, 0, 114, 0, 111, 0, 103, 0, 114, 0, 97, 0,
		109, 0,
		32, 0,
		70, 0, 105, 0, 108, 0, 101, 0, 115, 0,
		92, 0,
		71, 0, 105, 0, 116, 0,
		92, 0,
		109, 0, 105, 0, 110, 0, 103, 0, 119, 0, 54, 0,
		52, 0,
		92, 0,
		98, 0, 105, 0, 110, 0,
		92, 0,
		103, 0, 105, 0, 116, 0, 46, 0, 101, 0, 120, 0,
		101, 0,
		0, 0,

		95, 10, 66, 0,
		139, 104, 27, 105,

		0, 0, 0, 0, 0, 0, 0, 0,
	}

	r := initEventRecord(0, 0, buf, withVersion(4))
	e := &Event{Type: CreateProcessInternal, Params: NewParams(CreateProcessInternal)}
	require.NoError(t, DecodeParams(r, e))

	assert.Equal(t, 11, e.Params.Len())
	assert.Equal(t, `\Device\HarddiskVolume3\Program Files\Git\mingw64\bin\git.exe`, e.Params.GetStringByName(params.Exe))
	assert.Equal(t, uint64(0xc30d), e.Params.GetUint64ByName(params.ProcessSequenceNumber))
	assert.Equal(t, uint64(0xc30b), e.Params.GetUint64ByName(params.ParentProcessSequenceNumber))
	assert.Equal(t, uint32(19800), e.Params.GetPid())
	assert.Equal(t, uint32(6828), e.Params.GetPpid())
	assert.Equal(t, uint32(1), e.Params.GetUint32ByName(params.SessionID))
	assert.Equal(t, "FULL", e.GetParamAsString(params.ProcessTokenElevationType))
	assert.Equal(t, "HIGH", e.GetParamAsString(params.ProcessTokenIntegrityLevel))
	assert.True(t, e.Params.GetBoolByName(params.ProcessTokenIsElevated))
}

func TestDecodeProcessInternalOlderSchema(t *testing.T) {
	// the event schema versions lower than 3 don't report the token elevation
	// type, the elevation flag, process sequence numbers, and the mandatory label.
	// The image name directly follows the flags
	buf := buildBuf(
		uint32(19800),              // ProcessID
		uint64(0x01DCDE220799A166), // CreateTime
		uint32(6828),               // ParentProcessID
		uint32(1),                  // SessionID
		uint32(0),                  // Flags
		`\Device\HarddiskVolume3\Program Files\Git\mingw64\bin\git.exe`,
		uint32(0x00420a5f), // ImageChecksum
		uint32(0x691b688b), // TimeDateStamp
		uint64(0),
	)

	for _, version := range []uint8{0, 1, 2} {
		r := initEventRecord(0, 0, buf, withVersion(version))
		e := &Event{Type: CreateProcessInternal, Params: NewParams(CreateProcessInternal)}
		require.NoError(t, DecodeParams(r, e))

		assert.Equal(t, 6, e.Params.Len())
		assert.Equal(t, `\Device\HarddiskVolume3\Program Files\Git\mingw64\bin\git.exe`, e.Params.GetStringByName(params.Exe))
		assert.Equal(t, uint32(19800), e.Params.GetPid())
		assert.Equal(t, uint32(6828), e.Params.GetPpid())
		assert.Equal(t, uint32(1), e.Params.GetUint32ByName(params.SessionID))
		assert.False(t, e.Params.Contains(params.ProcessSequenceNumber))
		assert.False(t, e.Params.Contains(params.ParentProcessSequenceNumber))
		assert.False(t, e.Params.Contains(params.ProcessTokenElevationType))
		assert.False(t, e.Params.Contains(params.ProcessTokenIsElevated))
		assert.False(t, e.Params.Contains(params.ProcessTokenIntegrityLevel))
		assert.Empty(t, e.GetParamAsString(params.ProcessTokenIntegrityLevel))
	}
}

func TestDecodeProcessRundownInternal(t *testing.T) {
	const exe = `\Device\HarddiskVolume3\Windows\explorer.exe`
	mandatoryLabel := []byte{1, 1, 0, 0, 0, 0, 0, 16, 0, 48, 0, 0}

	// the rundown event has its own schema versions, and reports the sequence
	// numbers and the token attributes since the version 1
	recent := buildBuf(
		uint32(19800),              // ProcessID
		uint64(0x40ee1),            // ProcessSequenceNumber
		uint64(0x01DCDE220799A166), // CreateTime
		uint32(6828),               // ParentProcessID
		uint64(0x3fff0),            // ParentProcessSequenceNumber
		uint32(1),                  // SessionID
		uint32(0),                  // Flags
		uint32(2),                  // ProcessTokenElevationType
		uint32(1),                  // ProcessTokenIsElevated
		mandatoryLabel,             // MandatoryLabel
		exe,                        // ImageName
		uint32(0), uint32(0), uint64(0),
	)
	oldest := buildBuf(
		uint32(19800),              // ProcessID
		uint64(0x01DCDE220799A166), // CreateTime
		uint32(6828),               // ParentProcessID
		uint32(1),                  // SessionID
		uint32(0),                  // Flags
		exe,                        // ImageName
		uint32(0), uint32(0), uint64(0),
	)

	for _, tt := range []struct {
		version uint8
		buf     []byte
	}{
		{0, oldest},
		{1, recent},
		{2, recent},
	} {
		t.Run(fmt.Sprintf("version %d", tt.version), func(t *testing.T) {
			r := initEventRecord(0, ProcessRundownInternalID, tt.buf, withVersion(tt.version))
			e := &Event{Type: ProcessRundownInternal, Params: NewParams(ProcessRundownInternal)}
			require.NoError(t, DecodeParams(r, e))

			assert.Equal(t, uint32(19800), e.Params.GetPid())
			assert.Equal(t, uint32(6828), e.Params.GetPpid())
			assert.Equal(t, uint32(1), e.Params.GetUint32ByName(params.SessionID))
			assert.Equal(t, exe, e.Params.GetStringByName(params.Exe))
			created := time.Date(2026, time.May, 7, 13, 4, 25, 0, time.UTC)
			assert.WithinDuration(t, created, e.Params.GetTimeByName(params.StartTime), time.Second)

			if tt.version == 0 {
				assert.Equal(t, 6, e.Params.Len())
				assert.False(t, e.Params.Contains(params.ProcessSequenceNumber))
				assert.False(t, e.Params.Contains(params.ProcessTokenIntegrityLevel))
				return
			}
			assert.Equal(t, 11, e.Params.Len())
			assert.Equal(t, uint64(0x40ee1), e.Params.GetUint64ByName(params.ProcessSequenceNumber))
			assert.Equal(t, uint64(0x3fff0), e.Params.GetUint64ByName(params.ParentProcessSequenceNumber))
			assert.Equal(t, "FULL", e.GetParamAsString(params.ProcessTokenElevationType))
			assert.Equal(t, "HIGH", e.GetParamAsString(params.ProcessTokenIntegrityLevel))
			assert.True(t, e.Params.GetBoolByName(params.ProcessTokenIsElevated))
		})
	}
}

func TestDecodeModule(t *testing.T) {
	buf := []byte{
		0, 0, 32, 9, 253, 127, 0, 0,
		0, 128, 0, 0, 0, 0, 0, 0,
		168, 21, 0, 0,
		93, 190, 0, 0,
		32, 96, 25, 187, 12, 7, 0, 0,

		0, 0, 32, 9, 253, 127, 0, 0,

		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,

		92, 0,
		68, 0, 101, 0, 118, 0, 105, 0, 99, 0, 101, 0,
		92, 0,
		72, 0, 97, 0, 114, 0, 100, 0, 100, 0, 105, 0,
		115, 0, 107, 0,
		86, 0, 111, 0, 108, 0, 117, 0, 109, 0, 101, 0,
		51, 0,
		92, 0,
		87, 0, 105, 0, 110, 0, 100, 0, 111, 0, 119, 0,
		115, 0,
		92, 0,
		83, 0, 121, 0, 115, 0, 116, 0, 101, 0, 109, 0,
		51, 0, 50, 0,
		92, 0,
		110, 0, 111, 0, 114, 0, 109, 0, 97, 0, 108, 0,
		105, 0, 122, 0, 46, 0,
		100, 0, 108, 0, 108, 0,
		0, 0,
	}

	r := initEventRecord(0, 0, buf)
	e := &Event{Type: LoadModule, Params: NewParams(LoadModule)}
	require.NoError(t, DecodeParams(r, e))

	assert.Equal(t, 9, e.Params.Len())
	assert.Equal(t, uint64(0x7ffd09200000), e.Params.GetUint64ByName(params.ModuleBase))
	assert.Equal(t, uint32(48733), e.Params.GetUint32ByName(params.ModuleCheckSum))
	assert.Equal(t, uint64(0x7ffd09200000), e.Params.GetUint64ByName(params.ModuleDefaultBase))
	assert.Equal(t, `\Device\HarddiskVolume3\Windows\System32\normaliz.dll`, e.Params.GetStringByName(params.ModulePath))
	assert.Equal(t, uint64(32768), e.Params.GetUint64ByName(params.ModuleSize))
	assert.Equal(t, uint32(5544), e.Params.GetPid())
	assert.Equal(t, "WINDOWS", e.GetParamAsString(params.ModuleSignatureLevel))
	assert.Equal(t, "FILE_VERIFIED", e.GetParamAsString(params.ModuleSignatureType))
}

func TestDecodeModuleInternal(t *testing.T) {
	buf := []byte{
		0, 0, 150, 252, 252, 127, 0, 0,
		0, 96, 8, 0, 0, 0, 0, 0,
		96, 68, 0, 0,
		231, 125, 8, 0,
		42, 234, 60, 109, 0, 0,

		150, 252, 252, 127, 0, 0,

		92, 0,
		68, 0, 101, 0, 118, 0, 105, 0, 99, 0, 101, 0,
		92, 0,
		72, 0, 97, 0, 114, 0, 100, 0, 100, 0, 105, 0,
		115, 0, 107, 0,
		86, 0, 111, 0, 108, 0, 117, 0, 109, 0, 101, 0,
		51, 0,
		92, 0,
		87, 0, 105, 0, 110, 0, 100, 0, 111, 0, 119, 0,
		115, 0,
		92, 0,
		83, 0, 121, 0, 115, 0, 116, 0, 101, 0, 109, 0,
		51, 0, 50, 0,
		92, 0,
		70, 0, 87, 0, 80, 0, 85, 0, 67, 0, 76, 0,
		78, 0, 84, 0, 46, 0,
		68, 0, 76, 0, 76, 0,
		0, 0,
	}

	r := initEventRecord(0, 0, buf)
	e := &Event{Type: LoadModuleInternal, Params: NewParams(LoadModuleInternal)}
	require.NoError(t, DecodeParams(r, e))

	assert.Equal(t, 7, e.Params.Len())
	assert.Equal(t, uint64(0x7ffcfc960000), e.Params.GetUint64ByName(params.ModuleBase))
	assert.Equal(t, uint32(556519), e.Params.GetUint32ByName(params.ModuleCheckSum))
	assert.Equal(t, uint64(0x7ffcfc960000), e.Params.GetUint64ByName(params.ModuleDefaultBase))
	assert.Equal(t, `\Device\HarddiskVolume3\Windows\System32\FWPUCLNT.DLL`, e.Params.GetStringByName(params.ModulePath))
	assert.Equal(t, uint64(548864), e.Params.GetUint64ByName(params.ModuleSize))
	assert.Equal(t, uint32(17504), e.Params.GetPid())
}

func TestDecodeOpenProcess(t *testing.T) {
	buf := []byte{
		112, 22, 0, 0,
		0, 16, 0, 0,
		0, 0, 0, 0,
	}

	r := initEventRecord(0, 0, buf)
	e := &Event{Type: OpenProcess, Params: NewParams(OpenProcess)}
	require.NoError(t, DecodeParams(r, e))

	assert.Equal(t, 4, e.Params.Len())
	assert.Equal(t, "QUERY_LIMITED_INFORMATION", e.GetParamAsString(params.DesiredAccess))
	assert.Equal(t, uint32(5744), e.Params.GetPid())
	assert.Equal(t, uint32(0), e.Params.GetUint32ByName(params.NTStatus))
}

func TestDecodeThread(t *testing.T) {
	buf := []byte{
		8, 20, 0, 0,
		228, 6, 0, 0,
		0, 128,
		128, 12, 10, 252, 255, 255,
		0, 16,
		128, 12, 10, 252, 255, 255,
		0, 0,
		16, 206, 88, 0, 0, 0, 0, 128,
		15, 206, 88, 0, 0, 0, 255, 255,
		0, 0, 0, 0,
		128, 90, 99, 9, 253, 127, 0, 0,
		0, 240, 233, 205, 88, 0, 0, 0,
		0, 0, 0, 0,
		8, 5, 2, 0,
		0, 0,
	}

	r := initEventRecord(0, 0, buf)
	e := &Event{Type: CreateThread, Params: NewParams(CreateThread)}
	require.NoError(t, DecodeParams(r, e))

	assert.Equal(t, 11, e.Params.Len())
	assert.Equal(t, uint8(2), e.Params.GetUint8ByName(params.BasePrio))
	assert.Equal(t, uint8(0), e.Params.GetUint8ByName(params.IOPrio))
	assert.Equal(t, uint8(0), e.Params.GetUint8ByName(params.PagePrio))
	assert.Equal(t, uint64(0xfffffc0a0c808000), e.Params.GetUint64ByName(params.KstackBase))
	assert.Equal(t, uint64(0xfffffc0a0c801000), e.Params.GetUint64ByName(params.KstackLimit))
	assert.Equal(t, uint32(5128), e.Params.GetPid())
	assert.Equal(t, uint32(1764), e.Params.GetTid())
	assert.Equal(t, uint64(0xf00000007ffd0963), e.Params.GetUint64ByName(params.StartAddress))
	assert.Equal(t, uint64(0x58cde9), e.Params.GetUint64ByName(params.TEB))
	assert.Equal(t, uint64(0x58ce100000), e.Params.GetUint64ByName(params.UstackBase))
	assert.Equal(t, uint64(0x58ce0f8000), e.Params.GetUint64ByName(params.UstackLimit))
}

func TestDecodeOpenThread(t *testing.T) {
	buf := []byte{
		104, 17, 0, 0,
		76, 47, 0, 0,
		255, 255, 31, 0,
		0, 0, 0, 0,
	}

	r := initEventRecord(0, 0, buf)
	e := &Event{Type: OpenThread, Params: NewParams(OpenThread)}
	require.NoError(t, DecodeParams(r, e))

	assert.Equal(t, 5, e.Params.Len())
	assert.Equal(t, "ALL_ACCESS", e.GetParamAsString(params.DesiredAccess))
	assert.Equal(t, uint32(4456), e.Params.GetPid())
	assert.Equal(t, uint32(12108), e.Params.GetTid())
	assert.Equal(t, uint32(0), e.Params.GetUint32ByName(params.NTStatus))
}

func TestDecodeSetThreadContext(t *testing.T) {
	buf := []byte{
		0, 0, 0, 0,
	}
	r := initEventRecord(0, 0, buf)
	e := &Event{Type: SetThreadContext, Params: NewParams(SetThreadContext)}
	require.NoError(t, DecodeParams(r, e))

	assert.Equal(t, 2, e.Params.Len())
	assert.Equal(t, uint32(0), e.Params.GetUint32ByName(params.NTStatus))
}

func TestDecodeCreateSymbolicLinkObject(t *testing.T) {
	buf := []byte{
		83, 0, 101, 0, 115, 0, 115, 0,
		105, 0, 111, 0, 110, 0, 0, 0,

		92, 0, 83, 0, 101, 0, 115, 0,
		115, 0, 105, 0, 111, 0, 110, 0,
		115, 0, 92, 0,
		49, 0,
		92, 0,
		65, 0, 112, 0, 112, 0,
		67, 0, 111, 0, 110, 0, 116, 0,
		97, 0, 105, 0, 110, 0, 101, 0,
		114, 0,
		78, 0, 97, 0, 109, 0, 101, 0,
		100, 0,
		79, 0, 98, 0, 106, 0, 101, 0,
		99, 0, 116, 0, 115, 0,
		92, 0,

		83, 0, 45, 0,
		49, 0, 45, 0,
		49, 0, 53, 0, 45, 0,
		50, 0, 45, 0,
		49, 0, 54, 0, 48, 0, 57, 0,
		52, 0, 55, 0, 51, 0, 55, 0,
		57, 0, 56, 0, 45, 0,
		49, 0, 50, 0, 51, 0, 49, 0,
		57, 0, 50, 0, 51, 0, 48, 0,
		49, 0, 55, 0, 45, 0,
		54, 0, 56, 0, 52, 0, 50, 0,
		54, 0, 56, 0, 49, 0, 53, 0,
		51, 0, 45, 0,
		52, 0, 50, 0, 54, 0, 56, 0,
		53, 0, 49, 0, 52, 0, 51, 0,
		50, 0, 56, 0, 45, 0,
		56, 0, 56, 0, 50, 0, 55, 0,
		55, 0, 51, 0, 54, 0, 52, 0,
		54, 0, 45, 0,
		50, 0, 55, 0, 54, 0, 48, 0,
		53, 0, 56, 0, 53, 0, 55, 0,
		55, 0, 51, 0, 45, 0,
		49, 0, 55, 0, 54, 0, 48, 0,
		57, 0, 51, 0, 56, 0, 49, 0,
		53, 0, 55, 0,
		0, 0,

		1, 0,
		15, 0,
		0, 0, 0, 0,
	}

	r := initEventRecord(0, 0, buf)
	e := &Event{Type: CreateSymbolicLinkObject, Params: NewParams(CreateSymbolicLinkObject)}
	require.NoError(t, DecodeParams(r, e))

	assert.Equal(t, 5, e.Params.Len())
	assert.Equal(t, "DELETE|READ_CONTROL|WRITE_DAC|WRITE_OWNER", e.GetParamAsString(params.DesiredAccess))
	assert.Equal(t, "Session", e.GetParamAsString(params.LinkSource))
	assert.Equal(t, `\Sessions\1\AppContainerNamedObjects\S-1-15-2-1609473798-1231923017-684268153-4268514328-882773646-2760585773-1760938157`, e.GetParamAsString(params.LinkTarget))
	assert.Equal(t, uint32(0), e.Params.GetUint32ByName(params.NTStatus))
}

func TestDecodeStackWalk(t *testing.T) {
	buf := []byte{
		41, 41, 119, 69, 58, 0, 0, 0,
		12, 15, 0, 0,
		160, 29, 0, 0,

		148, 12, 254, 189, 5, 248, 255, 255,
		175, 137, 229, 189, 5, 248, 255, 255,
		134, 47, 242, 189, 5, 248, 255, 255,
		36, 109, 255, 80, 5, 248, 255, 255,
		175, 186, 130, 79, 5, 248, 255, 255,
		160, 177, 130, 79, 5, 248, 255, 255,
		224, 104, 137, 79, 5, 248, 255, 255,
		59, 149, 250, 189, 5, 248, 255, 255,
		179, 148, 250, 189, 5, 248, 255, 255,
		59, 168, 73, 190, 5, 248, 255, 255,
		218, 136, 73, 190, 5, 248, 255, 255,
		227, 101, 73, 190, 5, 248, 255, 255,
		196, 202, 73, 190, 5, 248, 255, 255,
		85, 217, 43, 190, 5, 248, 255, 255,

		20, 69, 114, 9, 253, 127, 0, 0,
		31, 51, 25, 6, 253, 127, 0, 0,
		105, 96, 138, 36, 246, 127, 0, 0,
		109, 37, 146, 36, 246, 127, 0, 0,
		227, 37, 146, 36, 246, 127, 0, 0,
	}

	r := initEventRecord(0, 0, buf)
	e := &Event{Type: StackWalk, Params: NewParams(StackWalk)}
	require.NoError(t, DecodeParams(r, e))

	assert.Equal(t, 4, e.Params.Len())
	assert.Equal(t, uint64(250273540393), e.Params.GetUint64ByName(params.CallstackTimestamp))
	assert.Equal(t, uint32(3852), e.Params.GetPid())
	assert.Equal(t, uint32(7584), e.Params.GetTid())
	addrs := []va.Address{0xfffff805bdfe0c94, 0xfffff805bde589af, 0xfffff805bdf22f86, 0xfffff80550ff6d24, 0xfffff8054f82baaf, 0xfffff8054f82b1a0, 0xfffff8054f8968e0, 0xfffff805bdfa953b, 0xfffff805bdfa94b3, 0xfffff805be49a83b, 0xfffff805be4988da, 0xfffff805be4965e3, 0xfffff805be49cac4, 0xfffff805be2bd955, 0x7ffd09724514, 0x7ffd0619331f, 0x7ff6248a6069, 0x7ff62492256d, 0x7ff6249225e3}
	assert.Equal(t, va.Callstack(addrs), e.Params.GetAddressesByName(params.Callstack))
}

func TestDecodeMemory(t *testing.T) {
	buf := []byte{
		0, 176, 27, 242, 110, 2, 0, 0,
		0, 16, 0, 0, 0, 0, 0, 0,
		112, 13, 0, 0,
		0, 16, 0, 0,
	}

	r := initEventRecord(0, 0, buf)
	e := &Event{Type: VirtualAlloc, Params: NewParams(VirtualAlloc)}
	require.NoError(t, DecodeParams(r, e))

	assert.Equal(t, 4, e.Params.Len())
	assert.Equal(t, uint32(3440), e.Params.GetPid())
	assert.Equal(t, uint64(4096), e.Params.GetUint64ByName(params.MemRegionSize))
	assert.Equal(t, uint64(0x26ef21bb000), e.Params.GetUint64ByName(params.MemBaseAddress))
	assert.Equal(t, "COMMIT", e.GetParamAsString(params.MemAllocType))
}

func TestDecodeNetwork(t *testing.T) {
	var tests = []struct {
		name       string
		opcode     uint8
		buf        []byte
		providerID windows.GUID
		assertions func(t *testing.T, e *Event)
	}{
		{
			name: "Send", opcode: SendV4ID,
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 7, e.Params.Len())
				assert.Equal(t, "172.64.148.235", e.GetParamAsString(params.NetDIP))
				assert.Equal(t, uint16(443), e.Params.GetUint16ByName(params.NetDport))
				assert.Equal(t, "192.168.1.44", e.GetParamAsString(params.NetSIP))
				assert.Equal(t, uint16(61552), e.Params.GetUint16ByName(params.NetSport))
				assert.Equal(t, uint32(12448), e.Params.GetPid())
				assert.Equal(t, uint32(28), e.Params.GetUint32ByName(params.NetSize))
				assert.Equal(t, "TCP", e.GetParamAsString(params.NetL4Proto))
			},
			buf: []byte{
				160, 48, 0, 0,
				28, 0, 0, 0,
				172, 64, 148, 235,
				192, 168, 1, 44,
				1, 187, 240, 112,
				106, 198, 40, 0,
				107, 198, 40, 0,
				0, 0, 0, 0,
				0, 0, 0, 0,
			},
			providerID: NetworkTCPEventGUID,
		},
		{
			name: "Connect", opcode: ConnectTCPv4ID,
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 7, e.Params.Len())
				assert.Equal(t, "151.101.193.91", e.GetParamAsString(params.NetDIP))
				assert.Equal(t, uint16(443), e.Params.GetUint16ByName(params.NetDport))
				assert.Equal(t, "192.168.1.44", e.GetParamAsString(params.NetSIP))
				assert.Equal(t, uint16(61931), e.Params.GetUint16ByName(params.NetSport))
				assert.Equal(t, uint32(12448), e.Params.GetPid())
				assert.Equal(t, uint32(0), e.Params.GetUint32ByName(params.NetSize))
				assert.Equal(t, "TCP", e.GetParamAsString(params.NetL4Proto))
			},
			buf: []byte{
				160, 48, 0, 0,
				0, 0, 0, 0,
				151, 101, 193, 91,
				192, 168, 1, 44,
				1, 187, 241, 235,
				0, 0, 1, 0,
				255, 255, 0, 0,
				8, 0, 9, 0,
				0, 0, 0, 0,
				0, 0, 0, 0,
			},
			providerID: NetworkTCPEventGUID,
		},
		{
			name: "Recv", opcode: RecvV6ID,
			assertions: func(t *testing.T, e *Event) {
				assert.Equal(t, 7, e.Params.Len())
				assert.Equal(t, "ff02::c", e.GetParamAsString(params.NetDIP))
				assert.Equal(t, uint16(1900), e.Params.GetUint16ByName(params.NetDport))
				assert.Equal(t, "fe80::1", e.GetParamAsString(params.NetSIP))
				assert.Equal(t, uint16(56797), e.Params.GetUint16ByName(params.NetSport))
				assert.Equal(t, uint32(5128), e.Params.GetPid())
				assert.Equal(t, uint32(127), e.Params.GetUint32ByName(params.NetSize))
				assert.Equal(t, "UDP", e.GetParamAsString(params.NetL4Proto))
			},
			buf: []byte{
				8, 20, 0, 0,
				127, 0, 0, 0,
				255, 2, 0, 0,
				0, 0, 0, 0,
				0, 0, 0, 0,
				0, 0, 0, 12,
				254, 128, 0, 0,
				0, 0, 0, 0,
				0, 0, 0, 0,
				0, 0, 0, 1, 7, 108,
				221, 221, 0, 0, 0, 0,
				0, 0, 0, 0,
			},
			providerID: NetworkUDPEventGUID,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := initEventRecord(tt.opcode, 0, tt.buf, withProviderID(tt.providerID))
			typ, ok := ParseType(tt.name)
			require.True(t, ok)
			e := &Event{Type: typ, Params: NewParams(typ)}
			require.NoError(t, DecodeParams(r, e))
			tt.assertions(t, e)
		})
	}
}

func TestDecodeDNS(t *testing.T) {
	buf := []byte{
		105, 0, 109, 0, 103, 0, 45, 0,
		112, 0, 114, 0, 111, 0, 100, 0,
		46, 0,
		112, 0, 111, 0, 99, 0, 107, 0,
		101, 0, 116, 0, 46, 0,
		112, 0, 114, 0, 111, 0, 100, 0,
		46, 0,
		99, 0, 108, 0, 111, 0, 117, 0,
		100, 0, 111, 0, 112, 0, 115, 0,
		46, 0,
		109, 0, 111, 0, 122, 0, 103, 0,
		99, 0, 112, 0, 46, 0,
		110, 0, 101, 0, 116, 0,
		0, 0,

		28, 0, 0, 0,
		193, 8, 16, 0,
		0, 128, 0, 0,
		0, 0, 0, 0,

		50, 0, 54, 0, 48, 0, 48, 0,
		58, 0, 49, 0, 57, 0, 48, 0,
		49, 0, 58, 0, 48, 0,
		58, 0, 101, 0, 57, 0, 56, 0,
		56, 0, 58, 0, 58, 0,
		59, 0,
		0, 0,
	}

	r := initEventRecord(0, ReplyDNSID, buf)
	e := &Event{Type: ReplyDNS, Params: NewParams(ReplyDNS)}
	require.NoError(t, DecodeParams(r, e))

	assert.Equal(t, 5, e.Params.Len())
	assert.Equal(t, []string{"2600:1901:0:e988::", ""}, e.Params.GetStringSliceByName(params.DNSAnswers))
	assert.Equal(t, "img-prod.pocket.prod.cloudops.mozgcp.net", e.Params.GetStringByName(params.DNSName))
	assert.Equal(t, "ACCEPT_TRUNCATED_RESPONSE|NO_NETBT|NO_MULTICAST|DONT_RESET_TTL_VALUES", e.GetParamAsString(params.DNSOpts))
	assert.Equal(t, "NOERROR", e.GetParamAsString(params.DNSRcode))
	assert.Equal(t, "AAAA", e.GetParamAsString(params.DNSRR))
}

func BenchmarkParse(b *testing.B) {
	tests := []struct {
		name     string
		opcode   uint8
		provider windows.GUID
		buf      []byte
	}{
		{"CreateFile", CreateFileID, FileEventGUID, buildBuf(
			uint64(0xffffd78d965e07c8), uint64(0xffffd78d920b6650), uint32(6536), uint32(0x03008024),
			uint32(128), uint32(0), `\Device\HarddiskVolume3\WINDOWS\AppCompat\Programs\Amcache.hve`)},
		{"RegQueryValue", RegQueryValueID, RegistryEventGUID, buildBuf(
			uint64(21558011128), uint32(0), uint32(0), uint64(0xffffb58b742ff990), `ShellState`)},
	}
	for _, tt := range tests {
		b.Run(tt.name, func(b *testing.B) {
			r := initEventRecord(tt.opcode, 0, tt.buf, withProviderID(tt.provider))
			d, e := AcquireDecoder(), &Event{}
			b.ReportAllocs()
			for b.Loop() {
				e.Reset()
				if err := e.Parse(r, d); err != nil {
					b.Fatal(err)
				}
			}
			runtime.KeepAlive(tt.buf)
		})
	}
}

type option func(*options)

type options struct {
	providerID windows.GUID
	version    uint8
}

func withProviderID(id windows.GUID) option {
	return func(o *options) {
		o.providerID = id
	}
}

func withVersion(version uint8) option {
	return func(o *options) {
		o.version = version
	}
}

func initEventRecord(opcode uint8, id uint16, buf []byte, opts ...option) *etw.EventRecord {
	var options options
	for _, opt := range opts {
		opt(&options)
	}

	return &etw.EventRecord{
		Header: etw.EventHeader{
			ProcessID:  13440,
			ProviderID: options.providerID,
			EventDescriptor: etw.EventDescriptor{
				Opcode:  opcode,
				ID:      id,
				Version: options.version,
			},
		},
		BufferLen: uint16(len(buf)),
		Buffer:    uintptr(unsafe.Pointer(&buf[0])),
	}
}

func countedUTF16(s string) []byte {
	u := utf16.Encode([]rune(s))
	return buildBuf(uint16(len(u)*2), u)
}

func TestCursorCountedUTF16(t *testing.T) {
	t.Run("length prefixed", func(t *testing.T) {
		c := newTestCursor(buildBuf(countedUTF16(`\Device\Null`), uint8(1)))
		assert.Equal(t, `\Device\Null`, c.CountedUTF16())
		assert.Equal(t, uint8(1), c.U8())
		assert.NoError(t, c.Err())
	})
	t.Run("zero length", func(t *testing.T) {
		c := newTestCursor(buildBuf(uint16(0), uint32(7)))
		assert.Equal(t, "", c.CountedUTF16())
		assert.Equal(t, uint32(7), c.U32())
		assert.NoError(t, c.Err())
	})
	t.Run("length exceeds buffer", func(t *testing.T) {
		c := newTestCursor(buildBuf(uint16(40), []byte{'A', 0}))
		assert.Equal(t, "", c.CountedUTF16())
		assert.ErrorIs(t, c.Err(), ErrShortBuffer)
	})
}

func TestDecodeDeviceEvents(t *testing.T) {
	const devObject = uint64(0xffffd50f3a7ec2f0)

	t.Run("CreateIoDevice", func(t *testing.T) {
		buf := buildBuf(uint64(0x80000000), countedUTF16(`\Device\HarddiskVolumeShadowCopy3`), uint32(0x07), uint32(0x100), devObject)
		r := initEventRecord(0, 0, buf, withProviderID(AttackSurfaceEventGUID))
		e := &Event{Type: CreateIoDevice, Params: NewParams(CreateIoDevice)}
		require.NoError(t, DecodeParams(r, e))

		assert.Equal(t, `\Device\HarddiskVolumeShadowCopy3`, e.GetParamAsString(params.DeviceName))
		assert.Equal(t, "DISK", e.GetParamAsString(params.DeviceType))
		assert.Equal(t, "DEVICE_SECURE_OPEN", e.GetParamAsString(params.DeviceCharacteristics))
		assert.Equal(t, devObject, e.Params.GetUint64ByName(params.DeviceObject))
	})

	t.Run("CreateIoDevice truncated", func(t *testing.T) {
		buf := buildBuf(uint64(0x80000000), uint16(64), []byte{'A', 0})
		r := initEventRecord(0, 0, buf, withProviderID(AttackSurfaceEventGUID))
		e := &Event{Type: CreateIoDevice, Params: NewParams(CreateIoDevice)}
		assert.ErrorIs(t, DecodeParams(r, e), ErrShortBuffer)
	})

	t.Run("DeviceIoControl", func(t *testing.T) {
		buf := buildBuf(uint64(0x80000000), devObject, uint32(0x2d1400), uint64(7454799432968230557), uint32(50))
		r := initEventRecord(0, 0, buf, withProviderID(AttackSurfaceEventGUID))
		e := &Event{Type: DeviceIoControl, Params: NewParams(DeviceIoControl)}
		require.NoError(t, DecodeParams(r, e))

		assert.Equal(t, devObject, e.Params.GetUint64ByName(params.DeviceObject))
		assert.Equal(t, uint32(0x2d1400), e.Params.GetUint32ByName(params.IoControlCode))
		assert.Equal(t, "STORAGE_QUERY_PROPERTY", e.GetParamAsString(params.IoControlName))
		assert.Equal(t, "MASS_STORAGE", e.GetParamAsString(params.DeviceType))
		assert.Equal(t, "ANY", e.GetParamAsString(params.IoControlAccess))
		assert.Equal(t, uint32(1280), e.Params.GetUint32ByName(params.IoControlFunction))
		assert.Equal(t, "BUFFERED", e.GetParamAsString(params.IoControlMethod))
		// resolved by the probe from the tail hash
		assert.False(t, e.Params.Contains(params.DeviceName))
	})
}

func TestDecodeWin32kEvents(t *testing.T) {
	parse := func(t *testing.T, id uint16, buf []byte) *Event {
		t.Helper()
		e := &Event{}
		require.NoError(t, e.Parse(initEventRecord(0, id, buf, withProviderID(Win32kEventGUID)), &ParamDecoder{}))
		return e
	}

	t.Run("SetWinEventHook", func(t *testing.T) {
		e := parse(t, SetWinEventHookID, buildBuf(uint32(0x8005), uint32(0x8006), uint32(17172), uint32(20684), uint32(2), uint64(0xd3f0c29)))

		assert.Equal(t, Hook, e.Category())
		assert.Equal(t, uint32(0x8005), e.Params.GetUint32ByName(params.WinEventMin))
		assert.Equal(t, uint32(0x8006), e.Params.GetUint32ByName(params.WinEventMax))
		assert.Equal(t, uint32(17172), e.Params.GetPid())
		assert.Equal(t, uint32(20684), e.Params.GetTid())
		assert.Equal(t, "SKIPOWNPROCESS", e.GetParamAsString(params.WinEventFlags))
		assert.Equal(t, uint64(0xd3f0c29), e.Params.GetUint64ByName(params.HookInstance))
		// the parameter is the process the hook is restricted to
		assert.Equal(t, uint32(13440), e.PID)
	})

	t.Run("RegisterRawInputDevices", func(t *testing.T) {
		// the attributes of the calling thread follow the target window
		e := parse(t, RegisterRawInputDevicesID, buildBuf(uint32(1), uint16(1), uint16(6), uint32(0x100), uint64(0x1010018),
			uint64(0x7ff684cd9240), uint64(0x1dd94520efdc280), uint32(20684)))

		assert.Equal(t, Input, e.Category())
		assert.Equal(t, "true", e.GetParamAsString(params.NTStatus))
		assert.Equal(t, "GENERIC", e.GetParamAsString(params.RawInputUsagePage))
		assert.Equal(t, "KEYBOARD", e.GetParamAsString(params.RawInputUsage))
		assert.Equal(t, "INPUTSINK", e.GetParamAsString(params.RawInputFlags))
		assert.Equal(t, uint64(0x1010018), e.Params.GetUint64ByName(params.RawInputTarget))
	})

	t.Run("RegisterRawInputDevices usages", func(t *testing.T) {
		var tests = []struct {
			page, usage         uint16
			wantPage, wantUsage string
		}{
			{0x01, 0x02, "GENERIC", "MOUSE"},
			{0x01, 0x07, "GENERIC", "KEYPAD"},
			// the whole page is registered
			{0x01, 0x00, "GENERIC", "0"},
			{0x01, 0x99, "GENERIC", "153"},
			// the same usage isn't the keyboard in other pages
			{0x0c, 0x06, "CONSUMER", "6"},
			// vendor-defined page
			{0xff00, 0x06, "65280", "6"},
			{0xffff, 0xffff, "65535", "65535"},
		}
		for _, tt := range tests {
			t.Run(fmt.Sprintf("%#x/%#x", tt.page, tt.usage), func(t *testing.T) {
				e := parse(t, RegisterRawInputDevicesID, buildBuf(uint32(1), tt.page, tt.usage, uint32(0x100), uint64(0x1010018)))

				assert.Equal(t, tt.wantPage, e.GetParamAsString(params.RawInputUsagePage))
				assert.Equal(t, tt.wantUsage, e.GetParamAsString(params.RawInputUsage))
				assert.Equal(t, "INPUTSINK", e.GetParamAsString(params.RawInputFlags))
				assert.Equal(t, uint64(0x1010018), e.Params.GetUint64ByName(params.RawInputTarget))
			})
		}
	})

	t.Run("RegisterRawInputDevices older Windows builds", func(t *testing.T) {
		e := parse(t, RegisterRawInputDevicesID, buildBuf(uint32(1)))

		assert.Equal(t, "true", e.GetParamAsString(params.NTStatus))
		assert.False(t, e.Params.Contains(params.RawInputUsagePage))
		assert.False(t, e.Params.Contains(params.RawInputUsage))
		assert.False(t, e.Params.Contains(params.RawInputFlags))
		assert.False(t, e.Params.Contains(params.RawInputTarget))
	})

	t.Run("RegisterRawInputDevices truncated", func(t *testing.T) {
		r := initEventRecord(0, RegisterRawInputDevicesID, buildBuf(uint32(1), uint16(1), uint16(6), uint16(0x100)), withProviderID(Win32kEventGUID))
		assert.ErrorIs(t, (&Event{}).Parse(r, &ParamDecoder{}), ErrShortBuffer)
	})

	t.Run("SetWindowsHook", func(t *testing.T) {
		e := parse(t, SetWindowsHookID, buildBuf(uint32(2), `C:\Temp\hook.dll`, uint64(0x7ff684c50000), uint64(0x7ff684cd9979), uint32(0x2860919)))

		assert.Equal(t, Hook, e.Category())
		assert.Equal(t, "KEYBOARD", e.GetParamAsString(params.HookType))
		assert.Equal(t, `C:\Temp\hook.dll`, e.GetParamAsString(params.HookModulePath))
		assert.Equal(t, uint64(0x7ff684c50000), e.Params.GetUint64ByName(params.HookModuleHandle))
		assert.Equal(t, uint64(0x7ff684cd9979), e.Params.GetUint64ByName(params.HookProc))
		assert.Equal(t, "true", e.GetParamAsString(params.NTStatus))
	})

	t.Run("SetWindowsHook without module", func(t *testing.T) {
		e := parse(t, SetWindowsHookID, buildBuf(uint32(13), "NULL", uint64(0), uint64(0x7ff684cd9979), uint32(0)))

		assert.Equal(t, "KEYBOARD_LL", e.GetParamAsString(params.HookType))
		assert.Empty(t, e.GetParamAsString(params.HookModulePath))
		assert.Equal(t, "false", e.GetParamAsString(params.NTStatus))
	})

	t.Run("GetAsyncKeyState", func(t *testing.T) {
		r := initEventRecord(0, GetAsyncKeyStateID, buildBuf(uint32(17172), uint32(94), uint32(1000)), withProviderID(Win32kEventGUID))
		// the thread that handles the key press
		r.Header.ThreadID = 37436
		e := &Event{}
		require.NoError(t, e.Parse(r, &ParamDecoder{}))

		assert.Equal(t, Input, e.Category())
		assert.Equal(t, uint32(94), e.Params.GetUint32ByName(params.KeyStateElapsed))
		assert.Equal(t, uint32(1000), e.Params.GetUint32ByName(params.KeyStateBackgroundCalls))
		// the event belongs to the process in the parameter
		assert.Equal(t, uint32(17172), e.PID)
		assert.Zero(t, e.Tid)
		assert.False(t, e.Params.Contains(params.Callstack))
	})
}
