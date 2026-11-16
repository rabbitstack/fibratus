package ebpf

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"unsafe"
)

const (
	// hdrSize represents the event header size in bytes.
	// Must be synced with the kernel event_hdr struct size.
	hdrSize = 40

	// taskSize represents the event task size in bytes.
	// Must be synced with the kernel task_ctx struct size.
	taskSize = 56
)

var _ = [1]struct{}{}[unsafe.Sizeof(Header{})-hdrSize] // compile-time size check
var _ = [1]struct{}{}[unsafe.Sizeof(Task{})-taskSize]  // compile-time size check

// ErrHeaderTooShort signals the event header is too short to read.
var ErrHeaderTooShort = func(size int) error { return fmt.Errorf("event header too short: expected %d got %d", hdrSize, size) }

// ErrTaskTooShort signals the event task is too short to read.
var ErrTaskTooShort = func(size int) error {
	return fmt.Errorf("event task too short: expected %d got %d", hdrSize+taskSize, size)
}

var ErrCursorBufferShort = errors.New("buffer is too short")

type Header struct {
	Timestamp uint64
	Ret       int64
	PID       uint32
	TID       uint32
	Type      uint32
	CPU       uint32
	Flags     uint32
	Len       uint32
}

type Task struct {
	CgroupID      uint64
	StartBoottime uint64
	PPID          uint32
	UID           uint32
	GID           uint32
	EUID          uint32
	EGID          uint32
	Comm          [16]byte
	LoginID       uint32
}

type RawEvent struct {
	Header Header
	Task   Task

	cur cursor
}

func (e *RawEvent) Parse(b []byte) error {
	if err := e.decodeHeader(b); err != nil {
		return err
	}
	if err := e.decodeTask(b); err != nil {
		return err
	}

	e.cur = cursor{b: b, off: hdrSize + taskSize}

	return nil
}

func (e *RawEvent) decodeHeader(b []byte) error {
	if len(b) < hdrSize {
		return ErrHeaderTooShort(len(b))
	}

	e.Header.Timestamp = binary.LittleEndian.Uint64(b[0:8])
	e.Header.Ret = int64(binary.LittleEndian.Uint64(b[8:16]))
	e.Header.PID = binary.LittleEndian.Uint32(b[16:20])
	e.Header.TID = binary.BigEndian.Uint32(b[20:24])
	e.Header.Type = binary.LittleEndian.Uint32(b[24:28])
	e.Header.CPU = binary.LittleEndian.Uint32(b[28:32])
	e.Header.Flags = binary.LittleEndian.Uint32(b[32:36])
	e.Header.Len = binary.LittleEndian.Uint32(b[36:hdrSize])

	return nil
}

func (e *RawEvent) decodeTask(b []byte) error {
	if len(b) < hdrSize+taskSize {
		return ErrTaskTooShort(len(b))
	}

	copy(e.Task.Comm[:], b[hdrSize+36:hdrSize+36+16])

	return nil
}

func (e *RawEvent) Comm() string {
	return string(e.Task.Comm[:])
}

func (e *RawEvent) ReadUint8() (uint8, error) {
	return e.cur.u8()
}

func (e *RawEvent) ReadUint64() (uint64, error) {
	return e.cur.u64()
}

func (e *RawEvent) ReadInt64() (int64, error) {
	v, err := e.cur.u64()
	if err != nil {
		return 0, nil
	}
	return int64(v), nil
}

func (e *RawEvent) ReadString() (string, error) {
	return e.cur.string()
}

type cursor struct {
	b   []byte
	off int
}

func (c *cursor) u8() (uint8, error) {
	if c.off+1 > len(c.b) {
		return 0, ErrCursorBufferShort
	}
	v := c.b[c.off]
	c.off++
	return v, nil
}

func (c *cursor) u16() (uint16, error) {
	if c.off+2 > len(c.b) {
		return 0, ErrCursorBufferShort
	}
	v := binary.NativeEndian.Uint16(c.b[c.off:])
	c.off += 2
	return v, nil
}

func (c *cursor) u32() (uint32, error) {
	if c.off+4 > len(c.b) {
		return 0, ErrCursorBufferShort
	}
	v := binary.NativeEndian.Uint32(c.b[c.off:])
	c.off += 4
	return v, nil
}

func (c *cursor) u64() (uint64, error) {
	if c.off+8 > len(c.b) {
		return 0, ErrCursorBufferShort
	}
	v := binary.NativeEndian.Uint64(c.b[c.off:])
	c.off += 8
	return v, nil
}

func (c *cursor) string() (string, error) {
	if c.off > len(c.b) {
		return "", ErrCursorBufferShort
	}
	z := bytes.IndexByte(c.b[c.off:], 0)
	if z < 0 {
		return "", ErrCursorBufferShort
	}
	s := string(c.b[c.off : c.off+z]) // copy: ring buffer memory is reused
	c.off += z + 1
	return s, nil
}

// bytes returns a zero-copy sub-slice of the raw bytes.
// Beware that the liftime of the byte slice is bound
// to the ring buffer memory.
func (c *cursor) bytes(n int) ([]byte, error) {
	if n < 0 || c.off+n > len(c.b) {
		return nil, ErrCursorBufferShort
	}
	v := c.b[c.off : c.off+n]
	c.off += n
	return v, nil
}
