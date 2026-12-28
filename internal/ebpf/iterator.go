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

package ebpf

import (
	"context"
	"errors"
	"fmt"
	"io"

	"golang.org/x/sys/unix"
)

// readRecords decodes the stream of records written by an iterator. A read may
// end in the middle of a record.
func readRecords(ctx context.Context, r io.Reader, handler EventRecordHandler) error {
	var (
		buf = make([]byte, 2*maxRecordSize)
		rec EventRecord
		n   int
	)
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("reading iterator: %w", err)
		}
		c, err := r.Read(buf[n:])
		n += c

		off := 0
		for n-off >= headerSize {
			size := int(recordLen(buf[off:]))
			if size < ParamsOffset || size > maxRecordSize {
				return fmt.Errorf("malformed iterator record of %d bytes", size)
			}
			if n-off < size {
				break
			}
			if err := rec.Decode(buf[off : off+size]); err != nil {
				return err
			}
			if err := handler(&rec); err != nil {
				return err
			}
			off += size
		}
		n = copy(buf, buf[off:n])

		switch {
		case errors.Is(err, io.EOF):
			if n > 0 {
				return fmt.Errorf("%w: %d trailing bytes", ErrShortRecord, n)
			}
			return nil
		case errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR):
			// the kernel yields after many visits without any output
		case err != nil:
			return fmt.Errorf("reading iterator: %w", err)
		}
	}
}
