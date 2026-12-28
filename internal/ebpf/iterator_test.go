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
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func rawRecord(pid uint32, params int) []byte {
	b := make([]byte, ParamsOffset+params)
	b[16], b[17] = byte(pid), byte(pid>>8)
	b[28], b[29] = byte(len(b)), byte(len(b)>>8)
	return b
}

type readerFunc func([]byte) (int, error)

func (f readerFunc) Read(b []byte) (int, error) { return f(b) }

func TestReadRecords(t *testing.T) {
	var stream []byte
	for i := range uint32(300) {
		stream = append(stream, rawRecord(i, int(i)*7)...)
	}

	readers := map[string]io.Reader{
		"whole":     bytes.NewReader(stream),
		"halves":    iotest.HalfReader(bytes.NewReader(stream)),
		"one byte":  iotest.OneByteReader(bytes.NewReader(stream)),
		"early eof": iotest.DataErrReader(bytes.NewReader(stream)),
	}
	for name, r := range readers {
		t.Run(name, func(t *testing.T) {
			var next uint32
			require.NoError(t, readRecords(t.Context(), r, func(rec *EventRecord) error {
				assert.Equal(t, next, rec.Header.PID)
				next++
				return nil
			}))
			assert.Equal(t, uint32(300), next)
		})
	}

	t.Run("handler error", func(t *testing.T) {
		boom := errors.New("boom")
		require.ErrorIs(t, readRecords(t.Context(), bytes.NewReader(stream), func(*EventRecord) error { return boom }), boom)
	})
	t.Run("trailing bytes", func(t *testing.T) {
		err := readRecords(t.Context(), bytes.NewReader(stream[:len(stream)-1]), func(*EventRecord) error { return nil })
		require.ErrorIs(t, err, ErrShortRecord)
	})
	t.Run("malformed length", func(t *testing.T) {
		b := rawRecord(1, 0)
		b[28] = 1
		require.Error(t, readRecords(t.Context(), bytes.NewReader(b), func(*EventRecord) error { return nil }))
	})
	// the kernel gives up the processor every now and then if there is nothing to report
	t.Run("end of context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		reads := 0
		err := readRecords(ctx, readerFunc(func([]byte) (int, error) {
			if reads++; reads == 3 {
				cancel()
			}
			return 0, unix.EAGAIN
		}), nil)
		require.ErrorIs(t, err, context.Canceled)
		assert.Equal(t, 3, reads)
	})
}
