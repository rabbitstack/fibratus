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

package utf16

import (
	"encoding/binary"
	"math/rand"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecode(t *testing.T) {
	for i := 0; i < 24; i++ {
		buf := genbuf(1 << i)
		w := string(utf16.Decode(buf))
		g := Decode(buf)
		if w != g {
			t.Errorf("mismatch on 1<<%d", i)
		}
	}
	s := []rune("Do you want café?")
	encoded := utf16.Encode(s)
	require.Equal(t, "Do you want café?", Decode(encoded))
}

func TestDecodePrefixed(t *testing.T) {
	tests := []struct {
		name   string
		prefix string
		in     []uint16
		want   string
	}{
		{name: "empty", prefix: `HKEY_LOCAL_MACHINE\`, in: nil, want: `HKEY_LOCAL_MACHINE\`},
		{name: "ascii", prefix: `HKEY_LOCAL_MACHINE\`, in: utf16.Encode([]rune("SOFTWARE")), want: `HKEY_LOCAL_MACHINE\SOFTWARE`},
		{name: "no prefix", prefix: "", in: utf16.Encode([]rune("café")), want: "café"},
		{name: "two bytes", prefix: "a", in: []uint16{0xe9}, want: "aé"},
		{name: "three bytes", prefix: "a", in: []uint16{0x4e16}, want: "a世"},
		{name: "surrogate pair", prefix: "a", in: utf16.Encode([]rune("😀")), want: "a😀"},
		{name: "lone high surrogate", prefix: "a", in: []uint16{0xd800, 'b'}, want: "a\uFFFDb"},
		{name: "lone low surrogate", prefix: "a", in: []uint16{0xdc00}, want: "a\uFFFD"},
		{name: "high surrogate at the end", prefix: "a", in: []uint16{'b', 0xdbff}, want: "ab\uFFFD"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := DecodePrefixed(tt.prefix, tt.in)
			assert.Equal(t, tt.want, got)
			assert.Len(t, got, len(tt.prefix)+decodedLen(tt.in))
		})
	}
}

func TestDecodePrefixedAllocatesOnce(t *testing.T) {
	in := utf16.Encode([]rune("Microsoft\\Windows\\CurrentVersion\\Run"))
	allocs := testing.AllocsPerRun(100, func() { _ = DecodePrefixed(`HKEY_LOCAL_MACHINE\SOFTWARE\`, in) })
	assert.EqualValues(t, 1, allocs)
}

func FuzzDecodePrefixed(f *testing.F) {
	f.Add("prefix", []byte("p\x00a\x00t\x00h\x00"))
	f.Add("", []byte{0x00, 0xd8, 0x00, 0xdc})
	f.Add("x", []byte{0x00, 0xdc, 0x41, 0x00})
	f.Add("x", []byte{0x3d, 0xd8})
	f.Fuzz(func(t *testing.T, prefix string, b []byte) {
		in := make([]uint16, len(b)/2)
		for i := range in {
			in[i] = binary.LittleEndian.Uint16(b[2*i:])
		}
		require.Equal(t, prefix+string(utf16.Decode(in)), DecodePrefixed(prefix, in))
	})
}

func BenchmarkDecodePrefixed(b *testing.B) {
	prefix := `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\`
	in := utf16.Encode([]rune("Explorer\\Shell Folders"))
	b.Run("concat", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = prefix + Decode(in)
		}
	})
	b.Run("prefixed", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			_ = DecodePrefixed(prefix, in)
		}
	})
}

func BenchmarkStdlibDecode(b *testing.B) {
	b.ReportAllocs()
	b.StopTimer()
	buf := genbuf(b.N)
	b.StartTimer()
	_ = string(utf16.Decode(buf))
}

func BenchmarkDecode(b *testing.B) {
	b.ReportAllocs()
	b.StopTimer()
	buf := genbuf(b.N)
	b.StartTimer()
	_ = Decode(buf)
}

func genbuf(n int) []uint16 {
	r := rand.New(rand.NewSource(int64(n)))
	buf := make([]rune, n)
	for i := 0; i < n; i++ {
		// simulate mostly-ASCII
		if r.Intn(100) == 0 {
			buf[i] = rune(r.Intn(0x10ffff + 1))
		} else {
			buf[i] = rune(r.Intn(1 << 7))
		}
	}
	return utf16.Encode(buf)
}
