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

package eval

import (
	"encoding/hex"
	"math"
	"net"

	"github.com/rabbitstack/fibratus/pkg/util/bytes"
)

// LinkKey is the value the events of a sequence are joined by. It keeps the
// numbers by value and the strings as they are, so the link of the common
// fields, e.g. ps.uuid, is neither boxed nor hashed as an interface. The numbers
// are equal by value whatever their types, as they are for the comparison.
type LinkKey struct {
	s    string
	n    uint64
	kind linkKind
}

type linkKind uint8

const (
	// linkNone is the undefined value, which all the events without the link share
	linkNone linkKind = iota
	linkUnsigned
	linkNegative
	linkFloat
	linkString
	linkIP
	linkCompound
)

// linkKeyOf makes the key from the value of a single link field.
func linkKeyOf(v any) LinkKey {
	switch v := v.(type) {
	case string:
		return LinkKey{s: v, kind: linkString}
	case net.IP:
		return LinkKey{s: string(v), kind: linkIP}
	case bool:
		if v {
			return LinkKey{n: 1, kind: linkUnsigned}
		}
		return LinkKey{kind: linkUnsigned}
	}
	n, _, ok := toNumber(v)
	switch {
	case !ok:
		return LinkKey{}
	case n.kind == kindFloat:
		return LinkKey{n: math.Float64bits(n.f), kind: linkFloat}
	case n.kind == kindUnsigned:
		return LinkKey{n: n.u, kind: linkUnsigned}
	case n.i < 0:
		return LinkKey{n: uint64(n.i), kind: linkNegative}
	}
	return LinkKey{n: uint64(n.i), kind: linkUnsigned}
}

// makeLinkID encodes the values of the compound link into a string, so the key
// stays comparable.
func makeLinkID(values []any) string {
	buf := make([]byte, 0, 8*len(values))
	for _, v := range values {
		switch val := v.(type) {
		case uint8:
			buf = append(buf, val)
		case uint16:
			buf = append(buf, bytes.WriteUint16(val)...)
		case uint32:
			buf = append(buf, bytes.WriteUint32(val)...)
		case uint64:
			buf = append(buf, bytes.WriteUint64(val)...)
		case int8:
			buf = append(buf, byte(val))
		case int16:
			buf = append(buf, bytes.WriteUint16(uint16(val))...)
		case int32:
			buf = append(buf, bytes.WriteUint32(uint32(val))...)
		case int64:
			buf = append(buf, bytes.WriteUint64(uint64(val))...)
		case int:
			buf = append(buf, bytes.WriteUint64(uint64(val))...)
		case uint:
			buf = append(buf, bytes.WriteUint64(uint64(val))...)
		case string:
			buf = append(buf, val...)
		case net.IP:
			buf = append(buf, val...)
		}
	}
	return hex.EncodeToString(buf)
}
