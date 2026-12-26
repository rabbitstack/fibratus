//go:build linux && integration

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

package probes

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/link"
	"github.com/rabbitstack/fibratus/internal/ebpf"
	"github.com/rabbitstack/fibratus/internal/ebpf/kernel"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The record types the tests refer to.
const (
	typeA     = 1
	typeNS    = 2
	typeCNAME = 5
	typeSOA   = 6
	typePTR   = 12
	typeMX    = 15
	typeTXT   = 16
	typeAAAA  = 28
	typeSRV   = 33
	typeDNAME = 39
)

const noReply = -1

var (
	// dnsServer is an address that no DNS server listens on by default
	dnsServer   = netip.MustParseAddrPort("127.0.53.53:53")
	dnsServerV6 = netip.MustParseAddrPort("[::1]:53")
)

// query builds a message that asks for the records of the encoded name.
func query(id uint16, name []byte, rr uint16) []byte {
	b := binary.BigEndian.AppendUint16(nil, id)
	b = append(b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	b = append(b, name...)
	b = binary.BigEndian.AppendUint16(b, rr)
	return append(b, 0, 1)
}

// reply turns the query into the reply with the given answers.
func reply(query []byte, rcode byte, answers ...[]byte) []byte {
	b := bytes.Clone(query)
	b[2] |= 0x80
	b[3] = 0x80 | rcode
	binary.BigEndian.PutUint16(b[6:], uint16(len(answers)))
	return append(b, bytes.Join(answers, nil)...)
}

// answer builds a record that belongs to the name in the question.
func answer(rr uint16, data ...byte) []byte {
	b := binary.BigEndian.AppendUint16([]byte{0xc0, 12}, rr)
	b = append(b, 0, 1, 0, 0, 0, 60)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

// encode returns the name in the format of the messages.
func encode(name string) []byte {
	var b []byte
	for _, label := range strings.Split(name, ".") {
		b = append(append(b, byte(len(label))), label...)
	}
	return append(b, 0)
}

// frame precedes the message with its size, as TCP demands.
func frame(msg []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)
}

// newName returns a name that has not been looked up yet.
func newName() string { return newMarker() + ".example.org" }

// found is an answer that the programs have decoded.
type found struct {
	rr   uint16
	data string
}

// lookup holds what a record tells about a lookup.
type lookup struct {
	name           string
	rr             uint16
	server, client netip.AddrPort
	rcode          int32
	answers        []found
	truncated      bool
}

func lookupOf(t *testing.T, rec record) lookup {
	t.Helper()
	b := rec.params
	next := func(n int) []byte {
		require.GreaterOrEqual(t, len(b), n, "the record ends early")
		v := b[:n]
		b = b[n:]
		return v
	}
	u16 := func() uint16 { return binary.LittleEndian.Uint16(next(2)) }
	endpoint := func(size int) netip.AddrPort {
		addr, _ := netip.AddrFromSlice(next(size))
		return netip.AddrPortFrom(addr, u16())
	}

	l := lookup{truncated: rec.Flags&ebpf.FlagTruncated != 0}
	l.name = string(next(bytes.IndexByte(b, 0)))
	next(1)
	l.rr = u16()
	size := net.IPv4len
	if u16() == unix.AF_INET6 {
		size = net.IPv6len
	}
	l.server, l.client = endpoint(size), endpoint(size)
	l.rcode = int32(binary.LittleEndian.Uint32(next(4)))
	require.Equal(t, int(u16()), len(b), "the size of the answers")
	for len(b) > 0 {
		l.answers = append(l.answers, found{u16(), string(next(int(u16())))})
	}
	return l
}

// awaitLookup returns the next record about a lookup of the name.
func (c *capture) awaitLookup(t *testing.T, name string) (lookup, record) {
	t.Helper()
	rec := c.await(t, "lookup of "+name, func(rec record) bool {
		return rec.Type == DNS && bytes.HasPrefix(rec.params, []byte(name+"\x00"))
	})
	return lookupOf(t, rec), rec
}

// peer is a UDP socket that sends to whoever it has heard from last, unless told otherwise.
type peer struct {
	*net.UDPConn
	addr netip.AddrPort
}

func (p *peer) Read(b []byte) (n int, err error) {
	n, p.addr, err = p.ReadFromUDPAddrPort(b)
	return n, err
}

func (p *peer) Write(b []byte) (int, error) { return p.WriteToUDPAddrPort(b, p.addr) }

// listenUDP opens the socket of a DNS server.
func listenUDP(t *testing.T, addr netip.AddrPort) *peer {
	t.Helper()
	conn, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(addr))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return &peer{UDPConn: conn}
}

// connected opens a UDP socket that is connected to the server.
func connected(t *testing.T, server netip.AddrPort) net.Conn {
	t.Helper()
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(server))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// unconnected opens a UDP socket that can send to any server. If the network is "udp", it
// is an IPv6 socket, even if the server has an IPv4 address.
func unconnected(t *testing.T, network string, server netip.AddrPort) *peer {
	t.Helper()
	conn, err := net.ListenUDP(network, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return &peer{UDPConn: conn, addr: server}
}

// dialTCP returns both ends of a TCP connection to the server.
func dialTCP(t *testing.T, addr netip.AddrPort) (client, server *net.TCPConn) {
	t.Helper()
	l, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(addr))
	require.NoError(t, err)
	defer l.Close()
	client, err = net.DialTCP("tcp", nil, net.TCPAddrFromAddrPort(addr))
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	server, err = l.AcceptTCP()
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })
	return client, server
}

// send transfers the message from one side to the other.
func send(t *testing.T, from, to net.Conn, msg []byte) {
	t.Helper()
	_, err := from.Write(msg)
	require.NoError(t, err)
	require.NoError(t, to.SetReadDeadline(time.Now().Add(10*time.Second)))
	b := make([]byte, len(msg)+1)
	n, err := to.Read(b)
	require.NoError(t, err)
	require.Equal(t, msg, b[:n])
}

func TestLookup(t *testing.T) {
	c := startCapture(t, true, DNS, unix.SYS_MEMFD_CREATE)
	self := c.await(t, "syscall", createMemfd(t))

	overUDP := func(client func(*testing.T, netip.AddrPort) net.Conn) func(*testing.T, netip.AddrPort) (net.Conn, net.Conn) {
		return func(t *testing.T, addr netip.AddrPort) (net.Conn, net.Conn) {
			server := listenUDP(t, addr)
			return client(t, addr), server
		}
	}
	sendTo := func(network string) func(*testing.T, netip.AddrPort) net.Conn {
		return func(t *testing.T, addr netip.AddrPort) net.Conn { return unconnected(t, network, addr) }
	}
	overTCP := func(t *testing.T, addr netip.AddrPort) (net.Conn, net.Conn) { return dialTCP(t, addr) }

	for name, tt := range map[string]struct {
		server netip.AddrPort
		open   func(*testing.T, netip.AddrPort) (client, server net.Conn)
	}{
		"connected UDP socket":            {dnsServer, overUDP(connected)},
		"unconnected UDP socket":          {dnsServer, overUDP(sendTo("udp4"))},
		"IPv6 socket":                     {dnsServerV6, overUDP(connected)},
		"unconnected IPv6 socket":         {dnsServerV6, overUDP(sendTo("udp6"))},
		"IPv6 socket for an IPv4 address": {dnsServer, overUDP(sendTo("udp"))},
		"TCP":                             {dnsServer, overTCP},
		"TCP over IPv6":                   {dnsServerV6, overTCP},
	} {
		t.Run(name, func(t *testing.T) {
			client, server := tt.open(t, tt.server)
			name := newName()
			q := query(859, encode(name), typeA)
			r := reply(q, 0, answer(typeCNAME, encode("alias.example.org")...), answer(typeA, 1, 2, 3, 4))
			if _, ok := client.(*net.TCPConn); ok {
				q, r = frame(q), frame(r)
			}
			before := time.Now()
			send(t, client, server, q)
			time.Sleep(20 * time.Millisecond)
			send(t, server, client, r)

			got, rec := c.awaitLookup(t, name)
			// an unconnected socket has no address of its own
			local := netip.MustParseAddrPort(client.LocalAddr().String())
			if local.Addr().IsUnspecified() {
				local = netip.AddrPortFrom(got.client.Addr(), local.Port())
			}
			assert.Equal(t, lookup{
				name: name, rr: typeA, server: tt.server, client: local,
				answers: []found{{typeCNAME, "alias.example.org"}, {typeA, "\x01\x02\x03\x04"}},
			}, got)

			assert.Equal(t, self.PID, rec.PID)
			assert.Equal(t, self.PPID, rec.PPID)
			assert.Equal(t, self.task, rec.task)
			assert.Zero(t, rec.Syscall)
			assert.Zero(t, rec.Ret)
			clock := ebpf.NewClock()
			assert.WithinRange(t, clock.Time(rec.Timestamp), before.Add(20*time.Millisecond), time.Now(), "the time of the reply")
		})
	}
	stats, err := c.manager.Stats()
	require.NoError(t, err)
	assert.Zero(t, stats.Lost())
}

func TestLookupAnswers(t *testing.T) {
	c := startCapture(t, true, DNS)
	server := listenUDP(t, dnsServer)
	client := connected(t, dnsServer)

	v6 := netip.MustParseAddr("2606:2800:220:1::1")
	long := strings.Repeat("x", 63)
	longest := strings.Join([]string{long, long, long, long[:61]}, ".")
	// "abc" is found in the first answer behind the question
	abc := func(name string) []byte { return []byte{0xc0, byte(12 + len(encode(name)) + 4 + 12)} }
	addresses := func(n int) [][]byte {
		var answers [][]byte
		for i := range n {
			answers = append(answers, answer(typeA, 10, 0, 0, byte(i)))
		}
		return answers
	}

	tests := map[string]struct {
		rcode     byte
		answers   func(name string) [][]byte
		want      []found
		truncated bool
		mangle    func(reply []byte) []byte
	}{
		"addresses": {
			answers: func(string) [][]byte {
				return [][]byte{answer(typeAAAA, v6.AsSlice()...), answer(typeA, 1, 2, 3, 4), answer(typeA, 5, 6, 7, 8)}
			},
			want: []found{{typeAAAA, string(v6.AsSlice())}, {typeA, "\x01\x02\x03\x04"}, {typeA, "\x05\x06\x07\x08"}},
		},
		"names": {
			answers: func(string) [][]byte {
				return [][]byte{
					answer(typeCNAME, encode("abc")...), answer(typeNS, encode("ns.abc")...), answer(typePTR, encode("ptr.abc")...),
					answer(typeDNAME, encode("dname.abc")...), answer(typeMX, append([]byte{0, 10}, encode("mx.abc")...)...),
					answer(typeSRV, append([]byte{0, 1, 0, 2, 1, 187}, encode("srv.abc")...)...),
				}
			},
			want: []found{
				{typeCNAME, "abc"}, {typeNS, "ns.abc"}, {typePTR, "ptr.abc"}, {typeDNAME, "dname.abc"}, {typeMX, "mx.abc"}, {typeSRV, "srv.abc"},
			},
		},
		"compressed names": {
			answers: func(name string) [][]byte {
				return [][]byte{
					answer(typeCNAME, encode("abc")...),
					answer(typeCNAME, append([]byte{3, 'w', 'w', 'w'}, abc(name)...)...),
					answer(typeMX, append([]byte{0, 10}, abc(name)...)...),
				}
			},
			want: []found{{typeCNAME, "abc"}, {typeCNAME, "www.abc"}, {typeMX, "abc"}},
		},
		"longest name": {
			answers: func(string) [][]byte { return [][]byte{answer(typeCNAME, encode(longest)...)} },
			want:    []found{{typeCNAME, longest}},
		},
		"root": {
			answers: func(string) [][]byte { return [][]byte{answer(typeCNAME, 0), answer(typeMX, 0, 0, 0)} },
			want:    []found{{typeCNAME, "."}, {typeMX, "."}},
		},
		"unusual characters in a name": {
			answers: func(string) [][]byte {
				return [][]byte{answer(typeCNAME, encode("a\x00b\x1b\x7f \xc3\xa4")...), answer(typeCNAME, 3, 'a', '.', 'b', 0)}
			},
			want: []found{{typeCNAME, "a?b?? \xc3\xa4"}, {typeCNAME, "a?b"}},
		},
		"texts": {
			answers: func(string) [][]byte {
				return [][]byte{answer(typeTXT, []byte("\x05hello\x00\x06 world")...), answer(typeTXT, 0), answer(typeTXT, append([]byte{255}, strings.Repeat("y", 255)...)...)}
			},
			want: []found{{typeTXT, "hello world"}, {typeTXT, ""}, {typeTXT, strings.Repeat("y", 255)}},
		},
		"other types are left out": {
			answers: func(string) [][]byte {
				return [][]byte{answer(typeSOA, 1, 2, 3), answer(65280), answer(typeA, 1, 2, 3, 4)}
			},
			want: []found{{typeA, "\x01\x02\x03\x04"}},
		},
		"no such domain": {rcode: 3},
		"truncated by the server": {
			answers: func(string) [][]byte { return [][]byte{answer(typeA, 1, 2, 3, 4)} },
			mangle: func(reply []byte) []byte {
				reply[2] |= 2
				return reply
			},
			want:      []found{{typeA, "\x01\x02\x03\x04"}},
			truncated: true,
		},
		"malformed answers are left out": {
			answers: func(name string) [][]byte {
				self := byte(12 + len(encode(name)) + 4 + 12)
				return [][]byte{
					answer(typeCNAME, 0xc0, self),               // refers to itself
					answer(typeCNAME, 0xff, 0xff),               // refers to nowhere
					answer(typeCNAME, 0x40, 1, 2),               // has a label of a reserved type
					answer(typeA, 1, 2, 3),                      // is too short
					answer(typeAAAA, 1, 2, 3, 4),                // too
					answer(typeCNAME, 0xc0),                     // continues in the next answer
					answer(typeA, 1, 2, 3, 4, 5),                // is too long
					answer(typeCNAME, encode("abc")...),         // is fine
					answer(typeCNAME, encode(longest+".xx")...), // exceeds the longest name
				}
			},
			want: []found{{typeCNAME, "abc"}},
		},
		"text exceeds the answer": {
			answers: func(string) [][]byte {
				return [][]byte{answer(typeTXT, []byte("\x02ab\x09c")...), answer(typeA, 1, 2, 3, 4)}
			},
			want:      []found{{typeTXT, "ab"}, {typeA, "\x01\x02\x03\x04"}},
			truncated: true,
		},
		"text without a byte": {
			answers:   func(string) [][]byte { return [][]byte{answer(typeTXT, []byte("\x02ab\x01")...)} },
			want:      []found{{typeTXT, "ab"}},
			truncated: true,
		},
		"ends early": {
			answers:   func(string) [][]byte { return addresses(2) },
			mangle:    func(reply []byte) []byte { return reply[:len(reply)-1] },
			want:      []found{{typeA, "\x0a\x00\x00\x00"}},
			truncated: true,
		},
		"fewer answers than announced": {
			answers: func(string) [][]byte { return addresses(1) },
			mangle: func(reply []byte) []byte {
				reply[7] = 9
				return reply
			},
			want:      []found{{typeA, "\x0a\x00\x00\x00"}},
			truncated: true,
		},
		// the answers can't be found without the question
		"malformed question": {
			answers: func(string) [][]byte { return addresses(1) },
			mangle: func(reply []byte) []byte {
				reply[12] = 0x40
				return reply
			},
			truncated: true,
		},
		"another number of questions": {
			answers: func(string) [][]byte { return addresses(1) },
			mangle: func(reply []byte) []byte {
				reply[5] = 2
				return reply
			},
			truncated: true,
		},
		"malformed question without answers": {
			rcode: 1,
			mangle: func(reply []byte) []byte {
				reply[5] = 0
				return reply[:12]
			},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			name := newName()
			q := query(42, encode(name), typeA)
			var answers [][]byte
			if tt.answers != nil {
				answers = tt.answers(name)
			}
			r := reply(q, tt.rcode, answers...)
			if tt.mangle != nil {
				r = tt.mangle(r)
			}
			send(t, client, server, q)
			send(t, server, client, r)

			got, _ := c.awaitLookup(t, name)
			assert.Equal(t, int32(tt.rcode), got.rcode)
			assert.Equal(t, tt.want, got.answers)
			assert.Equal(t, tt.truncated, got.truncated)
		})
	}

	t.Run("many answers", func(t *testing.T) {
		for n, want := range map[int]int{64: 64, 65: 64, 200: 64} {
			name := newName()
			q := query(42, encode(name), typeA)
			send(t, client, server, q)
			send(t, server, client, reply(q, 0, addresses(n)...))
			got, _ := c.awaitLookup(t, name)
			assert.Len(t, got.answers, want)
			assert.Equal(t, n > want, got.truncated)
		}
	})
}

// Whatever comes in, the programs have to decode it in the same way as the decoder below.
func TestLookupRandomAnswers(t *testing.T) {
	c := startCapture(t, true, DNS)
	server := listenUDP(t, dnsServer)
	client := connected(t, dnsServer)

	seed := uint64(time.Now().UnixNano())
	rnd := rand.New(rand.NewPCG(seed, 0))
	replies := make([][]byte, 20_000)
	for i := range replies {
		q := query(uint16(i), encode("random.example.org"), typeA)
		replies[i] = randomReply(rnd, q)
		send(t, client, server, q)
		send(t, server, client, replies[i])
	}
	var complete, malformed int
	for i, r := range replies {
		got, _ := c.awaitLookup(t, "random.example.org")
		want, truncated := decodeAnswers(r)
		require.Equalf(t, want, got.answers, "seed %d, message %d: %x", seed, i, r)
		require.Equalf(t, truncated, got.truncated, "seed %d, message %d: %x", seed, i, r)
		if len(want) > 0 && !truncated {
			complete++
		}
		if truncated {
			malformed++
		}
	}
	t.Logf("seed=%d complete=%d malformed=%d", seed, complete, malformed)
	assert.Greater(t, complete, len(replies)/10)
	assert.Greater(t, malformed, len(replies)/10)
}

// randomReply builds a reply that is valid for the most part.
func randomReply(rnd *rand.Rand, q []byte) []byte {
	name := func(size int) []byte {
		var b []byte
		for range rnd.IntN(4) {
			label := make([]byte, 1+rnd.IntN(5))
			if rnd.IntN(20) == 0 {
				label = make([]byte, 63)
			}
			for i := range label {
				label[i] = byte('a' + rnd.IntN(26))
				if rnd.IntN(40) == 0 {
					label[i] = byte(rnd.IntN(256))
				}
			}
			b = append(append(b, byte(len(label))), label...)
		}
		switch rnd.IntN(10) {
		case 0:
			return append(b, byte(0xc0|rnd.IntN(64)), byte(rnd.IntN(256)))
		case 1, 2, 3, 4:
			to := 12 + rnd.IntN(size-12)
			return append(b, byte(0xc0|to>>8), byte(to))
		case 5:
			return b
		}
		return append(b, 0)
	}

	types := []uint16{typeA, typeAAAA, typeCNAME, typeNS, typePTR, typeDNAME, typeMX, typeSRV, typeTXT, typeSOA, 65}
	r := reply(q, 0)
	n := rnd.IntN(12)
	r[7] = byte(n)
	if rnd.IntN(20) == 0 {
		r[7]++
	}
	for range n {
		rr := types[rnd.IntN(len(types))]
		var data []byte
		switch rr {
		case typeA:
			data = make([]byte, 4)
		case typeAAAA:
			data = make([]byte, 16)
		case typeMX:
			data = append(make([]byte, 2), name(len(r))...)
		case typeSRV:
			data = append(make([]byte, 6), name(len(r))...)
		case typeTXT:
			for range rnd.IntN(40) {
				text := make([]byte, rnd.IntN(10))
				data = append(append(data, byte(len(text))), text...)
			}
		default:
			data = name(len(r))
		}
		owner := name(len(r))
		if rnd.IntN(3) > 0 {
			owner = []byte{0xc0, 12}
		}
		r = append(r, owner...)
		r = binary.BigEndian.AppendUint16(r, rr)
		r = append(r, 0, 1, 0, 0, 0, 60)
		size := len(data)
		if rnd.IntN(40) == 0 {
			size = rnd.IntN(2*len(data) + 2)
		}
		r = append(binary.BigEndian.AppendUint16(r, uint16(size)), data...)
	}
	// flip some bytes behind the flags, and sometimes cut the message
	for rnd.IntN(4) == 0 {
		r[4+rnd.IntN(len(r)-4)] = byte(rnd.IntN(256))
	}
	if rnd.IntN(20) == 0 {
		r = r[:12+rnd.IntN(len(r)-12+1)]
	}
	return r
}

// decodeAnswers decodes a reply. It shares the limits of the programs.
func decodeAnswers(msg []byte) (answers []found, truncated bool) {
	u16 := func(pos int) int { return int(binary.BigEndian.Uint16(msg[pos:])) }

	// name returns the name at the position as text, and where the message goes on
	name := func(pos int) (text string, end int, ok bool) {
		var labels []string
		for steps, size := 0, 0; pos < len(msg); {
			c := int(msg[pos])
			switch {
			case c == 0:
				if end == 0 {
					end = pos + 1
				}
				if len(labels) == 0 {
					return ".", end, steps < 512
				}
				return strings.Join(labels, "."), end, steps < 512 && size-1 <= 255
			case c >= 0xc0:
				if pos+1 >= len(msg) {
					return "", 0, false
				}
				if end == 0 {
					end = pos + 2
				}
				pos = u16(pos) & 0x3fff
				steps++
			case c >= 0x40 || pos+1+c > len(msg):
				return "", 0, false
			default:
				label := bytes.Clone(msg[pos+1 : pos+1+c])
				for i, b := range label {
					if b < ' ' || b == 0x7f || b == '.' {
						label[i] = '?'
					}
				}
				labels = append(labels, string(label))
				pos += 1 + c
				steps += 1 + c
				size += 1 + c
			}
			if steps >= 512 {
				return "", 0, false
			}
		}
		return "", 0, false
	}
	// skip returns where the message goes on behind the name
	skip := func(pos int) (int, bool) {
		for range 128 {
			switch {
			case pos >= len(msg):
				return 0, false
			case msg[pos] == 0:
				return pos + 1, true
			case msg[pos] >= 0xc0:
				return pos + 2, true
			case msg[pos] >= 0x40:
				return 0, false
			}
			pos += 1 + int(msg[pos])
		}
		return 0, false
	}

	pos, ok := skip(12)
	if !ok || u16(4) != 1 {
		return nil, u16(6) > 0
	}
	pos += 4
	for range u16(6) {
		at, ok := skip(pos)
		if !ok || at+10 > len(msg) {
			return answers, true
		}
		rr, start := uint16(u16(at)), at+10
		end := start + u16(at+8)
		if end > len(msg) {
			return answers, true
		}
		pos = end
		data := msg[start:end]
		switch rr {
		case typeA, typeAAAA:
			if rr == typeA && len(data) == 4 || rr == typeAAAA && len(data) == 16 {
				answers = append(answers, found{rr, string(data)})
			}
		case typeTXT:
			var text []byte
			for i := 0; len(data) > 0; i++ {
				n := int(data[0])
				if i == 32 || n > len(data)-1 {
					truncated = true
					break
				}
				text = append(text, data[1:1+n]...)
				data = data[1+n:]
			}
			answers = append(answers, found{rr, string(text)})
		case typeCNAME, typeNS, typePTR, typeDNAME, typeMX, typeSRV:
			start += map[uint16]int{typeMX: 2, typeSRV: 6}[rr]
			if text, _, ok := name(start); ok {
				answers = append(answers, found{rr, text})
			}
		}
	}
	return answers, truncated
}

// Only queries are looked at. A malformed one is reported as far as it can be read.
func TestLookupQueries(t *testing.T) {
	c := startCapture(t, true, DNS)
	server := listenUDP(t, dnsServer)
	client := connected(t, dnsServer)

	altered := func(alter func(msg []byte)) []byte {
		msg := query(7, encode("ignored.example.org"), typeA)
		alter(msg)
		return msg
	}
	ignored := map[string][]byte{
		"reply":               altered(func(msg []byte) { msg[2] |= 0x80 }),
		"update":              altered(func(msg []byte) { msg[2] = 5 << 3 }),
		"no question":         altered(func(msg []byte) { msg[5] = 0 }),
		"several questions":   altered(func(msg []byte) { msg[5] = 2 }),
		"no header":           {1, 2, 3},
		"no type":             query(7, encode("ignored.example.org"), typeA)[:12+len(encode("ignored.example.org"))+1],
		"name without an end": query(7, []byte("\x07ignored"), typeA)[:12+8],
	}
	reported := map[string]struct {
		name []byte
		want string
	}{
		"root":                            {[]byte{0}, "."},
		"name too long":                   {encode(strings.Repeat(strings.Repeat("l", 49)+".", 8) + "end"), strings.Repeat(strings.Repeat("l", 49)+".", 6)[:255]},
		"name with a label out of bounds": {append(encode("bounds")[:7], 0xc0, 0xff), "bounds"},
	}
	for what, msg := range ignored {
		t.Log(what)
		send(t, client, server, msg)
	}
	for what, tt := range reported {
		t.Run(what, func(t *testing.T) {
			q := query(8, tt.name, typeTXT)
			send(t, client, server, q)
			send(t, server, client, reply(q, 2))
			rec := c.await(t, "lookup", func(rec record) bool { return rec.Type == DNS })
			got := lookupOf(t, rec)
			assert.Equal(t, tt.want, got.name)
			assert.Equal(t, uint16(typeTXT), got.rr)
			assert.Equal(t, int32(2), got.rcode)
			assert.Equal(t, what != "root", got.truncated)
		})
	}
}

// expire makes the lookups on hold look as if they had waited for the given time, and has
// the programs report the ones that waited too long.
func (c *capture) expire(t *testing.T, waited time.Duration) {
	t.Helper()
	lookups, err := c.manager.GetMap("dns_lookups")
	require.NoError(t, err)
	records := make(map[string][]byte)
	var key, value []byte
	for it := lookups.Iterate(); it.Next(&key, &value); {
		records[string(key)] = bytes.Clone(value)
	}
	for key, rec := range records {
		binary.LittleEndian.PutUint64(rec, binary.LittleEndian.Uint64(rec)-uint64(waited))
		require.NoError(t, lookups.Update([]byte(key), rec, cebpf.UpdateExist))
	}
	require.NoError(t, c.manager.RunProgram(ExpireLookups))
}

func TestLookupWithoutReply(t *testing.T) {
	c := startCapture(t, true, DNS)
	server := listenUDP(t, dnsServer)
	client := connected(t, dnsServer)

	names := []string{newName(), newName(), newName()}
	for i, name := range names {
		send(t, client, server, query(uint16(i), encode(name), typeAAAA))
	}
	c.expire(t, 0)
	q := query(1, encode(names[1]), typeAAAA)
	send(t, server, client, reply(q, 0))
	got, _ := c.awaitLookup(t, names[1])
	assert.Zero(t, got.rcode, "the lookup was reported before its time")

	c.expire(t, 5*time.Second)
	missing := map[string]bool{names[0]: true, names[2]: true}
	for len(missing) > 0 {
		got := lookupOf(t, c.await(t, "lookup", func(rec record) bool { return rec.Type == DNS }))
		assert.True(t, missing[got.name], got.name)
		delete(missing, got.name)
		assert.Equal(t, int32(noReply), got.rcode)
		assert.Equal(t, uint16(typeAAAA), got.rr)
		assert.Empty(t, got.answers)
	}

	// it's too late for a reply
	send(t, server, client, reply(query(0, encode(names[0]), typeAAAA), 0))
	last := newName()
	q = query(9, encode(last), typeA)
	send(t, client, server, q)
	send(t, server, client, reply(q, 0))
	assert.Equal(t, last, lookupOf(t, c.await(t, "lookup", func(rec record) bool { return rec.Type == DNS })).name)
}

// A lookup may start while the programs are looking for the ones that waited too long.
func TestLookupDuringExpiry(t *testing.T) {
	c := startCapture(t, true, DNS)
	server := listenUDP(t, dnsServer)
	client := connected(t, dnsServer)

	var wg sync.WaitGroup
	defer wg.Wait()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	wg.Go(func() {
		for ctx.Err() == nil {
			assert.NoError(t, c.manager.RunProgram(ExpireLookups))
		}
	})
	const lookups = 20_000
	for i := range lookups {
		q := query(uint16(i), encode("race.example.org"), typeA)
		send(t, client, server, q)
		send(t, server, client, reply(q, 0))
	}
	for i := range lookups {
		got, _ := c.awaitLookup(t, "race.example.org")
		require.Zerof(t, got.rcode, "lookup %d was given up", i)
	}
}

// Resolvers send a query again if there is no reply. Every one of them is reported.
func TestRepeatedLookup(t *testing.T) {
	c := startCapture(t, true, DNS)
	server := listenUDP(t, dnsServer)
	client := connected(t, dnsServer)

	name := newName()
	q := query(859, encode(name), typeA)
	send(t, client, server, q)
	send(t, client, server, q)
	got, _ := c.awaitLookup(t, name)
	assert.Equal(t, int32(noReply), got.rcode)

	send(t, server, client, reply(q, 3))
	got, _ = c.awaitLookup(t, name)
	assert.Equal(t, int32(3), got.rcode)
}

// A socket without a peer can ask several servers at once, even with the same message.
func TestLookupFromSeveralServers(t *testing.T) {
	c := startCapture(t, true, DNS)
	client := unconnected(t, "udp4", dnsServer)
	other := netip.MustParseAddrPort("127.0.53.54:53")
	servers := []*peer{listenUDP(t, dnsServer), listenUDP(t, other)}

	name := newName()
	q := query(859, encode(name), typeA)
	send(t, client, servers[0], q)
	client.addr = other
	send(t, client, servers[1], q)

	send(t, servers[1], client, reply(q, 0, answer(typeA, 2, 2, 2, 2)))
	got, _ := c.awaitLookup(t, name)
	assert.Equal(t, other, got.server)
	assert.Equal(t, []found{{typeA, "\x02\x02\x02\x02"}}, got.answers)

	send(t, servers[0], client, reply(q, 0, answer(typeA, 1, 1, 1, 1)))
	got, _ = c.awaitLookup(t, name)
	assert.Equal(t, dnsServer, got.server)
	assert.Equal(t, []found{{typeA, "\x01\x01\x01\x01"}}, got.answers)
}

// Containers often reach the DNS server under another address than its own. The event tells
// where the packets go, because the address given by the client could be made up.
func TestLookupFromRedirectedServer(t *testing.T) {
	advertised := netip.MustParseAddrPort("127.0.53.11:53")
	actual := netip.MustParseAddrPort("127.0.53.12:10053")

	for how, redirect := range map[string]func(t *testing.T, from, to netip.AddrPort){
		"load balancer": redirectSockets,
		"packet filter": redirectPackets,
	} {
		t.Run(how, func(t *testing.T) {
			c := startCapture(t, true, DNS)
			redirect(t, advertised, actual)
			server := listenUDP(t, actual)
			for what, client := range map[string]net.Conn{
				"connected":   connected(t, advertised),
				"unconnected": unconnected(t, "udp4", advertised),
			} {
				t.Run(what, func(t *testing.T) {
					name := newName()
					q := query(859, encode(name), typeA)
					send(t, client, server, q)
					send(t, server, client, reply(q, 0, answer(typeA, 1, 2, 3, 4)))
					got, _ := c.awaitLookup(t, name)
					assert.Equal(t, actual, got.server)
					assert.Zero(t, got.rcode)
					assert.Len(t, got.answers, 1)
				})
			}
		})
	}
}

// redirectSockets changes the address that the sockets connect or send to.
func redirectSockets(t *testing.T, from, to netip.AddrPort) {
	t.Helper()
	cgroup, err := kernel.TopCgroup()
	require.NoError(t, err)
	ip := func(a netip.AddrPort) int32 { b := a.Addr().As4(); return int32(binary.LittleEndian.Uint32(b[:])) }
	port := binary.BigEndian.AppendUint16(nil, to.Port())
	for _, typ := range []cebpf.AttachType{cebpf.AttachCGroupInet4Connect, cebpf.AttachCGroupUDP4Sendmsg} {
		const addrOffset, portOffset = 4, 24 // of the members of struct bpf_sock_addr
		prog, err := cebpf.NewProgram(&cebpf.ProgramSpec{
			Type:       cebpf.CGroupSockAddr,
			AttachType: typ,
			License:    "GPL",
			Instructions: asm.Instructions{
				asm.LoadMem(asm.R2, asm.R1, addrOffset, asm.Word),
				asm.JNE.Imm32(asm.R2, ip(from), "out"),
				asm.Mov.Imm(asm.R2, ip(to)),
				asm.StoreMem(asm.R1, addrOffset, asm.R2, asm.Word),
				asm.Mov.Imm(asm.R2, int32(binary.LittleEndian.Uint16(port))),
				asm.StoreMem(asm.R1, portOffset, asm.R2, asm.Word),
				asm.Mov.Imm(asm.R0, 1).WithSymbol("out"),
				asm.Return(),
			},
		})
		require.NoError(t, err)
		l, err := link.AttachCgroup(link.CgroupOptions{Path: cgroup.Path, Attach: typ, Program: prog})
		require.NoError(t, err)
		t.Cleanup(func() {
			require.NoError(t, l.Close())
			require.NoError(t, prog.Close())
		})
	}
}

// redirectPackets has the kernel translate the address. The test continues in a network
// namespace of its own.
func redirectPackets(t *testing.T, from, to netip.AddrPort) {
	t.Helper()
	runtime.LockOSThread() // the thread ends with the test
	require.NoError(t, unix.Unshare(unix.CLONE_NEWNET))
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	require.NoError(t, err)
	defer unix.Close(fd)
	loopback, err := unix.NewIfreq("lo")
	require.NoError(t, err)
	loopback.SetUint16(unix.IFF_UP)
	require.NoError(t, unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, loopback))

	nft := exec.Command("nft", "-f", "-")
	nft.Stdin = strings.NewReader(fmt.Sprintf(`
table ip nat {
	chain output {
		type nat hook output priority -100
		ip daddr %s udp dport %d dnat to %s
	}
}
`, from.Addr(), from.Port(), to))
	if out, err := nft.CombinedOutput(); err != nil {
		t.Skipf("requires nftables: %v: %s", err, out)
	}
}

// One system call can send several messages.
func TestLookupsSentAtOnce(t *testing.T) {
	c := startCapture(t, true, DNS)
	// messages of the same size, as the segmentation of UDP packets requires
	batch := func(n int) (names []string, queries [][]byte) {
		for i := range n {
			name := fmt.Sprintf("%02d.%s", i, newName())
			names = append(names, name)
			queries = append(queries, query(uint16(i), encode(name), typeA))
		}
		return names, queries
	}

	t.Run("TCP", func(t *testing.T) {
		client, server := dialTCP(t, dnsServer)
		names, queries := batch(3)
		var sent []byte
		replies := frame([]byte{0, 0, 0x81, 0x85}) // is too short to be the first one
		for i, q := range queries {
			sent = append(sent, frame(q)...)
			replies = append(replies, frame(reply(q, byte(i)))...)
		}
		send(t, client, server, sent)
		send(t, server, client, replies)
		for i, name := range names {
			got, _ := c.awaitLookup(t, name)
			assert.Equal(t, int32(i), got.rcode)
		}
	})

	t.Run("UDP", func(t *testing.T) {
		server := listenUDP(t, dnsServer)
		client := connected(t, dnsServer).(*net.UDPConn)
		names, queries := batch(3)
		raw, err := client.SyscallConn()
		require.NoError(t, err)
		require.NoError(t, raw.Control(func(fd uintptr) {
			err = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT, len(queries[0]))
		}))
		require.NoError(t, err)
		_, err = client.Write(bytes.Join(queries, nil))
		require.NoError(t, err)
		b := make([]byte, 512)
		for i := range queries {
			n, err := server.Read(b)
			require.NoError(t, err)
			require.Equal(t, queries[i], b[:n])
			_, err = server.Write(reply(b[:n], byte(i)))
			require.NoError(t, err)
		}
		for i, name := range names {
			got, _ := c.awaitLookup(t, name)
			assert.Equal(t, int32(i), got.rcode)
		}
	})
}

// TCP holds a small message back as long as the last one wasn't acknowledged. Another task
// may be running when it is finally sent.
func TestDelayedLookup(t *testing.T) {
	c := startCapture(t, true, DNS)
	client, server := dialTCP(t, dnsServer)
	require.NoError(t, client.SetNoDelay(false))

	var first record
	for i := range 20 {
		names := []string{newName(), newName()}
		for id, name := range names {
			_, err := client.Write(frame(query(uint16(id), encode(name), typeA)))
			require.NoError(t, err)
		}
		for id, name := range names {
			send(t, server, client, frame(reply(query(uint16(id), encode(name), typeA), 0)))
			_, rec := c.awaitLookup(t, name)
			if i+id == 0 {
				first = rec
			}
			assert.Equal(t, first.PID, rec.PID)
			assert.Equal(t, first.task, rec.task)
		}
	}
}

// If there is no room for the lookups on hold, the ones to come are reported without a
// reply. Otherwise, it would be easy to hide something.
func TestLookupsExceedLimit(t *testing.T) {
	const limit = 2048 // mirrors MAX_DNS_LOOKUPS in the C source
	c := startCapture(t, true, DNS)
	server := listenUDP(t, dnsServer)
	client := connected(t, dnsServer)

	name := newName()
	for i := range limit {
		send(t, client, server, query(uint16(i), encode(fmt.Sprintf("%d.%s", i, name)), typeA))
	}
	send(t, client, server, query(limit, encode(name), typeA))
	got, _ := c.awaitLookup(t, name)
	assert.Equal(t, int32(noReply), got.rcode)

	c.expire(t, 5*time.Second)
	seen := make(map[string]bool)
	for len(seen) < limit {
		seen[lookupOf(t, c.await(t, "lookup", func(rec record) bool { return rec.Type == DNS })).name] = true
	}
}

func TestLookupsOfSensorAreNotObserved(t *testing.T) {
	c := startCapture(t, false, DNS)
	server := listenUDP(t, dnsServer)
	client := connected(t, dnsServer)
	name := newName()
	q := query(1, encode(name), typeA)
	send(t, client, server, q)
	send(t, client, server, q)
	send(t, server, client, reply(q, 0))
	c.expire(t, 5*time.Second)

	marker := newMarker()
	require.NoError(t, exec.Command("true", marker).Run())
	c.await(t, "exec", func(rec record) bool {
		assert.False(t, rec.Type == DNS && bytes.HasPrefix(rec.params, []byte(name)))
		return executes(marker)(rec)
	})
}

// BenchmarkPacketOverhead measures how much the programs slow down packets that have nothing
// to do with DNS. Every iteration sends two packets, each of which leaves one socket and
// enters another one.
func BenchmarkPacketOverhead(b *testing.B) {
	run := func(b *testing.B) {
		server, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
		require.NoError(b, err)
		defer server.Close()
		client, err := net.DialUDP("udp", nil, server.LocalAddr().(*net.UDPAddr))
		require.NoError(b, err)
		defer client.Close()
		buf := make([]byte, 64)
		for b.Loop() {
			_, _ = client.Write(buf)
			_, addr, _ := server.ReadFromUDPAddrPort(buf)
			_, _ = server.WriteToUDPAddrPort(buf, addr)
			_, _ = client.Read(buf)
		}
	}
	b.Run("detached", run)
	b.Run("attached", func(b *testing.B) {
		startManager(b, ebpf.RingBufferOptions{RecordHandler: func(*ebpf.EventRecord) error { return nil }}, true, DNS)
		run(b)
	})
}
