package quic

import (
	"bytes"
	"crypto"
	"encoding/binary"
	"fmt"
	"runtime"
	"testing"

	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/hkdf"
)

func TestAssembleCryptoFrames(t *testing.T) {
	for _, tt := range []struct {
		name   string
		frames []cryptoFrame
		want   string
	}{
		{"reordered", []cryptoFrame{{2, []byte("cd")}, {0, []byte("ab")}}, "abcd"},
		{"gap", []cryptoFrame{{0, []byte("ab")}, {3, []byte("d")}}, "ab"},
		{"missing start", []cryptoFrame{{2, []byte("cd")}}, ""},
		{"duplicate", []cryptoFrame{{0, []byte("ab")}, {0, []byte("ab")}, {2, []byte("cd")}}, "abcd"},
		{"overlap", []cryptoFrame{{0, []byte("abc")}, {1, []byte("bcde")}}, "abcde"},
		{"contained", []cryptoFrame{{0, []byte("abcd")}, {1, []byte("bc")}}, "abcd"},
		{"empty", nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := assembleCryptoFrames(tt.frames); string(got) != tt.want {
				t.Fatalf("assembled = %q, want %q", got, tt.want)
			}
		})
	}
}

func cryptoPayload(offset uint64, data []byte) []byte {
	b := quicvarint.Append(nil, cryptoFrameType)
	b = quicvarint.Append(b, offset)
	b = quicvarint.Append(b, uint64(len(data)))
	return append(b, data...)
}

// Protect a client Initial so tests exercise header protection and AEAD as well
// as reassembly, with both version-specific key labels and packet types.
func initialPacket(t testing.TB, version uint32, pn byte, payload []byte) []byte {
	t.Helper()
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	return initialPacketTo(t, version, dcid, dcid, pn, payload)
}

// initialPacketTo makes one whose destination is not the ID its keys are made
// from, as all are once the client knows its server's ID.
func initialPacketTo(t testing.TB, version uint32, dcid, origin []byte, pn byte, payload []byte) []byte {
	t.Helper()
	secret := hkdf.Extract(crypto.SHA256.New, origin, getSalt(version))
	secret = hkdfExpandLabel(crypto.SHA256.New, secret, "client in", nil, crypto.SHA256.Size())
	key, err := NewInitialProtectionKey(secret, version)
	if err != nil {
		t.Fatal(err)
	}
	first := byte(0xc0)
	if version == V2 {
		first = 0xd0
	}
	header := binary.BigEndian.AppendUint32([]byte{first}, version)
	header = append(header, byte(len(dcid)))
	header = append(header, dcid...)
	header = append(header, 0, 0) // Empty SCID and token.
	payload = append(bytes.Clone(payload), make([]byte, 32)...)
	header = quicvarint.Append(header, uint64(1+len(payload)+key.aead.Overhead()))
	pnOffset := len(header)
	header = append(header, pn)
	packet := key.aead.Seal(header, key.nonce(int64(pn)), payload, header)
	mask := key.headerProtection(packet[pnOffset+4 : pnOffset+4+16])
	packet[0] ^= mask[0] & 0x0f
	packet[pnOffset] ^= mask[1]
	return packet
}

func TestCryptoStream(t *testing.T) {
	for _, version := range []uint32{V1, V2} {
		t.Run(fmt.Sprintf("%08x", version), func(t *testing.T) {
			first := initialPacket(t, version, 0, cryptoPayload(2, []byte("cdef")))
			second := initialPacket(t, version, 1, cryptoPayload(0, []byte("abcd")))
			var c CryptoStream
			if err := c.Feed(first); err != nil {
				t.Fatal(err)
			}
			if len(c.Stream()) != 0 {
				t.Fatal("exposed a fragment before offset zero")
			}
			if err := c.Feed(second); err != nil || string(c.Stream()) != "abcdef" {
				t.Fatalf("reassembly: %q, %v", c.Stream(), err)
			}
			var coalesced CryptoStream
			if err := coalesced.Feed(bytes.Join([][]byte{first, second}, nil)); err != nil || string(coalesced.Stream()) != "abcdef" {
				t.Fatalf("coalesced reassembly: %q, %v", coalesced.Stream(), err)
			}
			// Handshake packets have a length but no token; skip them when
			// walking a datagram that also contains client Initial packets.
			handshakeType := byte(2)
			if version == V2 {
				handshakeType = 3
			}
			handshake := binary.BigEndian.AppendUint32([]byte{0xc0 | handshakeType<<4}, version)
			handshake = append(handshake, 0, 0, 1, 0) // Empty IDs, length 1, payload.
			var mixed CryptoStream
			if err := mixed.Feed(bytes.Join([][]byte{first, handshake, second}, nil)); err != nil || string(mixed.Stream()) != "abcdef" {
				t.Fatalf("non-Initial packet interrupted reassembly: %q, %v", mixed.Stream(), err)
			}
			for _, bad := range [][]byte{
				append([]byte{first[0] &^ 0x80}, first[1:]...),
				append([]byte{first[0], 0xff, 0xff, 0xff, 0xff}, first[5:]...),
			} {
				var invalid CryptoStream
				if err := invalid.Feed(bad); err == nil {
					t.Fatal("accepted a short header or unsupported version")
				}
			}
			// A damaged packet must not bind the connection or retain fragments.
			bad := bytes.Clone(first)
			bad[len(bad)-1] ^= 1
			var corrupt CryptoStream
			if err := corrupt.Feed(bad); err == nil || len(corrupt.conns) != 0 {
				t.Fatal("accepted an unauthenticated packet")
			}
			for n := 0; n < len(first); n++ {
				var truncated CryptoStream
				if err := truncated.Feed(first[:n]); err == nil {
					t.Fatalf("accepted packet truncated to %d bytes", n)
				}
			}
		})
	}
}

// Packets of another connection in front, between or in the same datagram do not
// hide the one whose ClientHello is complete.
func TestCryptoStreamConnections(t *testing.T) {
	id := func(b byte) []byte { return bytes.Repeat([]byte{b}, 8) }
	packet := func(dcid, origin byte, pn byte, offset uint64, data string) []byte {
		return initialPacketTo(t, V1, id(dcid), id(origin), pn, cryptoPayload(offset, []byte(data)))
	}
	ack := []byte{ackFrameType, 1, 0, 1, 0, 0, 0} // two ranges
	for _, tt := range []struct {
		name      string
		datagrams [][]byte
	}{
		{"another first", [][]byte{packet(9, 9, 0, 0, "x"), packet(1, 1, 0, 0, "ab"), packet(1, 1, 1, 2, "cd")}},
		{"another between", [][]byte{packet(1, 1, 0, 0, "ab"), packet(9, 9, 0, 0, "x"), packet(1, 1, 1, 2, "cd")}},
		{"after a Retry", [][]byte{packet(1, 1, 0, 0, "ab"), packet(5, 5, 1, 0, "ab"), packet(5, 5, 2, 2, "cd")}},
		{"to the ID the server chose", [][]byte{packet(1, 1, 0, 2, "cd"), packet(7, 1, 1, 0, "ab")}},
		{
			"sent again with an acknowledgement",
			[][]byte{packet(1, 1, 0, 2, "cd"), initialPacketTo(t, V1, id(7), id(1), 1, append(ack, cryptoPayload(0, []byte("ab"))...))},
		},
		{"another in the same datagram", [][]byte{append(packet(1, 1, 0, 0, "ab"), packet(9, 9, 0, 0, "x")...), packet(1, 1, 1, 2, "cd")}},
		{
			"two others",
			[][]byte{packet(1, 1, 0, 0, "ab"), packet(2, 2, 0, 0, "x"), packet(3, 3, 0, 0, "x"), packet(1, 1, 1, 2, "cd")},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var c CryptoStream
			for i, d := range tt.datagrams {
				if err := c.Feed(d); err != nil {
					t.Fatalf("datagram %d: %v", i, err)
				}
			}
			if got := string(c.Stream()); got != "abcd" {
				t.Fatalf("got %q", got)
			}
		})
	}
	var c CryptoStream
	for b := range byte(3 * maxCryptoConns) {
		if err := c.Feed(packet(b, b, 0, 0, string(make([]byte, MaxCryptoStreamSize*2/3)))); err != nil {
			t.Fatal(err)
		}
		if len(c.conns) != 1 {
			t.Fatalf("%d connections are kept past the limit", len(c.conns))
		}
	}
	for b := range byte(3 * maxCryptoConns) {
		if err := c.Feed(packet(b, b, 0, 0, "x")); err != nil {
			t.Fatal(err)
		}
	}
	if len(c.conns) != maxCryptoConns {
		t.Fatalf("%d connections are followed", len(c.conns))
	}
}

// Whatever frames a device sends, a stream holds no more than 16 KB.
func TestCryptoStreamMemory(t *testing.T) {
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	for _, tt := range []struct{ conns, frames, size int }{
		{1, 96, 1}, {1, 96, 60}, {1, 6, 1000}, {3, 32, 1}, {3, 32, 60}, {4, 96, 60}, {8, 2, 1000},
	} {
		const n = 100
		before := heap()
		streams := make([]CryptoStream, n)
		for i := range streams {
			for conn := range tt.conns {
				id := []byte{byte(conn), byte(i)}
				for first := 0; first < tt.frames; first += 4 {
					var payload []byte
					for f := first; f < min(first+4, tt.frames); f++ {
						// None is the beginning, so that all are kept
						payload = append(payload, cryptoPayload(uint64(1+f*(tt.size+1)), make([]byte, tt.size))...)
					}
					_ = streams[i].Feed(initialPacketTo(t, V1, id, id, byte(first), payload))
				}
			}
		}
		if per := int64(heap()-before) / n; per > 16<<10 {
			t.Errorf("%+v: %d bytes a stream", tt, per)
		} else {
			t.Logf("%+v: %d bytes a stream", tt, per)
		}
		runtime.KeepAlive(streams)
	}
}

// A datagram full of small packets that open nothing costs little.
func BenchmarkCryptoStreamCoalesced(b *testing.B) {
	var datagram []byte
	for i := byte(0); len(datagram) < 1440; i++ {
		datagram = append(datagram, 0xc0, 0, 0, 0, 1, 1, i, 0, 0, 20)
		datagram = append(datagram, make([]byte, 20)...)
	}
	for b.Loop() {
		var c CryptoStream
		if c.Feed(datagram) == nil {
			b.Fatal("read something")
		}
	}
}

func TestCryptoFrameLimits(t *testing.T) {
	for _, payload := range [][]byte{
		quicvarint.Append(cryptoPayload(0, nil)[:2], 1<<40),
		cryptoPayload(MaxCryptoStreamSize, []byte{1}),
		cryptoPayload(1<<40, nil),
		bytes.Repeat(cryptoPayload(0, nil), maxCryptoFrames+1),
	} {
		if _, err := extractCryptoFrames(payload); err == nil {
			t.Fatal("accepted oversized or truncated CRYPTO frame")
		}
	}
	var c CryptoStream
	packet := func(offset uint64) []byte {
		return initialPacket(t, V1, 0, cryptoPayload(offset, bytes.Repeat([]byte{1}, MaxCryptoStreamSize/2)))
	}
	for range 2 { // what is sent again counts once
		for offset := range uint64(2) {
			if err := c.Feed(packet(offset)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := c.Feed(packet(2)); err == nil || c.conns[0].size > MaxCryptoStreamSize {
		t.Fatal("failed to bound retained fragments")
	}
}

func FuzzCryptoStream(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0xc0, 0, 0, 0, 1})
	f.Add(initialPacket(f, V1, 0, cryptoPayload(0, []byte("ClientHello"))))
	f.Add(initialPacket(f, V2, 0, cryptoPayload(2, []byte("fragment"))))
	f.Fuzz(func(t *testing.T, data []byte) {
		var c CryptoStream
		before := bytes.Clone(data)
		for range 3 { // sent again
			_ = c.Feed(data)
			_ = c.Stream()
		}
		if !bytes.Equal(data, before) {
			t.Fatal("changed the datagram")
		}
	})
}

// FuzzInitialPayload gives payloads to packets that decrypt, which random bytes
// never do.
func FuzzInitialPayload(f *testing.F) {
	f.Add([]byte{}, uint8(0))
	f.Add(cryptoPayload(0, []byte("ClientHello")), uint8(1))
	f.Add(append([]byte{ackECNFrameType, 1, 0, 1, 0, 0, 0, 1, 2, 3}, cryptoPayload(3, []byte("fragment"))...), uint8(2))
	f.Fuzz(func(t *testing.T, payload []byte, cuts uint8) {
		var c CryptoStream
		for i := range byte(6) {
			id := []byte{cuts >> i & 1}
			at := len(payload) * int(i) / 6 * int(cuts&3)
			_ = c.Feed(initialPacketTo(t, V1, id, id, i, payload[min(at, len(payload)):]))
			if n := len(c.Stream()); n > MaxCryptoStreamSize {
				t.Fatalf("%d bytes", n)
			}
			frames, size := 0, 0
			for _, conn := range c.conns {
				frames += len(conn.frames)
				size += conn.size
			}
			if frames > maxCryptoFrames || size > MaxCryptoStreamSize || len(c.conns) > maxCryptoConns {
				t.Fatalf("%d frames, %d bytes, %d connections are kept", frames, size, len(c.conns))
			}
		}
	})
}
