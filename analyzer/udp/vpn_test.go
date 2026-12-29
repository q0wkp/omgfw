package udp

import (
	"encoding/binary"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"

	"github.com/q0wkp/omgfw/analyzer"
)

// packet is one packet, or for TCP one piece of data.
type packet struct {
	rev  bool
	data []byte
}

func c(data ...[]byte) packet { return packet{false, slices.Concat(data...)} }
func s(data ...[]byte) packet { return packet{true, slices.Concat(data...)} }

var source = rand.New(rand.NewPCG(11, 12))

func random(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(source.Uint32())
	}
	return b
}

func bytes32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func bytes64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
func le32(v uint32) []byte    { return binary.LittleEndian.AppendUint32(nil, v) }
func le64(v uint64) []byte    { return binary.LittleEndian.AppendUint64(nil, v) }

// merge applies an update to the properties, as the engine does.
func merge(m analyzer.PropMap, u *analyzer.PropUpdate) analyzer.PropMap {
	if u == nil {
		return m
	}
	if u.Type == analyzer.PropUpdateReplace {
		m = analyzer.PropMap{}
	}
	for k, v := range u.M {
		m[k] = v
	}
	return m
}

// feedUDP returns the properties a stream leaves and after how many packets it
// was done, 0 when it was not.
func feedUDP(st analyzer.UDPStream, packets []packet) (m analyzer.PropMap, doneAfter int) {
	m = analyzer.PropMap{}
	for i, p := range packets {
		u, done := st.Feed(p.rev, p.data)
		m = merge(m, u)
		if done {
			return m, i + 1
		}
	}
	return m, 0
}

func feedTCP(st analyzer.TCPStream, pieces []packet) (m analyzer.PropMap, doneAfter int) {
	m = analyzer.PropMap{}
	for i, p := range pieces {
		u, done := st.Feed(p.rev, false, false, 0, p.data)
		m = merge(m, u)
		if done {
			return m, i + 1
		}
	}
	return m, 0
}

// --- WireGuard and what is made of it

// disguise is what AmneziaWG lets both ends agree on.
type disguise struct {
	s1, s2, s4 int
	h          [4]uint32
}

func tunnelPackets(d disguise, junk int) []packet {
	a, b := uint32(0x7a51c3e9), uint32(0x1db6420f)
	var ps []packet
	for range junk {
		ps = append(ps, c(random(40+source.IntN(30))))
	}
	return append(ps,
		c(random(d.s1), le32(d.h[0]), le32(a), random(140)),
		s(random(d.s2), le32(d.h[1]), le32(b), le32(a), random(80)),
		c(random(d.s4), le32(d.h[3]), le32(b), le64(0), random(112)),
		s(random(d.s4), le32(d.h[3]), le32(a), le64(0), random(96)),
	)
}

func TestAmneziaWG(t *testing.T) {
	plain := [4]uint32{1, 2, 3, 4}
	other := [4]uint32{1748295612, 912834771, 335566121, 2099887123}
	tests := []struct {
		name    string
		packets []packet
		want    map[string]any
	}{
		{"1.0", tunnelPackets(disguise{s1: 86, s2: 34, h: other}, 7),
			map[string]any{"handshake": true, "confirmed": true, "s1": 86, "s2": 34, "s4": 0, "before": 7}},
		{"2.0, with the data moved too", tunnelPackets(disguise{s1: 15, s2: 150, s4: 21, h: other}, 0),
			map[string]any{"confirmed": true, "s4": 21, "before": 0}},
		{"only the types changed", tunnelPackets(disguise{h: other}, 0), map[string]any{"confirmed": true}},
		{"only junk in front", tunnelPackets(disguise{h: plain}, 3), map[string]any{"confirmed": nil}},
		{"the initiation sent again", append(tunnelPackets(disguise{s1: 20, h: other}, 2)[:3],
			tunnelPackets(disguise{s1: 20, s2: 9, h: other}, 0)...), map[string]any{"confirmed": true}},
		{"random packets", func() (ps []packet) {
			for i := range 200 {
				ps = append(ps, packet{i%3 == 0, random(100 + source.IntN(200))})
			}
			return ps
		}(), map[string]any{"handshake": nil}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := feedUDP((&AmneziaWGAnalyzer{}).NewUDP(analyzer.UDPInfo{}, nil), tt.packets)
			for k, want := range tt.want {
				if got[k] != want {
					t.Errorf("%s = %v, want %v (all: %v)", k, got[k], want, got)
				}
			}
		})
	}
}

func TestWireGuard(t *testing.T) {
	plain := disguise{h: [4]uint32{1, 2, 3, 4}}
	handshake := tunnelPackets(plain, 0)
	t.Run("handshake", func(t *testing.T) {
		m, done := feedUDP(newWireGuardUDPStream(nil), handshake)
		r, _ := m["handshake_response"].(analyzer.PropMap)
		if r["receiver_index_matched"] != true || done != 3 {
			t.Errorf("got %v after %d packets, want a matched response, done at the first data packet", m, done)
		}
	})
	data := func(n int, step uint64) (ps []packet) {
		for i := range n {
			index := uint32(0x11223344)
			if i%2 == 1 {
				index = 0x55667788
			}
			ps = append(ps, packet{i%2 == 1, slices.Concat(le32(4), le32(index), le64(90_000+uint64(i/2)*step), random(64))})
		}
		return ps
	}
	t.Run("after STUN on the same port", func(t *testing.T) {
		var ps []packet
		for i := range 12 {
			ps = append(ps, packet{i%2 == 1, slices.Concat([]byte{byte(i % 2), 1, 0, 0}, bytes32(0x2112a442), random(12))})
		}
		m, _ := feedUDP(newWireGuardUDPStream(nil), append(ps, handshake...))
		if r, _ := m["handshake_response"].(analyzer.PropMap); r["receiver_index_matched"] != true {
			t.Errorf("got %v", m)
		}
	})
	t.Run("up before it was watched", func(t *testing.T) {
		if m, done := feedUDP(newWireGuardUDPStream(nil), data(20, 1)); m["data"] != true || done != 12 {
			t.Errorf("got %v after %d packets", m, done)
		}
	})
	t.Run("numbers that do not follow one another", func(t *testing.T) {
		if m, _ := feedUDP(newWireGuardUDPStream(nil), data(200, 1000)); m["data"] != nil {
			t.Errorf("got %v", m)
		}
	})
}

// --- OpenVPN

// openvpnResets are the two packets that open a session, and some that follow.
func openvpnResets(mode string, hmac int) []packet {
	client, server := random(8), random(8)
	id := func(n uint32) []byte { return slices.Concat(bytes32(n), bytes32(1_800_000_000)) }
	op := func(v byte) []byte { return []byte{v << 3} }
	none, first, ack := []byte{0}, bytes32(0), slices.Concat([]byte{1}, bytes32(0), client)
	switch mode {
	case openvpnPlain:
		return []packet{c(op(7), client, none, first), s(op(8), server, ack, first), c(op(5), client, []byte{1}, bytes32(0), server)}
	case openvpnAuth:
		return []packet{c(op(7), client, random(hmac), id(1), none, first), s(op(8), server, random(hmac), id(1), ack, first)}
	case openvpnCrypt:
		return []packet{c(op(7), client, id(1), random(37)), s(op(8), server, id(1), random(49))}
	}
	return []packet{c(op(10), client, id(0x0f000001), random(37), random(290)), s(op(8), server, id(1), random(49))}
}

func scrambled(mask byte, packets int) []packet {
	ps := openvpnResets(openvpnPlain, 0)
	for i := range packets {
		ps = append(ps, packet{i%2 == 0, slices.Concat([]byte{4 << 3}, random(100))})
	}
	for _, p := range ps {
		p.data[0] ^= mask
		copy(p.data[1:], random(len(p.data)-1))
	}
	return ps
}

// inRecords puts each packet's length before it, as OpenVPN does over TCP, and
// cuts the result into pieces.
func inRecords(ps []packet, size int) (pieces []packet) {
	for _, p := range ps {
		b := slices.Concat(binary.BigEndian.AppendUint16(nil, uint16(len(p.data))), p.data)
		for len(b) > 0 {
			n := min(size, len(b))
			pieces = append(pieces, packet{p.rev, b[:n]})
			b = b[n:]
		}
	}
	return pieces
}

func TestOpenVPN(t *testing.T) {
	tests := []struct {
		name    string
		packets []packet
		want    any
	}{
		{"none", openvpnResets(openvpnPlain, 0), openvpnPlain},
		{"tls-auth with SHA-1", openvpnResets(openvpnAuth, 20), openvpnAuth},
		{"tls-auth with SHA-512", openvpnResets(openvpnAuth, 64), openvpnAuth},
		{"tls-crypt", openvpnResets(openvpnCrypt, 0), openvpnCrypt},
		{"tls-crypt-v2", openvpnResets(openvpnCryptV2, 0), openvpnCryptV2},
		{"scrambled", scrambled(0x5a, 12), openvpnXor},
		{"scrambled, too few packets to tell", scrambled(0x5a, 5), nil},
		{"another session in the answer", append(openvpnResets(openvpnPlain, 0)[:1], openvpnResets(openvpnPlain, 0)[1]), nil},
		{"the client's session right behind the server's", func() []packet {
			ps := openvpnResets(openvpnPlain, 0)[:2]
			ps[1] = s(ps[1].data[:9], ps[0].data[1:9], []byte{0}, bytes32(0))
			return ps
		}(), openvpnPlain},
		{"sessions of zeros", []packet{c([]byte{7 << 3}, make([]byte, 13)), s([]byte{8 << 3}, make([]byte, 25))}, nil},
		{"scrambled, with keys there are not yet", func() []packet {
			ps := scrambled(0x5a, 40)
			for i, p := range ps[4:] {
				p.data[0] = (4<<3 | byte(i%7+1)) ^ 0x5a
			}
			return ps
		}(), nil},
		{"14 random bytes, 26, and more", func() (ps []packet) {
			ps = []packet{c(random(14)), s(random(26))}
			for i := range 100 {
				ps = append(ps, packet{i%2 == 0, random(100)})
			}
			return ps
		}(), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &OpenVPNAnalyzer{}
			if m, _ := feedUDP(a.NewUDP(analyzer.UDPInfo{}, nil), tt.packets); m["handshake"] != tt.want {
				t.Errorf("over UDP: %v, want %v", m["handshake"], tt.want)
			}
			// One byte at a time, as sent, and with segments merged
			for _, size := range []int{1, 1448, 65000} {
				if m, _ := feedTCP(a.NewTCP(analyzer.TCPInfo{}, nil), inRecords(tt.packets, size)); m["handshake"] != tt.want {
					t.Errorf("over TCP in pieces of %d: %v, want %v", size, m["handshake"], tt.want)
				}
			}
		})
	}
}

func TestOpenVPNUpBeforeItWasWatched(t *testing.T) {
	run := func(first byte, step uint32) (ps []packet) {
		for i := range uint32(40) {
			ps = append(ps, c([]byte{first, 0, 0, 7}, bytes32(5000+i*step), random(200)))
		}
		return ps
	}
	a := &OpenVPNAnalyzer{}
	if m, done := feedUDP(a.NewUDP(analyzer.UDPInfo{}, nil), run(9<<3, 1)); m["data"] != true || done != openvpnDataRun {
		t.Errorf("got %v after %d packets", m, done)
	}
	if m, done := feedUDP(a.NewUDP(analyzer.UDPInfo{}, nil), run(9<<3, 500)); m["data"] != nil || done != 2 {
		t.Errorf("numbers far apart: got %v after %d packets", m, done)
	}
	if m, done := feedUDP(a.NewUDP(analyzer.UDPInfo{}, nil), run(0x80, 1)); len(m) != 0 || done != 1 {
		t.Errorf("another first byte: got %v after %d packets", m, done)
	}
}

// --- UDP without a header

func TestFETUDP(t *testing.T) {
	quic := slices.Concat([]byte{0xc3, 0, 0, 0, 1, 8}, random(1194))
	dns := slices.Concat([]byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 3}, []byte("www\x07example\x03com\x00\x00\x01\x00\x01"))
	flow := func(n int, header []byte, shortest int) (ps []packet) {
		for i := range n {
			ps = append(ps, packet{i%2 == 1, slices.Concat(header, random(shortest+source.IntN(900)))})
		}
		return ps
	}
	opened := func(first []byte) []packet { return append([]packet{c(first)}, flow(60, nil, 20)...) }
	tests := []struct {
		name    string
		packets []packet
		yes     any
		opening any
		done    int // at most
	}{
		{"nothing but random bytes", flow(60, nil, 20), true, nil, 39},
		{"opened as QUIC", opened(quic), true, "quic", 40},
		{"opened as DNS", opened(dns), true, "dns", 40},
		{"a byte of a header", flow(200, []byte{0x2a}, 40), nil, nil, 2 * fetMinReply},
		{"two bits of a header, as in RTP", func() []packet {
			ps := flow(200, nil, 40)
			for _, p := range ps {
				p.data[0] = p.data[0]&0x3f | 0x80
			}
			return ps
		}(), nil, nil, 39},
		{"two bits of a header on one side", func() []packet {
			ps := flow(200, nil, 40)
			for i := 0; i < len(ps); i += 2 {
				ps[i].data[0] = ps[i].data[0]&0x3f | 0x80
			}
			return ps
		}(), nil, nil, 39},
		{"only one side speaks", func() (ps []packet) {
			for range 200 {
				ps = append(ps, c(random(300)))
			}
			return ps
		}(), nil, nil, fetMaxPackets},
		{"packets too small to be sealed", append(flow(6, nil, 40), c(random(12))), nil, nil, 7},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, done := feedUDP((&FETAnalyzer{}).NewUDP(analyzer.UDPInfo{}, nil), tt.packets)
			if m["yes"] != tt.yes || m["opening"] != tt.opening {
				t.Errorf("got %v, want yes %v, opening %v", m, tt.yes, tt.opening)
			}
			if done == 0 || done > tt.done {
				t.Errorf("done after %d packets, want %d at most", done, tt.done)
			}
		})
	}
}

// --- protocols named by their first message

func TestTunnel(t *testing.T) {
	ztFrom := []byte{0x9a, 0x10, 0xf3, 0x77, 0x02}
	zerotier := slices.Concat(random(8), random(5), ztFrom, []byte{0}, random(8), []byte{1, 13, 1, 14, 0, 2},
		bytes64(1_800_000_000_000), ztFrom, []byte{0}, random(64), random(20))
	nebula := func(index uint32, message uint64) []byte {
		return slices.Concat(bytes32(0x10000000), bytes32(index), bytes64(message), random(90))
	}
	ike := func(responder []byte, version, exchange, flags, next byte) []byte {
		b := slices.Concat([]byte("\x7f\x12\x33\x91\xaa\x01\x02\x03"), responder, []byte{next, version, exchange, flags}, bytes32(0), bytes32(228), random(200))
		return b
	}
	none := make([]byte, 8)
	l2tp := slices.Concat([]byte{0xc8, 2, 0, 40}, make([]byte, 8), []byte{0x80, 8, 0, 0, 0, 0, 0, 1}, random(20))
	udp := []struct {
		name      string
		packets   []packet
		proto     any
		confirmed any
	}{
		{"Tailscale disco", []packet{c([]byte("TS\xf0\x9f\x92\xac"), random(100))}, "tailscale", true},
		{"Tailscale STUN", []packet{c([]byte{0, 1, 0, 20}, bytes32(0x2112a442), random(12), []byte("\x80\x22\x00\x08tailnode"), []byte{0x80, 0x28, 0, 4}, random(4))}, "tailscale", true},
		{"another program's STUN", []packet{c([]byte{0, 1, 0, 0}, bytes32(0x2112a442), random(12))}, nil, nil},
		{"ZeroTier", []packet{c(zerotier)}, "zerotier", true},
		{"ZeroTier's shape with two addresses", []packet{c(func() []byte { b := slices.Clone(zerotier); b[41]++; return b }())}, nil, nil},
		{"Nebula", []packet{c(nebula(0, 1)), s(nebula(77, 2))}, "nebula", true},
		{"Nebula without an answer", []packet{c(nebula(0, 1)), s(random(100))}, "nebula", false},
		{"L2TP", []packet{c(l2tp)}, "l2tp", true},
		{"IKEv2", []packet{c(ike(none, 0x20, 34, 8, 33)), s(ike(random(8), 0x20, 34, 0x20, 33))}, "ike", true},
		{"IKEv2 on port 4500", []packet{c(bytes32(0), ike(none, 0x20, 34, 8, 33)), s(bytes32(0), ike(random(8), 0x20, 34, 0x20, 33))}, "ike", true},
		{"IKEv1", []packet{c(ike(none, 0x10, 2, 0, 1)), s(ike(random(8), 0x10, 2, 0, 1))}, "ike", true},
		{"IKE of a version there is not", []packet{c(ike(none, 0x30, 34, 8, 33))}, nil, nil},
		{"RustDesk", []packet{c([]byte("\x32\x0e\x0a\x09123456789\x12\x01x"))}, "rustdesk", true},
		{"random packets", []packet{c(random(100)), s(random(100)), c(random(100)), s(random(100)), c(random(100)), s(random(100))}, nil, nil},
	}
	a := &TunnelAnalyzer{}
	for _, tt := range udp {
		t.Run(tt.name, func(t *testing.T) {
			m, _ := feedUDP(a.NewUDP(analyzer.UDPInfo{}, nil), tt.packets)
			if m["proto"] != tt.proto || m["confirmed"] != tt.confirmed {
				t.Errorf("got %v, want %v, confirmed %v", m, tt.proto, tt.confirmed)
			}
		})
	}

	text := func(s string) []byte { return []byte(s) }
	login := text(`{"version":"0.72.1","os":"linux","privilege_key":"0123456789abcdef0123456789abcdef","timestamp":1800000000}`)
	rathole := slices.Concat([]byte{0, 0, 0, 0, 1}, random(32))
	rathole[9] = 7 // no two zeros next to each other by chance
	x224 := func(rest []byte) []byte {
		return slices.Concat([]byte{3, 0, 0, byte(11 + len(rest)), byte(6 + len(rest)), 0xe0, 0, 0, 0, 0, 0}, rest)
	}
	tcp := []struct {
		name      string
		pieces    []packet
		proto     any
		confirmed any
	}{
		{"PPTP", []packet{c([]byte{0, 156, 0, 1, 0x1a, 0x2b, 0x3c, 0x4d, 0, 1, 0, 0}, random(144))}, "pptp", true},
		{"bore", []packet{c(text("{\"Hello\":0}\x00"))}, "bore", true},
		{"JSON that is not bore's", []packet{c(text("{\"hello\":0}\x00"))}, nil, nil},
		{"frp", []packet{c(text("o\x00\x00\x00\x00\x00\x00\x00"), []byte{byte(len(login))}, login)}, "frp", true},
		{"frp with one connection for all", []packet{
			c([]byte{0, 1, 0, 1, 0, 0, 0, 1, 0, 0x5c, 0, 0}), c([]byte{0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, byte(9 + len(login))}),
			c(text("o\x00\x00\x00\x00\x00\x00\x00"), []byte{byte(len(login))}, login)}, "frp", true},
		{"rathole", []packet{c(rathole), s([]byte{0, 0, 0, 0, 1}, bytesWithoutZeros(32))}, "rathole", true},
		{"rathole with encryption", []packet{c([]byte{48, 0}), c(random(48)), s([]byte{48, 0}), s(random(48))}, "rathole", true},
		{"rathole with encryption, unanswered", []packet{c([]byte{48, 0}, random(48)), s([]byte{0x15, 3, 3, 0, 2, 2, 40})}, "rathole", false},
		{"gost", []packet{c([]byte{1, 1, 0, 22, 2, 0, 19, 3, 15}, text("www.example.com"), []byte{1, 0xbb}, random(1500)), s([]byte{1, 0, 0, 0}, random(1000))}, "gost", true},
		{"a list that does not add up", []packet{c([]byte{1, 1, 0, 22, 2, 0, 20, 3, 15}, text("www.example.com"), []byte{1, 0xbb}), s([]byte{1, 0, 0, 0})}, nil, nil},
		{"a list with an unknown feature", []packet{c([]byte{1, 1, 0, 4, 9, 0, 1, 3}), s([]byte{1, 0, 0, 0})}, nil, nil},
		{"gost, answered with something else", []packet{c([]byte{1, 1, 0, 4, 2, 0, 1, 3}), s([]byte{1, 0, 0, 9, 9, 9})}, "gost", false},
		{"SOCKS inside TLS", []packet{c([]byte{5, 2, 0, 0x80}), s([]byte{5, 0x80})}, "socks", true},
		{"SOCKS in the clear", []packet{c([]byte{5, 2, 0, 0x80}), s([]byte{5, 0})}, "socks", false},
		{"a length of 48 and text", []packet{c([]byte{48, 0}, text(strings.Repeat("ab", 24))), s([]byte{48, 0}, random(48))}, nil, nil},
		{"more than SOCKS sends", []packet{c([]byte{5, 2, 0, 0x80, 7}), s([]byte{5, 0x80})}, nil, nil},
		{"no method of SOCKS", []packet{c([]byte{5, 1, 0xff}), s([]byte{5, 0xff})}, nil, nil},
		{"tinc", []packet{c(text("0 laptop 17.7\n")), s(text("0 server 17.7\n"))}, "tinc", true},
		{"RDP", []packet{c(x224([]byte{1, 0, 8, 0, 3, 0, 0, 0})), s([]byte{3, 0, 0, 19, 14, 0xd0}, random(13))}, "rdp", true},
		{"a machine's controller", []packet{c(x224([]byte{0xc0, 1, 10, 0xc1, 2, 1, 0})), s([]byte{3, 0, 0, 19, 14, 0xd0}, random(13))}, nil, nil},
		{"VNC", []packet{s(text("RFB 003.008\n"))}, "vnc", true},
		{"TeamViewer", []packet{c([]byte{0x17, 0x24, 0x0a, 0x20}, random(40)), s([]byte{0x17, 0x24, 0x0b, 0x20}, random(40))}, "teamviewer", true},
		{"HTTP", []packet{c(text("GET / HTTP/1.1\r\nHost: a\r\n\r\n"))}, nil, nil},
		{"random bytes", []packet{c(random(600))}, nil, nil},
	}
	// Those whose sender sends nothing more before it has the answer
	alone := []string{"RDP", "SOCKS inside TLS", "SOCKS in the clear", "rathole with encryption",
		"rathole with encryption, unanswered"}
	for _, tt := range tcp {
		t.Run(tt.name, func(t *testing.T) {
			m, _ := feedTCP(a.NewTCP(analyzer.TCPInfo{}, nil), tt.pieces)
			if m["proto"] != tt.proto || m["confirmed"] != tt.confirmed {
				t.Errorf("got %v, want %v, confirmed %v", m, tt.proto, tt.confirmed)
			}
			// The first message with what follows it in one piece
			first, rest := tt.pieces[0], tt.pieces[1:]
			for len(rest) > 0 && rest[0].rev == first.rev {
				first.data, rest = slices.Concat(first.data, rest[0].data), rest[1:]
			}
			joined := append([]packet{{first.rev, slices.Concat(first.data, random(3000))}}, rest...)
			if tt.proto != nil && !slices.Contains(alone, tt.name) {
				if m, _ := feedTCP(a.NewTCP(analyzer.TCPInfo{}, nil), joined); m["proto"] != tt.proto {
					t.Errorf("merged with what follows: got %v, want %v", m, tt.proto)
				}
			}
		})
	}
}

func bytesWithoutZeros(n int) []byte {
	b := random(n)
	for i := range b {
		b[i] |= 1
	}
	return b
}

// --- what each costs

func benchmarkUDP(b *testing.B, a analyzer.UDPAnalyzer, packets []packet) {
	b.ReportAllocs()
	n := 0
	for b.Loop() {
		st := a.NewUDP(analyzer.UDPInfo{}, nil)
		for _, p := range packets {
			n++
			if _, done := st.Feed(p.rev, p.data); done {
				break
			}
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(n), "ns/packet")
	b.ReportMetric(float64(n)/float64(b.N), "packets/stream")
}

func BenchmarkUDP(b *testing.B) {
	var sealed, rtp []packet
	for i := range 200 {
		sealed = append(sealed, packet{i%2 == 1, random(1200)})
		rtp = append(rtp, packet{i%2 == 1, slices.Concat([]byte{0x80, 0x78}, bytes32(uint32(i)), random(160))})
	}
	for _, a := range []analyzer.UDPAnalyzer{&AmneziaWGAnalyzer{}, &FETAnalyzer{}, &OpenVPNAnalyzer{}, &TunnelAnalyzer{}, &WireGuardAnalyzer{}} {
		b.Run(a.Name()+"/sealed", func(b *testing.B) { benchmarkUDP(b, a, sealed) })
		b.Run(a.Name()+"/call", func(b *testing.B) { benchmarkUDP(b, a, rtp) })
	}
}
