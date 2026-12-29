package udp

import (
	"bytes"
	"encoding/binary"

	"github.com/q0wkp/omgfw/analyzer"
	"github.com/q0wkp/omgfw/analyzer/utils"
)

var (
	_ analyzer.UDPAnalyzer = (*TunnelAnalyzer)(nil)
	_ analyzer.TCPAnalyzer = (*TunnelAnalyzer)(nil)
)

// TunnelAnalyzer names VPN, tunnel and remote control protocols by the first
// message of a stream, on any port. Each has a message that nothing else sends:
// a magic number, or several fields that must agree with each other and with the
// message's size. "proto" is the protocol, "class" what it means:
//
//	vpn       joins the device to another network
//	reverse   opens the device, or its network, to others through a relay
//	remote    shows and controls a screen
//	proxy     asks a server to connect to another for it
//
// "confirmed" is true once the server's answer fits as well, for the protocols
// whose first message alone could be a chance or a scan.
type TunnelAnalyzer struct{}

const (
	tunnelVPN     = "vpn"
	tunnelReverse = "reverse"
	tunnelRemote  = "remote"
	tunnelProxy   = "proxy"
	// tunnelMaxPackets is how many packets are looked at for an answer
	tunnelMaxPackets = 6
	// tunnelMaxHead is how much of a TCP stream's first message is kept
	tunnelMaxHead = 512
	// tunnelMaxAnswer is the length of the longest answer that is looked for
	tunnelMaxAnswer = 50
	// tunnelMaxWait is how many segments a side may send before the other's
	// answer is given up
	tunnelMaxWait = 32
)

func (a *TunnelAnalyzer) Name() string {
	return "tunnel"
}

func (a *TunnelAnalyzer) Limit() int {
	return 0
}

func (a *TunnelAnalyzer) NewUDP(info analyzer.UDPInfo, logger analyzer.Logger) analyzer.UDPStream {
	return &tunnelUDPStream{}
}

func (a *TunnelAnalyzer) NewTCP(info analyzer.TCPInfo, logger analyzer.Logger) analyzer.TCPStream {
	return &tunnelTCPStream{}
}

// tunnelMatch is what a first message says. answer checks the other side's, and
// is nil where none is needed.
type tunnelMatch struct {
	proto, class string
	answer       func(data []byte) bool
}

func (m *tunnelMatch) props(confirmed bool) *analyzer.PropUpdate {
	return &analyzer.PropUpdate{
		Type: analyzer.PropUpdateReplace,
		M:    analyzer.PropMap{"proto": m.proto, "class": m.class, "confirmed": confirmed},
	}
}

type tunnelUDPStream struct {
	found   *tunnelMatch
	rev     bool // the side that sent the message found
	packets int
}

func (s *tunnelUDPStream) Feed(rev bool, data []byte) (u *analyzer.PropUpdate, done bool) {
	if len(data) == 0 {
		return nil, false
	}
	s.packets++
	if s.found == nil {
		s.found = matchUDP(data)
		if s.found == nil {
			return nil, s.packets >= tunnelMaxPackets
		}
		s.rev = rev
		return s.found.props(s.found.answer == nil), s.found.answer == nil
	}
	if rev != s.rev && s.found.answer(data) {
		return s.found.props(true), true
	}
	return nil, s.packets >= tunnelMaxPackets
}

func (s *tunnelUDPStream) Close(limited bool) *analyzer.PropUpdate {
	return nil
}

func matchUDP(p []byte) *tunnelMatch {
	switch {
	case isTailscaleDisco(p), isTailscaleSTUN(p):
		return &tunnelMatch{proto: "tailscale", class: tunnelVPN}
	case isZeroTierHello(p):
		return &tunnelMatch{proto: "zerotier", class: tunnelVPN}
	case isNebulaHandshake(p, 1):
		return &tunnelMatch{proto: "nebula", class: tunnelVPN,
			answer: func(r []byte) bool { return isNebulaHandshake(r, 2) }}
	case isL2TPStart(p):
		return &tunnelMatch{proto: "l2tp", class: tunnelVPN}
	case isRustDeskRegister(p):
		return &tunnelMatch{proto: "rustdesk", class: tunnelRemote}
	}
	if spi := ikeStart(p); spi != nil {
		var want [8]byte
		copy(want[:], spi)
		return &tunnelMatch{proto: "ike", class: tunnelVPN,
			answer: func(r []byte) bool {
				r = bytes.TrimPrefix(r, []byte{0, 0, 0, 0})
				return len(r) >= ikeHeader && [8]byte(r[:8]) == want
			}}
	}
	return nil
}

// Tailscale's path discovery: a magic number of 6 bytes, the sender's key (32)
// and a nonce (24), then a sealed message.
// https://github.com/tailscale/tailscale/blob/main/disco/disco.go
func isTailscaleDisco(p []byte) bool {
	return len(p) >= 62 && string(p[:6]) == "TS\xf0\x9f\x92\xac"
}

// Its STUN requests carry the attribute SOFTWARE with the value "tailnode".
func isTailscaleSTUN(p []byte) bool {
	return isSTUN(p) && p[0] == 0 && p[1] == 1 && bytes.Contains(p[20:], []byte("\x80\x22\x00\x08tailnode"))
}

// isSTUN: two zero bits, the length of what follows the header, and the fixed
// value of RFC 5389.
func isSTUN(p []byte) bool {
	return len(p) >= 20 && p[0]&0xc0 == 0 && int(binary.BigEndian.Uint16(p[2:])) == len(p)-20 &&
		binary.BigEndian.Uint32(p[4:]) == 0x2112a442
}

// ZeroTier's HELLO is sent in clear: packet number (8 bytes), destination (5),
// source (5), flags with cipher 0, tag (8), verb 1, protocol version, software
// version (4), time (8, in milliseconds), then the sender's identity, which
// begins with the same address as the source and the key's type, 0.
// https://github.com/zerotier/ZeroTierOne/blob/dev/node/Packet.hpp
func isZeroTierHello(p []byte) bool {
	const source, flags, verb, version, time, identity = 13, 18, 27, 28, 33, 41
	return len(p) >= identity+5+1+64 && p[flags]&0x38 == 0 && p[verb]&0x1f == 1 &&
		p[version] >= 4 && p[version] < 32 && allZero(p[time:time+2]) && p[identity+5] == 0 &&
		bytes.Equal(p[source:source+5], p[identity:identity+5]) && !allZero(p[source:source+5])
}

// Nebula's header: version and type in a byte (1 and 0, a handshake), subtype 0,
// two reserved bytes, the receiver's index, a counter that is the number of the
// handshake's message. The first has no index to name yet.
// https://github.com/slackhq/nebula/blob/master/header/header.go
func isNebulaHandshake(p []byte, message uint64) bool {
	return len(p) >= 16+32 && binary.BigEndian.Uint32(p) == 0x10000000 &&
		(binary.BigEndian.Uint32(p[4:]) == 0) == (message == 1) &&
		binary.BigEndian.Uint64(p[8:]) == message
}

// L2TP's first message, SCCRQ: a control message with length and numbers,
// version 2, no tunnel yet, and the message type as its first attribute.
// RFC 2661, sections 3.1 and 6.1.
func isL2TPStart(p []byte) bool {
	return len(p) >= 20 && p[0] == 0xc8 && p[1] == 0x02 && int(binary.BigEndian.Uint16(p[2:])) == len(p) &&
		allZero(p[4:12]) && bytes.Equal(p[12:20], []byte{0x80, 8, 0, 0, 0, 0, 0, 1})
}

const ikeHeader = 28

// ikeStart returns the initiator's number when p opens an IKE exchange, version
// 1 or 2, with or without the four zero bytes that port 4500 puts first.
// RFC 7296, section 3.1; RFC 2408, section 3.1.
func ikeStart(p []byte) []byte {
	if len(p) > 4 && allZero(p[:4]) {
		p = p[4:]
	}
	if len(p) < ikeHeader || allZero(p[:8]) || !allZero(p[8:16]) || !allZero(p[20:24]) ||
		int(binary.BigEndian.Uint32(p[24:])) != len(p) {
		return nil
	}
	next, version, exchange, flags := p[16], p[17], p[18], p[19]
	v2 := next == 33 && version == 0x20 && exchange == 34 && flags == 0x08
	v1 := next == 1 && version == 0x10 && (exchange == 2 || exchange == 4) && flags == 0
	if !v1 && !v2 {
		return nil
	}
	return p[:8]
}

// RustDesk registers its number with the rendezvous server: field 6 of a
// protobuf message, holding field 1, the number in digits.
// https://github.com/rustdesk/hbb_common/blob/main/protos/rendezvous.proto
func isRustDeskRegister(p []byte) bool {
	if len(p) < 10 || p[0] != 0x32 || int(p[1]) != len(p)-2 || p[2] != 0x0a || int(p[3]) < 6 || int(p[3]) > 16 ||
		len(p) < 4+int(p[3]) {
		return false
	}
	for _, c := range p[4 : 4+int(p[3])] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

type tunnelTCPStream struct {
	heads  [2][]byte
	found  *tunnelMatch
	rev    bool
	waited int
}

func (s *tunnelTCPStream) Feed(rev, start, end bool, skip int, data []byte) (u *analyzer.PropUpdate, done bool) {
	if skip != 0 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}
	side := 0
	if rev {
		side = 1
	}
	head := append(s.heads[side], data[:min(len(data), tunnelMaxHead-len(s.heads[side]))]...)
	s.heads[side] = head
	if s.found == nil {
		m, more := matchTCP(rev, head)
		if m == nil {
			// The other side may still be the one to tell
			return nil, !more
		}
		s.found, s.rev = m, rev
		return m.props(m.answer == nil), m.answer == nil
	}
	if rev == s.rev {
		s.waited++
		return nil, s.waited >= tunnelMaxWait
	}
	if s.found.answer(head) {
		return s.found.props(true), true
	}
	// An answer can come in pieces, its length before the rest
	s.waited++
	return nil, len(head) >= tunnelMaxAnswer || s.waited >= tunnelMaxWait
}

func (s *tunnelTCPStream) Close(limited bool) *analyzer.PropUpdate {
	s.heads = [2][]byte{}
	return nil
}

// matchTCP looks at what a side sent first. more is true while the message could
// still turn out to be one of those looked for.
func matchTCP(rev bool, p []byte) (m *tunnelMatch, more bool) {
	if rev {
		// Screen sharing in which the server speaks first: "RFB 003.008\n"
		if len(p) >= 12 && string(p[:4]) == "RFB " && p[7] == '.' && p[11] == '\n' {
			return &tunnelMatch{proto: "vnc", class: tunnelRemote}, false
		}
		return nil, false
	}
	switch {
	case isPPTPStart(p):
		return &tunnelMatch{proto: "pptp", class: tunnelVPN}, false
	case isBore(p):
		return &tunnelMatch{proto: "bore", class: tunnelReverse}, false
	case isFRPLogin(p):
		return &tunnelMatch{proto: "frp", class: tunnelReverse}, false
	case isRatholeHello(p):
		return &tunnelMatch{proto: "rathole", class: tunnelReverse, answer: isRatholeHello}, false
	case isRatholeNoise(p):
		return &tunnelMatch{proto: "rathole", class: tunnelReverse, answer: isRatholeNoise}, false
	case isGostRelay(p):
		return &tunnelMatch{proto: "gost", class: tunnelProxy, answer: isGostReply}, false
	case isPrivateSOCKS(p):
		return &tunnelMatch{proto: "socks", class: tunnelProxy,
			answer: func(r []byte) bool {
				return len(r) == 2 && r[0] == 5 && r[1] != 0xff && r[1] >= 0x80 && bytes.IndexByte(p[2:], r[1]) >= 0
			}}, false
	case isTinc(p):
		return &tunnelMatch{proto: "tinc", class: tunnelVPN, answer: isTinc}, false
	case isRDPRequest(p):
		return &tunnelMatch{proto: "rdp", class: tunnelRemote,
			answer: func(r []byte) bool { return len(r) >= 6 && r[0] == 3 && r[1] == 0 && r[5] == 0xd0 }}, false
	case isTeamViewer(p):
		return &tunnelMatch{proto: "teamviewer", class: tunnelRemote, answer: isTeamViewer}, false
	}
	// frp with its connections in one (yamux) first opens a stream, with a
	// message of data (0) or of the window's size (1), each a packet of its own,
	// and sends the login after that
	yamux := len(p) < tunnelMaxHead && len(p) >= 12 && p[0] == 0 && p[1] <= 1 && p[2] == 0 && p[3] == 1
	return nil, yamux || string(p) == "0\x00" // rathole's length, which it sends by itself
}

// PPTP: length 156, message type 1, the magic number, start of a control
// connection. RFC 2637, section 2.1.
func isPPTPStart(p []byte) bool {
	return len(p) >= 12 && bytes.Equal(p[:10], []byte{0, 156, 0, 1, 0x1a, 0x2b, 0x3c, 0x4d, 0, 1})
}

// bore sends JSON that ends with a zero byte: {"Hello":<port>} to open a
// tunnel, {"Accept":"<id>"} for each connection it hands over.
// https://github.com/ekzhang/bore/blob/main/src/shared.rs
func isBore(p []byte) bool {
	end := bytes.IndexByte(p, 0)
	if end < 0 {
		return false
	}
	p = p[:end]
	for _, prefix := range []string{`{"Hello":`, `{"Accept":"`, `{"Authenticate":"`} {
		if bytes.HasPrefix(p, []byte(prefix)) && p[len(p)-1] == '}' {
			return true
		}
	}
	return false
}

// frp's login without TLS: 'o', the size in 8 bytes, then JSON that holds
// "privilege_key", after yamux headers of 12 bytes when connections share one.
// https://github.com/fatedier/frp/blob/dev/pkg/msg/msg.go
func isFRPLogin(p []byte) bool {
	at := bytes.Index(p[:min(len(p), 48)], []byte("o\x00\x00\x00\x00\x00\x00"))
	return at >= 0 && len(p) > at+10 && p[at+9] == '{' &&
		(bytes.Contains(p, []byte(`"privilege_key"`)) || bytes.Contains(p, []byte(`"run_id"`)))
}

// rathole without encryption: message 0 or 1 in 4 bytes, protocol version 1, a
// digest of 32 bytes. The server answers with the same.
// https://github.com/rathole-org/rathole/blob/main/src/protocol.rs
func isRatholeHello(p []byte) bool {
	return len(p) >= 37 && p[0] <= 1 && allZero(p[1:4]) && p[4] == 1 && !bytes.Contains(p[5:37], []byte{0, 0})
}

// rathole with its own encryption: the Noise pattern NK, whose two messages hold
// a key of 32 bytes and a tag of 16 and nothing else, each behind its length in
// two bytes. Neither side sends more before it has the other's.
func isRatholeNoise(p []byte) bool {
	return len(p) == 50 && p[0] == 48 && p[1] == 0 && utils.LooksRandom(p[2:])
}

// gost's relay protocol: version 1, a command (connect, bind or associate, with
// a flag for UDP), and the length of a list of features, each with a type, a
// length and that many bytes. The answer has a status in the command's place.
// https://github.com/go-gost/relay
func isGostRelay(p []byte) bool {
	return len(p) >= 4 && p[0] == 1 && p[1]&^0x80 >= 1 && p[1]&^0x80 <= 3 && gostFeatures(p) > 0
}

func isGostReply(p []byte) bool {
	return len(p) >= 4 && p[0] == 1 && p[1] == 0 && gostFeatures(p) >= 0
}

// gostFeatures counts the features of a message, and is -1 when they do not fill
// their list exactly.
func gostFeatures(p []byte) (n int) {
	size := int(binary.BigEndian.Uint16(p[2:]))
	if len(p) < 4+size {
		return -1
	}
	for list := p[4 : 4+size]; len(list) > 0; n++ {
		if len(list) < 3 || list[0] < 1 || list[0] > 4 {
			return -1
		}
		end := 3 + int(binary.BigEndian.Uint16(list[1:]))
		if len(list) < end {
			return -1
		}
		list = list[end:]
	}
	return n
}

// SOCKS 5 whose client offers a method of the range left for private use, such
// as gost's, which continues inside TLS. When the server takes it, the address
// that the client asks for is not to be seen. RFC 1928, section 3.
func isPrivateSOCKS(p []byte) bool {
	if len(p) < 3 || p[0] != 5 || int(p[1]) != len(p)-2 {
		return false
	}
	for _, method := range p[2:] {
		if method >= 0x80 && method != 0xff {
			return true
		}
	}
	return false
}

// RDP: a TPKT header, then the connection request of X.224.
// [MS-RDPBCGR], section 2.2.1.1.
func isRDPRequest(p []byte) bool {
	if len(p) < 11 || p[0] != 3 || p[1] != 0 || int(binary.BigEndian.Uint16(p[2:])) != len(p) ||
		int(p[4]) != len(p)-5 || p[5] != 0xe0 {
		return false
	}
	// What follows is a cookie or token in text, or the security protocols the
	// client can do. Controllers of machines (S7, MMS) use the same request with
	// parameters of X.224, numbered from 0xc0.
	rest := p[11:]
	return len(rest) == 0 || rest[0] == 1 || bytes.HasPrefix(rest, []byte("Cookie: "))
}

// tinc's connection for control begins with the request ID: number 0, the
// node's name, protocol version 17. The other end greets the same way.
// https://tinc-vpn.org/documentation/Authentication-protocol.html
func isTinc(p []byte) bool {
	line, _, ok := bytes.Cut(p[:min(len(p), 80)], []byte("\n"))
	f := bytes.Fields(line)
	return ok && len(f) == 3 && string(f[0]) == "0" && (string(f[2]) == "17" || bytes.HasPrefix(f[2], []byte("17.")))
}

// TeamViewer's packets begin with one of two magic numbers.
func isTeamViewer(p []byte) bool {
	return len(p) >= 9 && (p[0] == 0x17 && p[1] == 0x24 || p[0] == 0x11 && p[1] == 0x30) && p[2] <= 0x40
}
