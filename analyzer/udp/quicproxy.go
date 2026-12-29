package udp

import (
	"bytes"
	"math/bits"
	"sync"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
	"github.com/q0wkp/omgfw/analyzer/internal"
	"github.com/q0wkp/omgfw/analyzer/internal/hello"
	"github.com/q0wkp/omgfw/analyzer/internal/quic"
)

// QUICProxyAnalyzer looks for the proxies that ride on QUIC or on UDP that looks random: Hysteria 2 (bare,
// with Salamander or Gecko, with port hopping), Hysteria 1, TUIC, Juicity and the QUIC transports of
// sing-box and Xray. Its properties, under "quicproxy":
//
//	quic                  the stream starts with a QUIC Initial whose ClientHello was read
//	ja4, stack, alpn, sni the ClientHello: FoxIO's JA4 with "q", the QUIC stack it belongs to, the first ALPN
//	tp                    the transport parameters' ids in the order sent ("G" for a reserved one)
//	settings              the proxy program whose own settings the transport parameters carry: "tuic-sing-box"
//	                      (no limit on the server's unidirectional streams), "tuic", "juicity" (their windows)
//	server_cid_len        the length of the connection ID the server chose
//	hop_cid               a short-header packet carries a connection ID that the same server gave the
//	                      device on another of its ports: port hopping, which QUIC itself never does
//	hop_chain, hop_ports  handovers in a row: a stream to another port of the same server begins while the
//	                      last one is busy, and the last one falls silent at once; the ports of the last streams
//	random                the first bytes of 16 datagrams each way have no fixed bit
//	pair_random, pair_flows  the same over the device's streams to one server taken together, when no
//	                      single one of them was long enough, and how many streams it took
//	thin_header           bits 0 to 63 keep 2 to 32 bits fixed while bits 64 to 127 keep none: a short
//	                      header of a protocol of its own in front of ciphertext; the value is the fixed bits
//	big_down              of a random or thin-header stream: the share in percent of the server's first 256
//	                      datagrams that carry 1000 bytes or more
//	first_up              the size of the device's first datagram
//	first_flight          how many datagrams the device sent before the server's first, and their sizes
//	                      (first_flight_min, first_flight_max)
//	salamander            random, and the first datagram has the size of a QUIC Initial plus Salamander's
//	                      8-byte salt or Hysteria 1's 16-byte one
//	gecko                 random, and the first flight is 4 to 16 datagrams of Gecko's default 512 to 1200 bytes
//	go_math_rand, salt_len  the first 8 (or 16) bytes of the device's datagrams are consecutive output of
//	                      Go's math/rand, as the salts of the official Hysteria programs' obfuscation are
//	example_password      a password of the published examples decrypts the first datagram ("salamander",
//	                      "gecko")
//	keepalive_ms          the device sends a small datagram after each silence, at this period
type QUICProxyAnalyzer struct {
	once sync.Once
	hops *hopTable
}

var (
	_ analyzer.UDPAnalyzer = (*QUICProxyAnalyzer)(nil)
	_ analyzer.UDPStream   = (*quicProxyStream)(nil)
)

// QUICProxyNow is the analyzer's clock. A replay of recorded packets sets it to the packets' own times.
var QUICProxyNow = time.Now

const (
	// qpMaxClientInitials is how many of the device's datagrams may carry the ClientHello: Chrome and its
	// imitations split a post-quantum ClientHello over 2, quiche over 3; 8 leaves room for retransmissions. The
	// first of them may be as late as the 8th datagram: some clients send a few of junk in front, which blinds
	// what looks at a stream's first datagram only (Xray's "noises").
	qpMaxClientInitials = 8
	// qpRandomPackets is how many datagrams of each direction the randomness test reads: the chance that one
	// of the 64 bits of the first 8 bytes keeps its value by chance over 16 random datagrams is 64*2^-15.
	qpRandomPackets = 16
	// qpRandomMaxConstBits is how many of those bits may be constant in a random stream. QUIC's short header
	// fixes 2 bits of byte 0 and the whole connection ID; WireGuard, DTLS, RTP, STUN and uTP fix more.
	qpRandomMaxConstBits = 1
	// qpGiveUpBits is how many of the 64 bits of bytes 0 to 7, and of bytes 8 to 15, must be equal in a
	// direction's first two datagrams for the stream to be given up at once as a protocol with a header (DNS
	// fixes 48 of the first 64, NTP and WireGuard more). Two random words agree in 48 or more bits with
	// probability 3.9e-5, and the test asks it of both words.
	qpGiveUpBits = 48
	// qpInitialMin and qpInitialMax bound a datagram that carries a QUIC client Initial: RFC 9000 asks for at
	// least 1200 bytes, Chrome and Hysteria's imitation of it send 1250, Firefox 1252, Xray's MASQUE 1350,
	// and none goes past an Ethernet MTU.
	qpInitialMin = 1200
	qpInitialMax = 1472
	// qpPingMax is the largest datagram counted as a keep-alive: a QUIC PING in a short-header packet with a
	// 20-byte connection ID, padding to 40 bytes, Salamander's salt and Gecko's header.
	qpPingMax = 120
	// qpIdle is the silence, both ways, that a keep-alive ends. Hysteria sends one every 10 s by default and
	// at least every 2 s; TUIC every 3 s.
	qpIdle = 1500 * time.Millisecond
	// qpKeepaliveRepeats is how many equal periods in a row make a keep-alive cadence, and qpKeepaliveSlack how
	// far one period may be from the others: timers fire within a few milliseconds of their period, and the
	// device's own scheduling adds tens.
	qpKeepaliveRepeats = 3
	qpKeepaliveSlack   = 150 * time.Millisecond
	// qpThinMinBits and qpThinMaxBits bound the fixed bits of a thin header: fewer is random, more is a
	// header with addresses or connection IDs (QUIC with a 4-byte one fixes 34, WireGuard 64, STUN 48).
	qpThinMinBits = 2
	qpThinMaxBits = 32
	// qpPairMinFlows is how many streams the pair's verdict must rest on for it to be reported: fewer means
	// a stream of its own reaches qpRandomPackets and is judged alone.
	qpPairMinFlows = 3
	// qpWatch is how long a stream is watched for keep-alives and handovers before the analyzer lets it go.
	qpWatch = 5 * time.Minute
	// qpSalt is the size of Salamander's salt, which every datagram of it adds to the QUIC packet, and
	// qpSaltXplus that of Hysteria 1's obfuscation.
	qpSalt      = 8
	qpSaltXplus = 16
	// qpGeckoMin and qpGeckoMax are Gecko's default sizes for the pieces of a handshake packet, and
	// qpGeckoFlightMin the fewest pieces of a first flight: Gecko cuts each of the client's (one or two)
	// Initials into 2 to 8.
	qpGeckoMin       = 512
	qpGeckoMax       = 1200
	qpGeckoFlightMin = 4
	qpGeckoFlightMax = 16
	// qpShapePackets is how many of the server's datagrams the share of large ones is taken over: one web page
	// through a tunnel takes more. qpBigDatagram is a large one: a full packet of a download through a tunnel
	// carries 1200 to 1472 bytes, while games' state updates and voice stay under 600.
	qpShapePackets = 256
	qpBigDatagram  = 1000
)

func (a *QUICProxyAnalyzer) Name() string { return "quicproxy" }

func (a *QUICProxyAnalyzer) Limit() int { return 0 }

func (a *QUICProxyAnalyzer) table() *hopTable {
	a.once.Do(func() { a.hops = newHopTable() })
	return a.hops
}

func (a *QUICProxyAnalyzer) NewUDP(info analyzer.UDPInfo, logger analyzer.Logger) analyzer.UDPStream {
	return &quicProxyStream{
		table:   a.table(),
		pair:    newPairKey(info.SrcIP, info.DstIP),
		srvPort: info.DstPort,
	}
}

const (
	qpKindNew = iota
	qpKindQUIC
	qpKindShort
	qpKindOpaque
)

type quicProxyStream struct {
	table   *hopTable
	pair    pairKey
	srvPort uint16
	hs      *hopStream
	kind    uint8
	start   int64
	lastAny int64
	n       [2]int

	// A QUIC Initial
	crypto    *quic.CryptoStream
	initials  int
	chDone    bool
	cidLen    int // the server's connection IDs, from its Initial or from the hop table
	gotServer bool
	cid       [20]byte // the destination connection ID of the device's last short-header packet
	cidSeen   bool
	dcidLen   uint8 // of the client's first Initial
	scidLen   uint8

	// Randomness of the first bytes
	head      [2]bitAcc
	body      [2]bitAcc
	pairOK    bool // the stream's heads count towards its pair's
	pairAdded bool
	pairDone  bool
	randDone  bool
	random    bool
	salt      saltCollector // of the device's datagrams
	thin      bool
	flight    int
	flightLo  int
	flightHi  int
	replied   bool

	// The share of large datagrams from the server
	downN     int
	bigN      int
	shapeDone bool

	// Keep-alives
	lastPing int64
	period   int64
	repeats  int
	kaDone   bool

	hopDone bool
}

func (s *quicProxyStream) Feed(rev bool, data []byte) (u *analyzer.PropUpdate, done bool) {
	now := QUICProxyNow().UnixNano()
	dir := 0
	if rev {
		dir = 1
	}
	s.n[dir]++
	var m analyzer.PropMap
	set := func(k string, v any) {
		if m == nil {
			m = make(analyzer.PropMap, 4)
		}
		m[k] = v
	}
	if s.kind == qpKindNew {
		s.begin(rev, data, now, set)
	} else if s.kind == qpKindOpaque && s.pairOK && !rev && s.n[0] <= qpMaxClientInitials && isQUICLongV1V2(data) {
		s.turnQUIC(data)
	}
	if !rev {
		s.hs.last.Store(now)
	}
	if !s.replied {
		if rev {
			s.replied = true
			if s.flight > 0 {
				set("first_flight", s.flight)
				set("first_flight_min", s.flightLo)
				set("first_flight_max", s.flightHi)
			}
		} else {
			s.flight++
			if s.flight == 1 || len(data) < s.flightLo {
				s.flightLo = len(data)
			}
			s.flightHi = max(s.flightHi, len(data))
		}
	}
	if !rev && s.cidLen > 0 && (s.kind == qpKindQUIC || s.kind == qpKindShort) {
		s.learnCID(data)
	}
	switch s.kind {
	case qpKindQUIC:
		s.feedQUIC(rev, data, set)
	case qpKindOpaque:
		s.feedRandom(dir, data, set)
		if rev && !s.shapeDone {
			s.feedShape(data, set)
		}
		if c := &s.salt; dir == 0 && c.on && (s.random || !s.randDone) {
			if n := c.add(data); n > 0 {
				set("go_math_rand", true)
				set("salt_len", n)
				c.release()
			} else if n < 0 {
				c.release()
			}
		}
	}
	if !s.hopDone {
		if chain, decided := s.hs.confirm(now); decided {
			s.hopDone = true
			if chain >= 1 {
				set("hop_chain", int(chain))
				set("hop_ports", s.table.ports(s.pair))
			}
		}
	}
	s.feedKeepalive(rev, data, now, set)
	s.lastAny = now
	if m != nil {
		u = &analyzer.PropUpdate{Type: analyzer.PropUpdateMerge, M: m}
	}
	return u, s.finished(now)
}

// begin classifies a stream by its first datagram.
func (s *quicProxyStream) begin(rev bool, data []byte, now int64, set func(string, any)) {
	s.start, s.lastAny = now, now
	// A stream that begins with a QUIC Initial is a new connection, and one the server began is not the
	// device's; any other may have hopped in from another port in mid-connection.
	s.hs = s.table.begin(s.pair, s.srvPort, now, rev || isQUICLongV1V2(data))
	if rev {
		// A stream the server began is not the device's: nothing to learn here but its handover.
		s.kind = qpKindOpaque
		s.randDone = true
		return
	}
	set("first_up", len(data))
	switch {
	case isQUICLongV1V2(data):
		s.kind = qpKindQUIC
		s.crypto = &quic.CryptoStream{}
	case len(data) > 1 && data[0]&0xc0 == 0x40:
		// A QUIC short header first: the connection began elsewhere. A connection ID that this server gave
		// the device on another port is port hopping; on the same port it is the device's own address
		// changing (NAT rebinding, RFC 9000 section 9), which QUIC allows.
		if n, port := s.table.matchShort(s.pair, data); n > 0 {
			s.kind = qpKindShort
			s.cidLen = n
			if port != s.srvPort {
				set("hop_cid", true)
			}
			return
		}
		// A connection ID not seen yet, of the length this server uses: the device may have switched to a
		// new one just as it moved. It is remembered, so that the next move is seen.
		if n := s.table.cidLen(s.pair); n > 0 {
			s.cidLen = n
			s.learnCID(data)
			s.cidLen = 0
		}
		s.kind = qpKindOpaque
	default:
		s.kind = qpKindOpaque
	}
	if s.kind == qpKindOpaque {
		s.pairOK = true
		if pw, mode := examplePassword(data); pw != "" {
			set("example_password", mode)
		}
		s.salt.start()
	}
}

// turnQUIC makes a stream that began with something else a QUIC one, when the datagram is a client Initial that
// decrypts: random bytes never do. What the bytes before it looked like is forgotten.
func (s *quicProxyStream) turnQUIC(data []byte) {
	crypto := &quic.CryptoStream{}
	if crypto.Feed(data) != nil {
		return
	}
	s.kind, s.crypto = qpKindQUIC, crypto
	s.hs.took = nil // it began with a handshake after all
	s.giveUpRandom()
	s.pairOK = false
	s.table.dropHeads(s.pair)
}

func (s *quicProxyStream) feedQUIC(rev bool, data []byte, set func(string, any)) {
	if rev {
		if !s.gotServer && len(data) > 6 && data[0]&0x80 != 0 {
			// QUIC allows no longer ID (RFC 9000, section 17.2); a server can still send one
			hdr, _, err := quic.ParseInitialHeader(data)
			if err == nil && len(hdr.SrcConnectionID) <= len(s.cid) {
				s.gotServer = true
				s.cidLen = len(hdr.SrcConnectionID)
				set("server_cid_len", s.cidLen)
				s.table.addCID(s.pair, hdr.SrcConnectionID, s.srvPort)
			}
		}
		return
	}
	if s.chDone {
		return
	}
	s.initials++
	if s.initials > qpMaxClientInitials {
		s.chDone, s.crypto = true, nil
		return
	}
	// A long header: flags, version, then each connection ID after its length byte. Once the server has
	// answered, the first is the one it chose.
	if len(data) > 6 && (s.initials == 1 || !s.replied) && isQUICLongV1V2(data) {
		if d := int(data[5]); 6+d < len(data) {
			s.dcidLen, s.scidLen = uint8(d), data[6+d]
		}
	}
	if s.crypto.Feed(data) != nil {
		return
	}
	pl := s.crypto.Stream()
	if len(pl) < 4 || pl[0] != internal.TypeClientHello {
		return
	}
	l := int(pl[1])<<16 | int(pl[2])<<8 | int(pl[3])
	if len(pl)-4 < l {
		return
	}
	s.chDone, s.crypto = true, nil
	ch, ok := hello.ParseClientHello(pl[4 : 4+l])
	if !ok {
		return
	}
	set("quic", true)
	set("ja4", ch.JA4('q'))
	set("tp", ch.TPOrder())
	stack := quicStack(ch, int(s.dcidLen), int(s.scidLen))
	set("stack", stack)
	if settings := proxySettings(ch, stack); settings != "" {
		set("settings", settings)
	}
	set("initials", s.initials)
	if len(ch.ALPN) > 0 {
		set("alpn", ch.ALPN[0])
	} else {
		set("alpn", "")
	}
	set("sni", ch.SNI)
}

// learnCID adds the destination connection ID of the device's short-header packet to the hop table when it
// differs from the stream's last one: the server's handshake ID, the IDs the device switches to later, and the
// ID it carries to the next port when it hops. The table's lock is taken only when the ID changes.
func (s *quicProxyStream) learnCID(data []byte) {
	n := s.cidLen
	if len(data) <= 1+n || data[0]&0xc0 != 0x40 || s.cidSeen && bytes.Equal(data[1:1+n], s.cid[:n]) {
		return
	}
	copy(s.cid[:], data[1:1+n])
	s.cidSeen = true
	s.table.addCID(s.pair, data[1:1+n], s.srvPort)
}

// bitAcc finds the bits that keep their value over a series of 64-bit words.
type bitAcc struct {
	and, or uint64
	n       int
}

func (a *bitAcc) add(v uint64) {
	if a.n == 0 {
		a.and, a.or = v, v
	} else {
		a.and &= v
		a.or |= v
	}
	a.n++
}

func (a *bitAcc) constBits() int {
	return bits.OnesCount64(a.and) + bits.OnesCount64(^a.or)
}

func be64(b []byte) uint64 {
	return uint64(b[0])<<56 | uint64(b[1])<<48 | uint64(b[2])<<40 | uint64(b[3])<<32 |
		uint64(b[4])<<24 | uint64(b[5])<<16 | uint64(b[6])<<8 | uint64(b[7])
}

// feedRandom reads bytes 0 to 7 (the head) and 8 to 15 (the body) of the first datagrams of each direction
// and decides which bits of them are fixed. A stream is random when the heads of both directions have no
// more than qpRandomMaxConstBits fixed bits. It has a thin header when the head keeps between
// qpThinMinBits and qpThinMaxBits fixed and the body none: a protocol of its own with a short fixed header in
// front of ciphertext. The heads are also added to the pair's, so that a device that spreads its traffic to
// one server over many short streams is judged on all of them together.
func (s *quicProxyStream) feedRandom(dir int, data []byte, set func(string, any)) {
	if s.randDone || len(data) < 8 || s.head[dir].n >= qpRandomPackets {
		return
	}
	v := be64(data)
	s.head[dir].add(v)
	if len(data) >= 16 {
		s.body[dir].add(be64(data[8:]))
	}
	if s.pairOK {
		first := !s.pairAdded
		s.pairAdded = true
		if random, flows, decided := s.table.addHead(s.pair, dir, v, first); decided && !s.pairDone {
			s.pairDone = true
			if random && flows >= qpPairMinFlows {
				set("pair_random", true)
				set("pair_flows", flows)
			}
		}
	}
	if s.head[dir].n == 2 && s.head[dir].constBits() >= qpGiveUpBits &&
		(s.body[dir].n < 2 || s.body[dir].constBits() >= qpGiveUpBits) {
		// Most bits equal over two datagrams, head and body: a protocol with a header. Give up at once.
		s.giveUpRandom()
		return
	}
	if s.head[0].n < qpRandomPackets || s.head[1].n < qpRandomPackets {
		return
	}
	s.randDone = true
	h := max(s.head[0].constBits(), s.head[1].constBits())
	if h > qpRandomMaxConstBits {
		s.salt.release()
		b := max(s.body[0].constBits(), s.body[1].constBits())
		if h >= qpThinMinBits && h <= qpThinMaxBits && b <= qpRandomMaxConstBits &&
			s.body[0].n >= qpRandomPackets && s.body[1].n >= qpRandomPackets {
			set("thin_header", h)
			s.thin = true
		}
		if !s.thin {
			s.shapeDone = true
		}
		s.reportShape(set)
		return
	}
	s.random = true
	set("random", true)
	s.reportShape(set)
	if s.flightLo >= qpInitialMin+qpSalt && s.flightLo <= qpInitialMax+qpSaltXplus && s.flight <= 3 {
		// One to three datagrams of a QUIC Initial's size plus a salt: Salamander, or Hysteria 1's
		// obfuscation, over a QUIC client.
		set("salamander", true)
	}
	if s.flight >= qpGeckoFlightMin && s.flight <= qpGeckoFlightMax && s.flightLo >= qpGeckoMin &&
		s.flightHi <= qpGeckoMax {
		set("gecko", true)
	}
}

func (s *quicProxyStream) giveUpRandom() {
	s.randDone, s.shapeDone = true, true
	s.salt.release()
}

// feedShape counts the server's large datagrams among its first qpShapePackets, and reports their share in
// percent for a stream that is random or has a thin header: a tunnel that carries web pages and downloads
// fills most of its datagrams, a game's or a call's stay small.
func (s *quicProxyStream) feedShape(data []byte, set func(string, any)) {
	if s.downN < qpShapePackets {
		s.downN++
		if len(data) >= qpBigDatagram {
			s.bigN++
		}
	}
	s.reportShape(set)
}

// reportShape reports the share once both the count and the randomness verdict are in.
func (s *quicProxyStream) reportShape(set func(string, any)) {
	if s.shapeDone || s.downN < qpShapePackets || !s.randDone {
		return
	}
	s.shapeDone = true
	if s.random || s.thin {
		set("big_down", s.bigN*100/qpShapePackets)
	}
}

// feedKeepalive watches for the small datagrams that the device sends after each silence, and reports their
// period once qpKeepaliveRepeats periods in a row agree.
func (s *quicProxyStream) feedKeepalive(rev bool, data []byte, now int64, set func(string, any)) {
	if s.kaDone || rev || len(data) > qpPingMax || now-s.lastAny < int64(qpIdle) {
		return
	}
	if s.lastPing != 0 {
		p := now - s.lastPing
		if s.period != 0 && abs64(p-s.period) <= int64(qpKeepaliveSlack) {
			s.repeats++
		} else {
			s.period, s.repeats = p, 1
		}
		if s.repeats >= qpKeepaliveRepeats {
			s.kaDone = true
			set("keepalive_ms", int(s.period/int64(time.Millisecond)))
		}
	}
	s.lastPing = now
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

// finished tells the engine when nothing more is to be learnt from a stream.
func (s *quicProxyStream) finished(now int64) bool {
	if now-s.start > int64(qpWatch) {
		return true
	}
	switch s.kind {
	case qpKindQUIC, qpKindShort:
		return s.chDone && s.hopDone && s.kaDone
	case qpKindOpaque:
		if s.randDone && !s.random && !s.thin {
			return s.hopDone
		}
		if s.thin {
			return s.hopDone && s.shapeDone
		}
		return s.randDone && s.hopDone && s.kaDone && !s.salt.on && s.shapeDone
	}
	return false
}

func (s *quicProxyStream) Close(limited bool) *analyzer.PropUpdate {
	s.crypto = nil
	s.salt.release()
	return nil
}
