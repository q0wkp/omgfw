package tcp

import (
	"container/list"
	"math"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
)

var _ analyzer.TCPAnalyzer = (*TLSProxyAnalyzer)(nil)

const (
	// tlsProxyLimit ends the reading of a stream. Every sign lies in the first exchanges; what follows a
	// download of this size is the download.
	tlsProxyLimit = 256 << 10
	// tlsProxyRecords is how many record lengths of a stream are kept after its handshake, tlsProxyCounted how many
	// are counted in all: a tunnel that carries every connection of a browser at once shows what it is late.
	tlsProxyRecords = 96
	tlsProxyCounted = 192
	// tlsProxyBurst is how many records of one burst are kept, the last standing for all that follow. A longer
	// burst is a transfer, and without this bound a download would fill the list before the client's next message.
	tlsProxyBurst = 8

	// tlsProxyPairs bounds the table of (client, server) pairs, tlsProxyPairAge the time a pair is remembered.
	tlsProxyPairs   = 4096
	tlsProxyPairAge = 24 * time.Hour
)

// Lengths inside TLS 1.3. An encrypted record is as long as its content and 17 bytes: the content's type
// and a tag of 16. A Finished message is 4 bytes and a hash, a hash of 32 or 48 bytes by the cipher suite.
const (
	tls13Overhead    = 17
	tls13Finished256 = 4 + 32 + tls13Overhead
	tls13Finished384 = 4 + 48 + tls13Overhead
)

// Kinds of evidence, one bit each. All of them come from the lengths and the order of the records, which
// TLS leaves readable, and hold whether or not segments were merged before they came here.
type tlsProxySign uint16

const (
	// signNoPreface: the server chose HTTP/2, and what the client says is not what HTTP/2 prescribes. A proxy
	// that borrows a browser's hello also borrows its offer of HTTP/2.
	signNoPreface tlsProxySign = 1 << iota
	// signLongHandshake: the server's signature and its Finished are both 4 bytes longer than TLS makes them,
	// room for the tag by which ShadowTLS v3 tells its own server.
	signLongHandshake
	// signNested: a message as long as a ClientHello, an answer as long as a server's handshake, then a
	// Finished message and a browser's HTTP/2 opening, exactly 28 bytes apart: a second handshake inside.
	signNested
	// signExchange: the same three messages without an exact length, for tunnels that pad or repack: a hello
	// with a post-quantum key share, a server's handshake, and at once a short third message.
	signExchange
	// signAnyTLS: the client's first records follow the padding scheme AnyTLS starts with.
	signAnyTLS
	// signSOCKS: the greeting, choice, request and answer of SOCKS5, each in a record of its own.
	signSOCKS
	// signSSH: two version lines, then key exchange messages in multiples of 8 bytes.
	signSSH
	// signOpenVPN: a reset, and its answer longer by exactly the 12 bytes of an acknowledgement.
	signOpenVPN
	// signTailscale: the first messages of Tailscale's relay protocol, or HTTP/2's in the encrypted channel to its
	// control server.
	signTailscale
	// signMux: a multiplexer's frame headers in records of their own, both ways: yamux's, which frp uses, or smux's,
	// which gost uses, bare or in WebSocket's frames.
	signMux
	// signImitation: a browser's hello, and then the opening of gRPC for Go, which no browser sends.
	signImitation
	// signHellos: message after message as long as a ClientHello, each of another length, some of them sent before
	// the one before was answered, and answers as long as a server's handshake: many connections in one.
	signHellos
)

var tlsProxySignNames = [...]string{
	"no-preface", "long-handshake", "nested", "exchange", "anytls", "socks", "ssh", "openvpn", "tailscale",
	"mux", "imitation", "hellos",
}

func (s tlsProxySign) names() []string {
	names := make([]string, 0, 2)
	for i, name := range tlsProxySignNames {
		if s&(1<<i) != 0 {
			names = append(names, name)
		}
	}
	return names
}

// tlsRun is what the signs are read from: the lengths of a stream's records.
type tlsRun struct {
	tls13  bool
	grease bool     // the hello begins its cipher suites with a reserved value, as Chromium's and Safari's do
	flight [4]int16 // the server's first encrypted records, before the client's Finished
	recs   []int16  // application records after the handshake, the client's positive, the server's negative
}

// Bounds of the messages of a handshake that is carried as data, framing included.
const (
	nestedHelloMin  = 1500  // a browser's hello, of which the post-quantum key share alone takes 1216
	nestedHelloMax  = 5400  // two with post-quantum key shares, sent on by a multiplexer in one record
	nestedFlightMin = 1000  // a server's hello and certificate; less is a resumed session or no handshake
	nestedFlightMax = 12000 // more is a download

	// A browser's Finished (with its ChangeCipherSpec, 64 bytes) and the opening of its HTTP/2 connection
	// (92 bytes) follow at once and grow by the same framing.
	nestedOpeningGap = 28
	nestedFinishMin  = 64 + tls13Overhead
	nestedFinishMax  = 160

	// Programs in Go cut what they write first to fit one segment, so a longer hello comes in two records.
	goFirstRecord = 1208 - 5

	// Browsers' hellos are about 1700 to 2000 bytes long. Requests of this size are rare, and ones that are answered
	// and followed by a short message rarer still.
	exchangeHelloMin = 1650
	exchangeHelloMax = 2500
	// The third message: a Finished, alone, with a first request, or padded by up to 1400 bytes.
	exchangeThirdMin = 58 + tls13Overhead
	exchangeThirdMax = 1399 + 5 + 16 + tls13Overhead

	// The opening of HTTP/2 is 24 bytes and a SETTINGS frame. Clients that send their first request in the
	// same record stay well below the first unless the request has a body. Two hellos of today with a proxy's
	// header and padding stay below the second, and an upload soon does not.
	prefaceMax = 1000
	openingMax = 8 << 10
	// An acknowledgement of settings: a frame of 9 bytes, perhaps with a WINDOW_UPDATE of 13 or two.
	acknowledgeMax = 9 + 2*13 + tls13Overhead
)

// choseHTTP2 tells whether the server's EncryptedExtensions, where it has a record of its own, are as long
// as with "h2" chosen, with and without the empty answer to the server name.
func (r *tlsRun) choseHTTP2() bool {
	const alone, withName = 6 + 9 + tls13Overhead, 6 + 9 + 4 + tls13Overhead
	return r.tls13 && (r.flight[0] == alone || r.flight[0] == withName)
}

// tlsEvidence is what a stream gives: its signs, and how many times one was found in it, those by exact lengths
// apart. A stream that carries many connections can give more than one.
type tlsEvidence struct {
	signs      tlsProxySign
	exact, all uint8
}

func (r *tlsRun) evidence() (e tlsEvidence) {
	recs := r.recs
	if r.tls13 {
		e.signs |= r.longHandshake()
	}
	first := 0
	for first < len(recs) && recs[first] < 0 {
		first++
	}
	if first == len(recs) {
		return e
	}
	http2 := r.choseHTTP2()
	nestedHandshakes(recs, &e)
	if http2 && speaksNoHTTP2(recs[first:]) {
		e.signs |= signNoPreface
		if e.all > 0 { // a TLS handshake in place of the HTTP/2 that was agreed on: two signs in one stream
			e.exact = max(e.exact, tlsProxyExact)
		}
		e.exact, e.all = max(e.exact, 1), max(e.all, 1)
	}
	if !r.tls13 {
		return e // the openings below are known by their exact lengths, which TLS 1.2 changes by the cipher
	}
	if http2 && r.grease && opensAsGRPC(recs[first:]) {
		e.signs |= signImitation
	}
	if !http2 && isAnyTLS(recs[first:]) {
		e.signs |= signAnyTLS
	}
	if isSOCKS(recs[first:]) {
		e.signs |= signSOCKS
	}
	if isSSH(recs) {
		e.signs |= signSSH
	}
	if isOpenVPN(recs[first:]) {
		e.signs |= signOpenVPN
	}
	if isDERP(recs[first:]) || isTailscaleControl(recs[first:]) {
		e.signs |= signTailscale
	}
	return e
}

// longHandshake looks at the two messages of the server's flight whose lengths are fixed: the signature by the
// certificate's key and the Finished by the cipher suite.
func (r *tlsRun) longHandshake() tlsProxySign {
	const extra = 4
	finished := r.flight[3]
	if finished != tls13Finished256+extra && finished != tls13Finished384+extra {
		return 0
	}
	const fixed = 4 + 2 + 2 + tls13Overhead // around the signature
	switch signature := r.flight[2] - fixed - extra; signature {
	case 64, 70, 71, 72, 102, 103, 104, 256, 384, 512: // Ed25519, P-256, P-384, RSA of 2048, 3072 and 4096 bits
		return signLongHandshake
	}
	return 0
}

// speaksNoHTTP2 tells whether the client opens with a message as long as a hello, is answered at the length of a
// server's handshake, and then says something other than an acknowledgement. HTTP/2 obliges it to acknowledge the
// server's settings before all else. A client that uploads may send more first, but no answer of such a length comes
// before its acknowledgement.
func speaksNoHTTP2(recs []int16) bool {
	sent, answer := 0, 0
	for _, n := range recs {
		switch {
		case n < 0:
			answer -= int(n)
		case n <= acknowledgeMax:
			return false
		case answer == 0:
			sent += int(n)
		default:
			return answer >= nestedFlightMin && sent >= prefaceMax && sent <= openingMax
		}
	}
	return false
}

// opensAsGRPC tells whether the client sends HTTP/2's fixed 24 bytes and then an empty SETTINGS frame, each in a
// record of its own. Browsers send both at once, with settings.
func opensAsGRPC(recs []int16) bool {
	const magic, empty = 24 + tls13Overhead, 9 + tls13Overhead
	if recs[0] != magic {
		return false
	}
	for _, n := range recs[1:] {
		if n > 0 {
			return n == empty
		}
	}
	return false
}

func between(n int16, low, high int) bool {
	return int(n) >= low && int(n) <= high
}

// nestedHandshakes looks at every three bursts in a row, the client's, the server's and the client's. Where the third
// is only what HTTP/2 or a multiplexer says about itself, the exact lengths are also looked for in the one after it.
func nestedHandshakes(recs []int16, e *tlsEvidence) {
	var (
		message, hello, passed bool // the last burst was long enough for a hello, for one alone; something short came since
		flight                 int  // what the server sent since
	)
	for at := 0; at < len(recs); {
		end := burstEnd(recs, at)
		burst := recs[at:end]
		at = end
		if burst[0] < 0 {
			for _, n := range burst {
				flight -= int(n)
			}
			continue
		}
		if message && flight >= nestedFlightMin {
			a, b := firstTwo(burst)
			nested := between(a, nestedFinishMin, nestedFinishMax) && b-a == nestedOpeningGap
			if nested {
				e.signs |= signNested
				e.exact++
			}
			exchange := hello && !passed && flight <= nestedFlightMax && between(a, exchangeThirdMin, exchangeThirdMax)
			if exchange {
				e.signs |= signExchange
			}
			if nested || exchange {
				e.all++
			}
		}
		largest := slices.Max(burst)
		if largest <= acknowledgeMax {
			passed = true
			continue
		}
		if burst[0] == goFirstRecord && len(burst) > 1 {
			burst = append([]int16{burst[0] + burst[1] - tls13Overhead}, burst[2:]...)
			largest = max(largest, burst[0])
		}
		message, hello, passed, flight = between(largest, nestedHelloMin, nestedHelloMax), false, false, 0
		for _, n := range burst {
			hello = hello || between(n, exchangeHelloMin, exchangeHelloMax)
		}
	}
}

// burstEnd is where the run of records in one direction that starts at recs[at] ends.
func burstEnd(recs []int16, at int) int {
	end := at + 1
	for end < len(recs) && (recs[end] < 0) == (recs[at] < 0) {
		end++
	}
	return end
}

// firstTwo returns the client's first two records that are long enough for a Finished, zero where there is
// none. The shorter ones between them are what HTTP/2 and multiplexers say about themselves.
func firstTwo(recs []int16) (a, b int16) {
	for _, n := range recs {
		if n < 0 {
			break
		}
		if n < exchangeThirdMin {
			continue
		}
		if a != 0 {
			return a, n
		}
		a = n
	}
	return a, 0
}

// isAnyTLS follows the padding scheme every AnyTLS client starts with: a hash with 30 bytes of padding, a
// packet of 100 to 400 bytes, one of 400 to 500, then packets of 500 to 1000.
func isAnyTLS(recs []int16) bool {
	const o = tls13Overhead
	return len(recs) >= 4 && recs[0] == 32+2+30+o && between(recs[1], 100+o, 400+o) &&
		between(recs[2], 400+o, 500+o) && between(recs[3], 500+o, 1000+o)
}

// isSOCKS follows RFC 1928, with or without the user name and password of RFC 1929.
func isSOCKS(recs []int16) bool {
	const o = tls13Overhead
	if len(recs) < 4 || !between(recs[0], 3+o, 5+o) {
		return false
	}
	if recs[1] != -(2+o) || !between(recs[2], 5+o, 6+255+255+o) {
		return false
	}
	if recs[3] == -(2+o) && len(recs) >= 6 { // the password was accepted
		recs = recs[2:]
	}
	return between(recs[2], 7+o, 7+255+o) && (recs[3] == -(10+o) || recs[3] == -(22+o))
}

// isSSH looks for a version line each way and then three key exchange messages. SSH pads each to a
// multiple of 8 bytes, so their lengths leave the same remainder once the framing is taken off: none, or
// that of WebSocket, whose client's frames are masked.
func isSSH(recs []int16) bool {
	const (
		lineMin, lineMax = 12 + tls13Overhead, 64 + tls13Overhead
		kexMin, kexMax   = 400, 2600
	)
	aligned := func(up, down int16) bool {
		return (up-tls13Overhead)%8 == 0 && (down-tls13Overhead)%8 == 0 ||
			(up-tls13Overhead-8)%8 == 0 && (down-tls13Overhead-4)%8 == 0
	}
	var lineUp, lineDown bool
	var up, down [2]int16
	nUp, nDown := 0, 0
	for _, n := range recs {
		switch {
		case n > 0 && !lineUp:
			lineUp = between(n, lineMin, lineMax)
		case n < 0 && !lineDown:
			lineDown = between(-n, lineMin, lineMax)
		case !lineUp || !lineDown:
			if n > 0 { // a line answered by something else was no line
				lineUp = between(n, lineMin, lineMax)
			}
		case n > 0 && nUp < 2:
			up[nUp] = n
			nUp++
		case n < 0 && nDown < 1:
			down[nDown] = -n
			nDown++
		}
		if nUp == 2 && nDown == 1 {
			break
		}
	}
	return nUp == 2 && nDown == 1 && between(up[0], kexMin, kexMax) && between(down[0], kexMin, kexMax) &&
		aligned(up[0], down[0]) && aligned(up[1], down[0])
}

// isOpenVPN knows the reset of OpenVPN over TCP by its lengths without tls-auth, with it (SHA-1, SHA-256,
// SHA-512) and with tls-crypt.
func isOpenVPN(recs []int16) bool {
	const o = tls13Overhead
	if len(recs) < 3 {
		return false
	}
	switch recs[0] {
	case 16 + o, 44 + o, 56 + o, 88 + o:
		return recs[1] == -(recs[0]+12) && recs[2] >= 200
	}
	return false
}

// isDERP follows Tailscale's relay protocol after its request for an upgrade: the client says who it is, and in one
// byte that this relay is its home, and the server says its version. Each has a header of 5 bytes.
func isDERP(recs []int16) bool {
	const (
		header   = 5 + tls13Overhead
		sealed   = 24 + 16 // a nonce and a tag
		identity = header + 32 + sealed
		home     = header + 1
		version  = header + sealed + len(`{"version":2}`)
	)
	at := 1 // after the request
	for at < len(recs) && recs[at] < 0 {
		at++
	}
	if at+2 >= len(recs) || !between(recs[at], identity+2, identity+200) {
		return false
	}
	a, b := int(recs[at+1]), int(recs[at+2])
	return a == home && b == -version || a == -version && b == home
}

// isTailscaleControl knows the opening of HTTP/2 between a client and a server written in Go, each of its messages
// made 19 bytes longer by the encrypted channel that goes through TLS: the server's settings, the client's preface with
// its settings and window, and from each side the acknowledgement of the other's.
func isTailscaleControl(recs []int16) bool {
	const (
		noise   = 3 + 16 + tls13Overhead
		setting = 6
		server  = 9 + noise
		client  = 24 + 9 + 13 + noise
		ack     = 9 + noise
		look    = 10 // how many records the acknowledgements may take
	)
	for at := 1; at < len(recs) && at <= 4; at++ {
		if recs[at] < 0 {
			continue
		}
		theirs, ours := -recs[at-1]-server, recs[at]-client
		if theirs != 5*setting && theirs != 6*setting || ours < 3*setting || ours > 5*setting || ours%setting != 0 {
			return false
		}
		rest := recs[at+1 : min(at+1+look, len(recs))]
		return slices.Contains(rest, ack) && slices.Contains(rest, -ack)
	}
	return false
}

// tlsMux counts the bare headers that are followed at once by a longer record from the same side: the header and
// then the data it announces. Messages of a header's length alone would not do, since a device's heartbeat may have
// it too. HTTP/2 has a header of 9 bytes and none of these lengths.
type tlsMux struct {
	last  int16                     // the record before, negative from the server
	pairs [2 * len(muxFrames)]uint8 // by the header's length and the side
}

// muxFrames are the lengths of a header from the client and from the server: yamux's 12 bytes and smux's 8, bare, in
// WebSocket's frames, whose client also sends a mask of 4 bytes, and in WebSocket's frames with a length of 8 bytes.
var muxFrames = [...][2]int16{{12, 12}, {8, 8}, {12 + 6, 12 + 2}, {8 + 6, 8 + 2}, {12 + 14, 12 + 10}, {8 + 14, 8 + 10}}

func (m *tlsMux) add(rev bool, length int16) {
	side, before := 0, m.last
	m.last = length
	if rev {
		side, before, m.last = 1, -before, -length
	}
	if before < 8+tls13Overhead || length <= before {
		return
	}
	for i, frame := range muxFrames {
		if before == frame[side]+tls13Overhead {
			m.pairs[2*i+side]++
		}
	}
}

// found asks for two from each side and five in all. One stream of 3,146,000 had two of each by chance.
func (m *tlsMux) found() bool {
	const each, all = 2, 5
	for i := range muxFrames {
		up, down := m.pairs[2*i], m.pairs[2*i+1]
		if up >= each && down >= each && int(up)+int(down) >= all {
			return true
		}
	}
	return false
}

// tlsHellos counts what signHellos is made of, record by record, so that it reaches further than the lengths kept.
type tlsHellos struct {
	lengths                         [6]int16 // different lengths of a hello
	hellos, short, answered, before uint8
	waiting, silent                 bool // for the answer to a hello; the server said nothing since the last one
	down                            int32
}

func (h *tlsHellos) add(rev bool, length int16) {
	switch {
	case rev:
		h.down += int32(length)
		if h.waiting && h.down >= nestedFlightMin {
			h.answered++
			h.waiting = false
		}
		if length > acknowledgeMax {
			h.silent = false
		}
	case between(length, exchangeHelloMin, exchangeHelloMax):
		h.hellos++
		if h.silent {
			h.before++
		}
		h.silent, h.waiting, h.down = true, true, 0
		for i, n := range h.lengths {
			if n == 0 {
				h.lengths[i] = length
			}
			if n == 0 || n == length {
				break
			}
		}
	case between(length, exchangeThirdMin, exchangeThirdMax):
		h.short++
	}
}

// many tells whether the stream carries connections: at least 8 hellos of 6 different lengths, twice one sent
// before the last was answered, twice an answer as long as a handshake, and as many short messages. A program that
// uploads has some of these, never all.
func (h *tlsHellos) many() bool {
	const hellos, before, answered = 8, 2, 2
	return h.hellos >= hellos && h.lengths[len(h.lengths)-1] != 0 && h.before >= before && h.answered >= answered &&
		h.short >= h.hellos
}

// A sign that spells out another protocol's own opening needs no second witness.
const tlsProxyOpenings = signLongHandshake | signAnyTLS | signSOCKS | signSSH | signOpenVPN | signTailscale | signMux |
	signImitation

// The other signs are lengths that one odd stream may have by chance, so a pair has to show several.
const (
	// Exact lengths turned up in 7 of 3,146,000 TLS 1.3 streams on five days of a national network, never twice in
	// one pair of a client and a server, though 326,000 pairs had several streams. Once is enough for "likely".
	tlsProxyExact = 2
	// Looser ones turn up in one stream of 112 there. So many of them, in every second stream at least, were found in
	// 17 of 3,102,000 pairs of a client and a server; 6 in every third stream would be found in 78.
	tlsProxyLoose    = 8
	tlsProxyLooseDiv = 2

	tlsProxyMost = 1 << 20 // streams of a pair that are counted
)

type tlsProxyKey struct {
	client, server netip.Addr
	port           uint16
}

type tlsProxyPair struct {
	key     tlsProxyKey
	since   time.Time
	signs   tlsProxySign
	streams int
	// Signs found by exact lengths, signs of any kind, and the number of streams with one.
	exact, all, marked int
}

// certain and likely are the two verdicts: a proxy, and something that behaves like one.
func (p *tlsProxyPair) certain() bool {
	return p.signs&tlsProxyOpenings != 0 || p.exact >= tlsProxyExact
}

func (p *tlsProxyPair) likely() bool {
	return p.certain() || p.signs&(signHellos|signNested) != 0 ||
		p.all >= tlsProxyLoose && p.marked*tlsProxyLooseDiv >= p.streams
}

// TLSProxyAnalyzer recognizes proxies and tunnels inside TLS by what the lengths of the records give away
// of the protocol within, and judges over all the streams between one client and one server. It keeps no
// content and gives up on a stream once its first exchanges are over.
type TLSProxyAnalyzer struct {
	mu    sync.Mutex
	pairs map[tlsProxyKey]*list.Element
	order *list.List // of *tlsProxyPair, the pair used last in front
	now   func() time.Time
}

func (a *TLSProxyAnalyzer) Name() string {
	return "tlsproxy"
}

func (a *TLSProxyAnalyzer) Limit() int {
	return tlsProxyLimit
}

func (a *TLSProxyAnalyzer) NewTCP(info analyzer.TCPInfo, logger analyzer.Logger) analyzer.TCPStream {
	client, _ := netip.AddrFromSlice(info.SrcIP)
	server, _ := netip.AddrFromSlice(info.DstIP)
	return &tlsProxyStream{
		analyzer: a,
		key:      tlsProxyKey{client: client.Unmap(), server: server.Unmap(), port: info.DstPort},
	}
}

// count adds a stream to its pair, or what is new about one already counted, and returns the pair as it then
// stands.
func (a *TLSProxyAnalyzer) count(key tlsProxyKey, first bool, was, is tlsEvidence) tlsProxyPair {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now
	if a.now != nil {
		now = a.now
	}
	if a.pairs == nil {
		a.pairs, a.order = make(map[tlsProxyKey]*list.Element), list.New()
	}
	at := now()
	e := a.pairs[key]
	if e == nil {
		if a.order.Len() >= tlsProxyPairs {
			oldest := a.order.Back()
			delete(a.pairs, oldest.Value.(*tlsProxyPair).key)
			a.order.Remove(oldest)
		}
		e = a.order.PushFront(&tlsProxyPair{key: key, since: at})
		a.pairs[key] = e
	} else {
		a.order.MoveToFront(e)
	}
	p := e.Value.(*tlsProxyPair)
	if at.Sub(p.since) > tlsProxyPairAge {
		*p = tlsProxyPair{key: key, since: at}
	}
	p.signs |= is.signs
	if p.streams >= tlsProxyMost {
		return *p
	}
	if first {
		p.streams++
	}
	if was.all == 0 && is.all > 0 {
		p.marked++
	}
	p.exact += int(is.exact - was.exact)
	p.all += int(is.all - was.all)
	return *p
}

// tlsRecords reads one direction's record headers, however the stream is cut into pieces.
type tlsRecords struct {
	remain int32
	have   uint8
	header [5]byte
}

// tlsHello finds the first cipher suite in the body of a ClientHello. The message's header, the version and the
// random come first, then the session's id with its length, then the length of the suites.
type tlsHello struct {
	at, session, first uint8
	grease             bool
}

const (
	helloSession = 4 + 2 + 32
	helloSuites  = helloSession + 1 + 2 // and as many bytes as the session's id has, at most 32
	helloEnd     = helloSuites + 32 + 2
)

func (h *tlsHello) read(body []byte) {
	for _, b := range body {
		switch suite := helloSuites + min(int(h.session), 32); int(h.at) {
		case helloSession:
			h.session = b
		case suite:
			h.first = b
		case suite + 1:
			h.grease = b == h.first && b&0x0f == 0x0a
		}
		if h.at++; h.at >= helloEnd {
			return
		}
	}
}

type tlsProxyPhase uint8

const (
	phaseHello   tlsProxyPhase = iota // the client's first record
	phaseServer                       // up to the client's first record after its hello
	phaseConfirm                      // up to the first data under TLS 1.2
	phaseData
)

type tlsProxyStream struct {
	analyzer *TLSProxyAnalyzer
	key      tlsProxyKey
	dir      [2]tlsRecords
	phase    tlsProxyPhase
	hello    tlsHello
	tls13    bool
	ccs      bool  // the client changed its cipher
	known    bool  // the pair counts this stream
	answered bool  // the server sent more than session tickets
	tickets  uint8 // that came before that
	nFlight  uint8
	burst    uint8
	n        uint8
	flight   [4]int16
	counted  uint8 // records after the handshake
	hellos   tlsHellos
	mux      tlsMux
	evidence tlsEvidence // what the pair knows of this stream
	recs     [tlsProxyRecords]int16
}

const (
	recordCCS       = 20
	recordAlert     = 21
	recordHandshake = 22
	recordData      = 23

	// secondHelloMin tells a second ClientHello from TLS 1.2's Finished, the two handshake records that
	// may follow the client's ChangeCipherSpec: a Finished is at most 100 bytes with any cipher.
	secondHelloMin = 180

	// The one or two session tickets a server sends right after the handshake look like data. They are left
	// out by their length and place, so that an answer is measured without them.
	ticketMin, ticketMax = 150, 400
)

func (s *tlsProxyStream) Feed(rev, start, end bool, skip int, data []byte) (u *analyzer.PropUpdate, done bool) {
	if skip != 0 {
		return nil, true
	}
	d := &s.dir[0]
	if rev {
		d = &s.dir[1]
	}
	before := s.counted
	for len(data) > 0 {
		if d.remain > 0 {
			k := min(int(d.remain), len(data))
			if !rev && s.hello.at < helloEnd {
				s.hello.read(data[:k])
			}
			d.remain -= int32(k)
			data = data[k:]
			continue
		}
		k := copy(d.header[d.have:], data)
		d.have += uint8(k)
		data = data[k:]
		if d.have < 5 {
			break
		}
		d.have = 0
		length := int(d.header[3])<<8 | int(d.header[4])
		if d.header[1] != 3 || length > 16384+256 {
			return nil, true
		}
		d.remain = int32(length)
		if !s.record(rev, d.header[0], int16(length)) {
			return nil, true
		}
	}
	done = s.counted >= tlsProxyCounted
	if s.counted == before || s.burst > tlsProxyBurst && !done {
		return nil, done // the middle of a transfer adds nothing
	}
	return s.judge(), done
}

// record takes one record's type and length. It returns false when the stream is none to go on with.
func (s *tlsProxyStream) record(rev bool, kind byte, length int16) bool {
	switch s.phase {
	case phaseHello:
		if rev || kind != recordHandshake {
			return false
		}
		s.phase = phaseServer
	case phaseServer:
		switch {
		case rev && kind == recordData: // encrypted before the client answered: TLS 1.3
			s.tls13 = true
			if int(s.nFlight) < len(s.flight) {
				s.flight[s.nFlight] = length
				s.nFlight++
			}
		case !rev && kind == recordData && !s.tls13:
			return false // early data hides where the handshake ends
		case !rev && kind == recordData: // the client's Finished
			s.phase = phaseData
		case !rev && kind == recordCCS:
			s.ccs = true
		case !rev && kind == recordHandshake && s.ccs && length >= secondHelloMin:
			s.ccs = false // a second hello, which the server asked for; its flight is still to come
		case !rev && kind == recordHandshake && !s.tls13:
			s.phase = phaseConfirm
		}
	case phaseConfirm: // TLS 1.2, whose encrypted handshake messages keep their type
		switch {
		case !rev && kind == recordCCS:
			s.ccs = true
		case kind == recordData && s.ccs:
			s.phase = phaseData
			s.add(rev, length)
		case kind == recordData:
			return false
		}
	case phaseData:
		if kind == recordData {
			s.add(rev, length)
		}
	}
	return true
}

func (s *tlsProxyStream) add(rev bool, length int16) {
	if rev && s.tls13 && !s.answered {
		if s.tickets < 2 && between(length, ticketMin, ticketMax) {
			s.tickets++
			return
		}
		s.answered = true
	}
	if s.counted < tlsProxyCounted {
		s.counted++
		s.hellos.add(rev, length)
		s.mux.add(rev, length)
	}
	if rev {
		length = -length
	}
	if s.n > 0 && (s.recs[s.n-1] < 0) == rev {
		if s.burst >= tlsProxyBurst {
			s.burst = tlsProxyBurst + 1
			if last := &s.recs[s.n-1]; rev {
				*last = int16(max(int(*last)+int(length), -math.MaxInt16))
			}
			return
		}
		s.burst++
	} else {
		s.burst = 1
	}
	if int(s.n) < len(s.recs) {
		s.recs[s.n] = length
		s.n++
	}
}

func (s *tlsProxyStream) look() tlsEvidence {
	run := tlsRun{tls13: s.tls13, grease: s.hello.grease, flight: s.flight, recs: s.recs[:s.n]}
	e := run.evidence()
	if s.hellos.many() {
		e.signs |= signHellos
	}
	if s.tls13 && s.mux.found() {
		e.signs |= signMux
	}
	return e
}

func (s *tlsProxyStream) judge() *analyzer.PropUpdate {
	e := s.look()
	// What was found stays found: more records can only add to it.
	e.signs |= s.evidence.signs
	e.exact, e.all = max(e.exact, s.evidence.exact), max(e.all, s.evidence.all)
	fresh := e != s.evidence
	if s.known && !fresh {
		return nil
	}
	pair := s.analyzer.count(s.key, !s.known, s.evidence, e)
	s.known, s.evidence = true, e
	if !fresh {
		return nil
	}
	return &analyzer.PropUpdate{
		Type: analyzer.PropUpdateReplace,
		M: analyzer.PropMap{
			"yes":     pair.certain(),
			"maybe":   pair.likely(),
			"signs":   pair.signs.names(),
			"streams": pair.streams,
			"marked":  pair.marked,
		},
	}
}

func (s *tlsProxyStream) Close(limited bool) *analyzer.PropUpdate {
	return nil
}
