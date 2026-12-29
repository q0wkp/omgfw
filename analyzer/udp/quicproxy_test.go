package udp

import (
	"bufio"
	"encoding/hex"
	"fmt"
	mrand "math/rand"
	randv2 "math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
)

// The excerpts in testdata/quicproxy-*.tsv are the first datagrams of streams recorded
// with the programs' official releases: a line per datagram with
// its stream (client port > server port), milliseconds since the recording began, its direction, its size and
// its payload, cut short after the stream's first datagram where the analyzer reads no further.

type excerptPacket struct {
	ms   int64
	up   bool
	data []byte
}

type excerptStream struct {
	client, server uint16
	pkts           []excerptPacket
}

func readExcerpt(t testing.TB, name string) []*excerptStream {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	byKey := map[string]*excerptStream{}
	var order []*excerptStream
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for line := 0; sc.Scan(); line++ {
		if line == 0 {
			continue
		}
		col := strings.Split(sc.Text(), "\t")
		if len(col) != 5 {
			t.Fatalf("%s line %d: %d columns", name, line+1, len(col))
		}
		s := byKey[col[0]]
		if s == nil {
			s = &excerptStream{}
			fmt.Sscanf(col[0], "%d>%d", &s.client, &s.server)
			byKey[col[0]] = s
			order = append(order, s)
		}
		ms, _ := strconv.ParseInt(col[1], 10, 64)
		size, _ := strconv.Atoi(col[3])
		pl, err := hex.DecodeString(col[4])
		if err != nil {
			t.Fatal(err)
		}
		data := make([]byte, size)
		copy(data, pl)
		s.pkts = append(s.pkts, excerptPacket{ms: ms, up: col[2] == ">", data: data})
	}
	return order
}

var (
	testDevice = net.ParseIP("10.77.0.50")
	testServer = net.ParseIP("198.51.100.10")
)

// replay feeds the streams to one analyzer in the order of their datagrams' times, with the analyzer's clock
// at those times, and returns each stream's merged properties.
func replay(t testing.TB, streams []*excerptStream) []analyzer.PropMap {
	t.Helper()
	type ev struct {
		ms int64
		s  int
		p  excerptPacket
	}
	var evs []ev
	for i, s := range streams {
		for _, p := range s.pkts {
			evs = append(evs, ev{p.ms, i, p})
		}
	}
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].ms < evs[j].ms })
	base := time.Unix(1800000000, 0)
	var now time.Time
	QUICProxyNow = func() time.Time { return now }
	defer func() { QUICProxyNow = time.Now }()
	a := &QUICProxyAnalyzer{}
	us := make([]analyzer.UDPStream, len(streams))
	props := make([]analyzer.PropMap, len(streams))
	done := make([]bool, len(streams))
	for _, e := range evs {
		now = base.Add(time.Duration(e.ms) * time.Millisecond)
		if done[e.s] {
			continue
		}
		if us[e.s] == nil {
			s := streams[e.s]
			us[e.s] = a.NewUDP(analyzer.UDPInfo{SrcIP: testDevice, DstIP: testServer, SrcPort: s.client,
				DstPort: s.server}, nil)
			props[e.s] = analyzer.PropMap{}
		}
		u, d := us[e.s].Feed(!e.p.up, e.p.data)
		if u != nil {
			for k, v := range u.M {
				props[e.s][k] = v
			}
		}
		done[e.s] = d
	}
	return props
}

func TestQUICProxyClientHelloStacks(t *testing.T) {
	// settings is nil for the browsers and the honest clients of every library, quic-go's own HTTP/3 client
	// among them: only a proxy program's own transport parameters are named.
	for _, tt := range []struct {
		name, stack, ja4 string
		settings         any
	}{
		{"chrome153", "chromium", "q13d0312h3_55b375c5d22e_178839b6cec1", nil},
		{"firefox153esr", "firefox", "q13d0315h3_55b375c5d22e_dc5437974b47", nil},
		{"curl8.14-openssl3.5", "openssl", "q13d0312h3_55b375c5d22e_e01b5de7605b", nil},
		{"quiche", "quiche", "q13d0308h3_55b375c5d22e_f0736a66fa6b", nil},
		{"ngtcp2-1.11", "gnutls", "q13d0415h3_9caa18292e23_84684a673e38", nil},
		{"aioquic1.2", "aioquic", "q13d0307h3_55b375c5d22e_1cecd519fee8", nil},
		{"quic-go0.67", "go", "q13d0313h3_55b375c5d22e_4156cdf64688", nil},
		// The proxies: Hysteria 2 and NaiveProxy send Chrome's ClientHello, the others their library's.
		{"hysteria2.14.1", "chromium", "q13d0312h3_55b375c5d22e_178839b6cec1", nil},
		{"naiveproxy154", "chromium", "q13d0312h3_55b375c5d22e_178839b6cec1", nil},
		{"hysteria1.3.5", "go", "q13d0311ha_55b375c5d22e_df5b9e597968", nil},
		{"juicity0.5.0", "go", "q13d0312h3_55b375c5d22e_c183556c78e2", "juicity"},
		{"sing-box1.14.11", "go", "q13d0313h3_55b375c5d22e_f902b76752af", "tuic-sing-box"},
		{"tuic2.5.0", "rustls", "q13d0311h3_55b375c5d22e_505831688e36", "tuic"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			files, _ := filepath.Glob(fmt.Sprintf("testdata/quic-%s-*.bin", tt.name))
			if len(files) == 0 {
				t.Fatal("no input")
			}
			sort.Strings(files)
			s := (&QUICProxyAnalyzer{}).NewUDP(analyzer.UDPInfo{SrcIP: testDevice, DstIP: testServer,
				SrcPort: 50000, DstPort: 443}, nil)
			got := analyzer.PropMap{}
			for _, f := range files {
				b, err := os.ReadFile(f)
				if err != nil {
					t.Fatal(err)
				}
				if u, _ := s.Feed(false, b); u != nil {
					for k, v := range u.M {
						got[k] = v
					}
				}
			}
			alpn := "h3"
			if tt.name == "hysteria1.3.5" {
				alpn = "hysteria"
			}
			if got["quic"] != true || got["stack"] != tt.stack || got["alpn"] != alpn || got["ja4"] != tt.ja4 ||
				got["settings"] != tt.settings {
				t.Fatalf("got %v, want stack %s, ja4 %s, settings %v", got, tt.stack, tt.ja4, tt.settings)
			}
		})
	}
}

// Hysteria 2 with port hopping and no obfuscation: the connection ID that the server chose in its Initial
// comes back on other server ports, in streams that begin with a short header.
func TestQUICProxyHopByConnectionID(t *testing.T) {
	streams := readExcerpt(t, "quicproxy-hy2-hop.tsv")
	props := replay(t, streams)
	if props[0]["stack"] != "chromium" || props[0]["hop_cid"] != nil {
		t.Fatalf("first stream: %v", props[0])
	}
	for i, p := range props[1:] {
		if p["hop_cid"] != true {
			t.Errorf("stream %d (%d>%d): no hop_cid: %v", i+1, streams[i+1].client, streams[i+1].server, p)
		}
	}
}

// The device's address changing under a connection (NAT rebinding) keeps the server's port: not a hop.
func TestQUICProxyRebindingIsNotHop(t *testing.T) {
	streams := readExcerpt(t, "quicproxy-hy2-hop.tsv")[:2]
	streams[1].server = streams[0].server
	props := replay(t, streams)
	if props[1]["hop_cid"] != nil {
		t.Fatalf("rebinding taken for a hop: %v", props[1])
	}
}

func TestQUICProxySalamander(t *testing.T) {
	p := replay(t, readExcerpt(t, "quicproxy-hy2-salamander.tsv"))[0]
	if p["random"] != true || p["salamander"] != true || p["first_up"] != 1258 || p["go_math_rand"] != true {
		t.Fatalf("got %v", p)
	}
	if p["gecko"] != nil || p["example_password"] != nil || p["thin_header"] != nil {
		t.Fatalf("got %v", p)
	}
	if b, _ := p["big_down"].(int); b < 50 {
		t.Fatalf("big_down %v", p["big_down"])
	}
}

// The server chooses its port, so the port of a harmless service hides nothing.
func TestQUICProxyAtTheClocksPort(t *testing.T) {
	for _, port := range []uint16{53, 123, 161, 1900, 5353} {
		streams := readExcerpt(t, "quicproxy-hy2-salamander.tsv")
		for i := range streams {
			streams[i].server = port
		}
		if p := replay(t, streams)[0]; p["random"] != true || p["salamander"] != true {
			t.Errorf("port %d: got %v", port, p)
		}
	}
}

// A tunnel that carries web traffic fills its datagrams from the server; a game's stay small.
func TestQUICProxyTunnelShape(t *testing.T) {
	for _, tt := range []struct {
		name      string
		down, big int
		want      any
	}{
		{"thin header, downloads", 1200, 1400, 100},
		{"thin header, game", 80, 600, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := chacha(10)
			n := 0
			s := synthStream(47000, 27015, qpShapePackets+10, 20, func(i int, up bool, b []byte) {
				r(b)
				b[0], b[1] = 0x17, 0xfe
			})
			for i := range s.pkts {
				if !s.pkts[i].up {
					size := tt.down + n%(tt.big-tt.down)
					n += 37
					d := make([]byte, size)
					r(d)
					d[0], d[1] = 0x17, 0xfe
					s.pkts[i].data = d
				}
			}
			p := replay(t, []*excerptStream{s})[0]
			if p["thin_header"] != 16 || p["big_down"] != tt.want {
				t.Fatalf("got %v", p)
			}
		})
	}
}

// Hysteria 1's obfuscation: a 16-byte salt from Go's math/rand in front of each datagram.
func TestQUICProxyHysteria1Obfuscation(t *testing.T) {
	p := replay(t, readExcerpt(t, "quicproxy-hy1-obfs.tsv"))[0]
	if p["random"] != true || p["salamander"] != true || p["first_up"] != 1268 || p["go_math_rand"] != true ||
		p["salt_len"] != 16 {
		t.Fatalf("got %v", p)
	}
}

func TestQUICProxyGecko(t *testing.T) {
	p := replay(t, readExcerpt(t, "quicproxy-hy2-gecko.tsv"))[0]
	if p["random"] != true || p["gecko"] != true || p["salamander"] != nil || p["go_math_rand"] != true {
		t.Fatalf("got %v", p)
	}
}

func TestQUICProxyExamplePassword(t *testing.T) {
	for _, tt := range []struct{ file, mode string }{
		{"quicproxy-hy2-salamander-example.tsv", "salamander"},
		{"quicproxy-hy2-gecko-example.tsv", "gecko"},
	} {
		if _, err := os.Stat(filepath.Join("testdata", tt.file)); err != nil {
			t.Skipf("no recording %s yet", tt.file)
		}
		if p := replay(t, readExcerpt(t, tt.file))[0]; p["example_password"] != tt.mode {
			t.Errorf("%s: got %v", tt.file, p)
		}
	}
}

// The other recordings were made with passwords of their own.
func TestQUICProxyOwnPasswordIsNotExample(t *testing.T) {
	for _, f := range []string{"quicproxy-hy2-salamander.tsv", "quicproxy-hy2-gecko.tsv"} {
		if p := replay(t, readExcerpt(t, f))[0]; p["example_password"] != nil {
			t.Errorf("%s: own password taken for the example: %v", f, p)
		}
	}
}

// synthStream makes a stream of n datagrams each way, every ms milliseconds, whose bytes come from fill.
func synthStream(client, server uint16, n int, ms int64, fill func(i int, up bool, b []byte)) *excerptStream {
	s := &excerptStream{client: client, server: server}
	for i := 0; i < n; i++ {
		for _, up := range []bool{true, false} {
			b := make([]byte, 100+i%7*50)
			fill(i, up, b)
			s.pkts = append(s.pkts, excerptPacket{ms: int64(i) * ms, up: up, data: b})
		}
	}
	return s
}

// chacha is a deterministic generator that is not Go's math/rand.
func chacha(seed byte) func(b []byte) {
	r := randv2.NewChaCha8([32]byte{seed})
	return func(b []byte) { r.Read(b) }
}

// The recurrence of Go's math/rand, checked against salts that Go's own math/rand made, and against a
// generator that is not it.
func TestQUICProxyGoMathRandSalts(t *testing.T) {
	src := mrand.New(mrand.NewSource(12345))
	src.Read(make([]byte, 3)) // start at another alignment of the 7-byte words
	other := chacha(1)
	s := synthStream(40000, 443, saltPackets+10, 20, func(i int, up bool, b []byte) {
		other(b)
		if up {
			src.Read(b[:saltLen])
		}
	})
	if p := replay(t, []*excerptStream{s})[0]; p["go_math_rand"] != true || p["salt_len"] != 8 || p["random"] != true {
		t.Fatalf("math/rand salts: %v", p)
	}
	// A datagram lost before the gateway breaks the first window; the next one finds the salts.
	src = mrand.New(mrand.NewSource(777))
	s = synthStream(40000, 443, 2*saltPackets+10, 20, func(i int, up bool, b []byte) {
		other(b)
		if up {
			src.Read(b[:saltLen])
		}
	})
	s.pkts = append(s.pkts[:200], s.pkts[202:]...) // the 101st exchange, both ways
	if p := replay(t, []*excerptStream{s})[0]; p["go_math_rand"] != true {
		t.Fatalf("math/rand salts after a loss: %v", p)
	}
	// Hysteria 1's 16-byte salts, found after fewer datagrams.
	src = mrand.New(mrand.NewSource(54321))
	s = synthStream(40000, 443, saltPacketsXplus+5, 20, func(i int, up bool, b []byte) {
		other(b)
		if up {
			src.Read(b[:saltLenXplus])
		}
	})
	if p := replay(t, []*excerptStream{s})[0]; p["go_math_rand"] != true || p["salt_len"] != 16 {
		t.Fatalf("math/rand 16-byte salts: %v", p)
	}
	s = synthStream(40000, 443, saltPackets+10, 20, func(i int, up bool, b []byte) { other(b) })
	if p := replay(t, []*excerptStream{s})[0]; p["go_math_rand"] != nil || p["random"] != true {
		t.Fatalf("other salts: %v", p)
	}
}

// A tunnel that never lets one stream reach qpRandomPackets datagrams is judged on the pair's streams together.
func TestQUICProxyPairRandomOverShortStreams(t *testing.T) {
	fill := chacha(2)
	short := func(base uint16, header bool) []*excerptStream {
		var streams []*excerptStream
		for i := 0; i < 8; i++ {
			s := synthStream(base+uint16(i), 443, 5, 20, func(_ int, _ bool, b []byte) {
				fill(b)
				if header {
					b[0], b[1] = 0x17, 0xfe
				}
			})
			for j := range s.pkts {
				s.pkts[j].ms += int64(i * 200)
			}
			streams = append(streams, s)
		}
		return streams
	}
	found := false
	for _, p := range replay(t, short(41000, false)) {
		if p["random"] != nil {
			t.Fatalf("a short stream judged alone: %v", p)
		}
		if p["pair_random"] == true {
			found = true
			if f, _ := p["pair_flows"].(int); f < qpPairMinFlows {
				t.Fatalf("pair verdict on %d streams", f)
			}
		}
	}
	if !found {
		t.Fatal("no pair verdict")
	}
	for _, p := range replay(t, short(42000, true)) {
		if p["pair_random"] != nil {
			t.Fatalf("fixed header taken for random: %v", p)
		}
	}
}

// One long stream is judged by itself, and the pair's verdict waits for a third stream.
func TestQUICProxyPairNeedsSeveralStreams(t *testing.T) {
	fill := chacha(3)
	s := synthStream(41500, 443, 40, 20, func(_ int, _ bool, b []byte) { fill(b) })
	p := replay(t, []*excerptStream{s})[0]
	if p["random"] != true || p["pair_random"] != nil {
		t.Fatalf("got %v", p)
	}
}

// A short fixed header in front of ciphertext, and the honest protocols with longer fixed headers.
func TestQUICProxyThinHeader(t *testing.T) {
	cid := []byte{0x3a, 0x91, 0x07, 0xc4, 0x5e, 0x22, 0x8b, 0x10}
	for _, tt := range []struct {
		name string
		want any
		fill func(r func([]byte), i int, up bool, b []byte)
	}{
		{"two fixed bytes", 16, func(r func([]byte), _ int, _ bool, b []byte) { r(b); b[0], b[1] = 0x17, 0xfe }},
		{"random", nil, func(r func([]byte), _ int, _ bool, b []byte) { r(b) }},
		{"8-byte connection id", nil, func(r func([]byte), _ int, _ bool, b []byte) { r(b); copy(b, cid) }},
		{"QUIC short header, 4-byte connection ids", nil, func(r func([]byte), _ int, up bool, b []byte) {
			r(b)
			b[0] = 0x40 | b[0]&0x1f
			copy(b[1:5], cid)
		}},
		{"STUN binding", nil, func(r func([]byte), _ int, up bool, b []byte) {
			r(b)
			b[0], b[1], b[2], b[3] = 0x00, 0x01, 0x00, byte(len(b)-20)
			if !up {
				b[0], b[1] = 0x01, 0x01
			}
			b[4], b[5], b[6], b[7] = 0x21, 0x12, 0xa4, 0x42
		}},
		{"RTP", nil, func(r func([]byte), i int, _ bool, b []byte) {
			r(b)
			b[0], b[1] = 0x80, 0x6f
			b[2], b[3] = 0x31, byte(i)
			b[4], b[5], b[6], b[7] = 0x00, 0x52, byte(i>>1), byte(i*160)
			copy(b[8:12], cid)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := chacha(4)
			s := synthStream(43000, 7000, 20, 20, func(i int, up bool, b []byte) { tt.fill(r, i, up, b) })
			p := replay(t, []*excerptStream{s})[0]
			if tt.want == nil && p["thin_header"] != nil || tt.want != nil && p["thin_header"] != tt.want {
				t.Fatalf("thin_header %v, want %v (%v)", p["thin_header"], tt.want, p)
			}
		})
	}
}

// Handovers of obfuscated UDP from one server port to the next, one after another.
func TestQUICProxyHopChain(t *testing.T) {
	fill := chacha(5)
	var streams []*excerptStream
	for i := 0; i < 5; i++ {
		s := synthStream(uint16(44000+i), uint16(20000+i*7), 40, 100, func(_ int, _ bool, b []byte) { fill(b) })
		for j := range s.pkts {
			s.pkts[j].ms += int64(i * 5000)
		}
		streams = append(streams, s)
	}
	props := replay(t, streams)
	if c := props[4]["hop_chain"]; c != 4 {
		t.Fatalf("hop_chain %v, want 4 (%v)", c, props)
	}
	// Two streams to two ports of the server at the same time are not a handover.
	streams = streams[:2]
	for j := range streams[1].pkts {
		streams[1].pkts[j].ms -= 4500
	}
	if p := replay(t, streams)[1]; p["hop_chain"] != nil {
		t.Fatalf("parallel streams taken for a hop: %v", p)
	}
}

func TestQUICProxyKeepalive(t *testing.T) {
	fill := chacha(6)
	s := &excerptStream{client: 45000, server: 443}
	for i := 0; i < 6; i++ {
		ms := int64(i*10000 + i%2*20)
		b := make([]byte, 38)
		fill(b)
		s.pkts = append(s.pkts, excerptPacket{ms: ms, up: true, data: b},
			excerptPacket{ms: ms + 40, up: false, data: b[:30]})
	}
	p := replay(t, []*excerptStream{s})[0]
	if ms, _ := p["keepalive_ms"].(int); ms < 10000-int(qpKeepaliveSlack/time.Millisecond) ||
		ms > 10000+int(qpKeepaliveSlack/time.Millisecond) {
		t.Fatalf("got %v", p)
	}
}

// The streams that the engine sees most: a DNS exchange leaves nothing collecting.
func TestQUICProxyGivesUpOnDNS(t *testing.T) {
	a := &QUICProxyAnalyzer{}
	q := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, 'e', 'x', 'a', 'm', 'p',
		'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	r := append([]byte(nil), q...)
	r[2] = 0x81
	// The header gives it away after two exchanges.
	s := a.NewUDP(analyzer.UDPInfo{SrcIP: testDevice, DstIP: testServer, SrcPort: 46001, DstPort: 5300}, nil)
	for i := 0; i < 2; i++ {
		s.Feed(false, q)
		s.Feed(true, r)
	}
	if qs := s.(*quicProxyStream); !qs.randDone || qs.salt.on {
		t.Fatal("still collecting after two DNS exchanges")
	}
}

// Recorded honest UDP of the kinds that look most like a tunnel: WebRTC (STUN, DTLS, SRTP), BitTorrent's uTP,
// DNS over QUIC and WireGuard. None of them may set a property that names a proxy.
func TestQUICProxyHonestUDP(t *testing.T) {
	for _, name := range []string{"webrtc", "utp", "doq", "wireguard"} {
		t.Run(name, func(t *testing.T) {
			for i, p := range replay(t, readExcerpt(t, "quicproxy-honest-"+name+".tsv")) {
				for _, k := range []string{"hop_cid", "go_math_rand", "example_password", "salamander", "gecko",
					"hop_chain", "pair_random", "thin_header", "big_down", "settings"} {
					if p[k] != nil {
						t.Errorf("stream %d: %s = %v (%v)", i, k, p[k], p)
					}
				}
				if p["quic"] == true && p["alpn"] == "" {
					t.Errorf("stream %d: QUIC without ALPN (%v)", i, p)
				}
			}
		})
	}
}

// A server can write a connection ID longer than QUIC allows. It is no ID to
// follow, and nothing to fall over.
func TestQUICProxyServerIDTooLong(t *testing.T) {
	for _, n := range []int{0, 20, 21, 255} {
		answer := append([]byte{0xc0, 0, 0, 0, 1, 0, byte(n)}, make([]byte, n+3)...)
		short := append([]byte{0x40}, make([]byte, 300)...)
		st := (&QUICProxyAnalyzer{}).NewUDP(analyzer.UDPInfo{SrcIP: testDevice, DstIP: testServer, DstPort: 443}, nil)
		got, _ := feedUDP(st, []packet{c([]byte{0xc0, 0, 0, 0, 1, 0, 0, 0, 0}), s(answer), c(short), c(short), c(short)})
		want := any(n)
		if n > 20 {
			want = nil
		}
		if got["server_cid_len"] != want {
			t.Errorf("an ID of %d bytes: server_cid_len is %v", n, got["server_cid_len"])
		}
	}
}

// Streams of one datagram that follow one another leave nothing behind, however
// many they are.
func TestQUICProxyShortStreamsLeaveNothing(t *testing.T) {
	clock := time.Unix(1_800_000_000, 0)
	QUICProxyNow = func() time.Time { return clock }
	defer func() { QUICProxyNow = time.Now }()
	a := &QUICProxyAnalyzer{}
	data := random(100)
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	run := func(n int) {
		for i := range n {
			clock = clock.Add(100 * time.Microsecond)
			st := a.NewUDP(analyzer.UDPInfo{SrcIP: testDevice, DstIP: testServer, DstPort: uint16(20000 + i%2)}, nil)
			st.Feed(false, data)
			st.Close(false)
		}
	}
	run(1000)
	before := heap()
	run(100_000)
	if more := int64(heap()) - int64(before); more > 1<<20 {
		t.Errorf("100,000 streams leave %d bytes", more)
	}
	runtime.KeepAlive(a)
}

// The ClientHello is read however it is hidden or spoilt: junk or another
// connection's Initial in front, a first part lost so that the rest is sent
// again to the ID the server has chosen by then.
func TestQUICProxyLateClientHello(t *testing.T) {
	read := func(name string) (ps []packet) {
		files, _ := filepath.Glob("testdata/quic-" + name + "-*.bin")
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			ps = append(ps, c(b))
		}
		return ps
	}
	junk := func(n int) (ps []packet) {
		for range n {
			ps = append(ps, c(random(10+source.IntN(40))))
		}
		return ps
	}
	var loss []packet
	for _, p := range readExcerpt(t, "quicproxy-tuic-loss.tsv")[0].pkts {
		loss = append(loss, packet{!p.up, p.data})
	}
	chrome := read("chrome153")[:2]
	for _, tt := range []struct {
		name    string
		packets []packet
		stack   string
	}{
		{"as sent", chrome, "chromium"},
		{"junk in front", append(junk(5), chrome...), "chromium"},
		{"junk and an answer in front", append(append(junk(2), s(random(30))), chrome...), "chromium"},
		{"another connection's in front", append(read("quic-go0.67")[:1], chrome...), "chromium"},
		{"a TUIC client's first datagram answered before the second", loss, "rustls"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			info := analyzer.UDPInfo{SrcIP: testDevice, DstIP: testServer, DstPort: 443}
			got, _ := feedUDP((&QUICProxyAnalyzer{}).NewUDP(info, nil), tt.packets)
			if got["quic"] != true || got["stack"] != tt.stack || got["random"] != nil {
				t.Errorf("quicproxy: %v", got)
			}
			got, _ = feedUDP((&QUICAnalyzer{}).NewUDP(info, nil), tt.packets)
			if got["req"] == nil {
				t.Errorf("quic: %v", got)
			}
		})
	}
	// Junk in front of a handshake is no random stream of the pair
	a := &QUICProxyAnalyzer{}
	for i := range 6 {
		info := analyzer.UDPInfo{SrcIP: testDevice, DstIP: testServer, DstPort: 443, SrcPort: uint16(i)}
		ps := append(junk(5), s(random(40)), s(random(40)), s(random(40)), s(random(40)), s(random(40)))
		got, _ := feedUDP(a.NewUDP(info, nil), append(ps, chrome...))
		if got["pair_random"] != nil {
			t.Fatalf("stream %d: %v", i, got)
		}
	}
}
