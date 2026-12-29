package udp

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
)

// The benchmarks give the cost of the packet path per datagram and the memory a stream holds, for the kinds of
// stream a gateway sees: DNS (most streams), a QUIC handshake (the ClientHello parsed), opaque random UDP (salts
// collected), and a long stream once its verdicts are in (most datagrams).

func benchClock() func() {
	var ns int64
	QUICProxyNow = func() time.Time { ns += int64(time.Millisecond); return time.Unix(0, 1800000000e9+ns) }
	return func() { QUICProxyNow = time.Now }
}

func newBenchStream(a *QUICProxyAnalyzer, port uint16) analyzer.UDPStream {
	return a.NewUDP(analyzer.UDPInfo{SrcIP: testDevice, DstIP: testServer, SrcPort: port, DstPort: 443}, nil)
}

func BenchmarkQUICProxyDNSStream(b *testing.B) {
	defer benchClock()()
	a := &QUICProxyAnalyzer{}
	q := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, 'e', 'x', 'a', 'm', 'p',
		'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1}
	r := append([]byte(nil), q...)
	r[2] = 0x81
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		s := a.NewUDP(analyzer.UDPInfo{SrcIP: testDevice, DstIP: testServer, SrcPort: uint16(i), DstPort: 53}, nil)
		s.Feed(false, q)
		s.Feed(true, r)
	}
}

func BenchmarkQUICProxyChromeInitial(b *testing.B) {
	defer benchClock()()
	files, _ := filepath.Glob("testdata/quic-chrome153-*.bin")
	sort.Strings(files)
	var pkts [][]byte
	for _, f := range files {
		d, err := os.ReadFile(f)
		if err != nil {
			b.Fatal(err)
		}
		pkts = append(pkts, d)
	}
	a := &QUICProxyAnalyzer{}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		s := newBenchStream(a, uint16(i))
		for _, p := range pkts {
			s.Feed(false, p)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(pkts)), "ns/datagram")
}

// BenchmarkQUICProxyOpaqueStream feeds the first 1200 datagrams of a random stream, the most the analyzer reads
// of one: the randomness test, the pair's verdict and the salts.
func BenchmarkQUICProxyOpaqueStream(b *testing.B) {
	defer benchClock()()
	fill := chacha(7)
	pkts := make([][]byte, 1200)
	for i := range pkts {
		pkts[i] = make([]byte, 200+i%5*250)
		fill(pkts[i])
	}
	a := &QUICProxyAnalyzer{}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		s := newBenchStream(a, uint16(i))
		for j, p := range pkts {
			s.Feed(j%2 == 1, p)
		}
	}
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(pkts)), "ns/datagram")
}

// BenchmarkQUICProxySteady is a QUIC stream after its handshake: what each later datagram costs until the
// stream is let go.
func BenchmarkQUICProxySteady(b *testing.B) {
	defer benchClock()()
	files, _ := filepath.Glob("testdata/quic-chrome153-*.bin")
	sort.Strings(files)
	a := &QUICProxyAnalyzer{}
	s := newBenchStream(a, 1)
	for _, f := range files {
		d, _ := os.ReadFile(f)
		s.Feed(false, d)
	}
	short := make([]byte, 1200)
	short[0] = 0x43
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		s.Feed(i%3 != 0, short)
	}
}

// TestQUICProxyStreamMemory measures the heap a stream holds once it has started, for a DNS stream, a QUIC
// stream after its ClientHello and an opaque stream while it collects salts. It logs the figures; it fails only
// when a stream holds more than the bound beside it.
func TestQUICProxyStreamMemory(t *testing.T) {
	defer benchClock()()
	files, _ := filepath.Glob("testdata/quic-chrome153-*.bin")
	sort.Strings(files)
	var chrome [][]byte
	for _, f := range files {
		d, _ := os.ReadFile(f)
		chrome = append(chrome, d)
	}
	fill := chacha(8)
	random := make([][]byte, 300)
	for i := range random {
		random[i] = make([]byte, 600)
		fill(random[i])
	}
	dns := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0}
	for _, tt := range []struct {
		name  string
		pkts  [][]byte
		both  bool // the datagrams alternate between the device and the server
		bound float64
	}{
		{"dns", [][]byte{dns, dns}, true, 600},
		{"quic", chrome, false, 1200},
		{"opaque-collecting", random, true, 12000},
	} {
		const n = 2000
		a := &QUICProxyAnalyzer{}
		a.table()
		keep := make([]analyzer.UDPStream, n)
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		for i := range keep {
			keep[i] = a.NewUDP(analyzer.UDPInfo{SrcIP: testDevice, DstIP: testServer, SrcPort: uint16(i),
				DstPort: 9000}, nil)
			for j, p := range tt.pkts {
				keep[i].Feed(tt.both && j%2 == 1, p)
			}
		}
		runtime.GC()
		runtime.ReadMemStats(&after)
		per := float64(after.HeapAlloc-before.HeapAlloc) / n
		t.Logf("%s: %.0f bytes per stream, hop table included", tt.name, per)
		if per > tt.bound {
			t.Errorf("%s: %.0f bytes per stream, bound %.0f", tt.name, per, tt.bound)
		}
		runtime.KeepAlive(keep)
	}
}

// TestQUICProxyHopTableMemory measures the hop table when it is full: hopMaxPairs pairs of a device and a
// server, each with hopStreams streams and its share of the pair's randomness verdict.
func TestQUICProxyHopTableMemory(t *testing.T) {
	defer benchClock()()
	fill := chacha(9)
	pkt := make([]byte, 300)
	a := &QUICProxyAnalyzer{}
	a.table()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for p := 0; p < hopMaxPairs; p++ {
		server := net.IPv4(198, 51, byte(p>>8), byte(p))
		for s := 0; s < hopStreams; s++ {
			st := a.NewUDP(analyzer.UDPInfo{SrcIP: testDevice, DstIP: server, SrcPort: uint16(40000 + s),
				DstPort: uint16(20000 + s)}, nil)
			fill(pkt)
			st.Feed(false, pkt)
			st.Close(false)
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	per := float64(after.HeapAlloc-before.HeapAlloc) / hopMaxPairs
	t.Logf("hop table: %d pairs, %.0f bytes per pair, %.1f MB in all", a.hops.pairs.Len(), per,
		float64(after.HeapAlloc-before.HeapAlloc)/1e6)
	if a.hops.pairs.Len() != hopMaxPairs || per > 1500 {
		t.Errorf("%d pairs, %.0f bytes per pair", a.hops.pairs.Len(), per)
	}
}
