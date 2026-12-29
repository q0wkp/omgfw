package tcp

import (
	"bufio"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
)

// A recording is a file of testdata/tlsproxy: what one program's connections looked like to the network, a
// line a stream, each record as its direction, type and length ("+22:1786 -22:1210 -20:1 ..."). A "g" behind a
// hello's length says that its cipher suites begin with a reserved value (GREASE, RFC 8701). Text after "#" says
// what was recorded. The name before the first dot is the evidence it must give, "none" for ordinary programs.
type recordedStream []recordedRecord

type recordedRecord struct {
	rev    bool
	kind   byte
	length int
	grease bool
}

func readRecording(t testing.TB, path string) []recordedStream {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var streams []recordedStream
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		var s recordedStream
		for _, word := range strings.Fields(line) {
			kind, length, ok := strings.Cut(word[1:], ":")
			length, grease := strings.CutSuffix(length, "g")
			k, err1 := strconv.Atoi(kind)
			n, err2 := strconv.Atoi(length)
			if !ok || err1 != nil || err2 != nil {
				t.Fatalf("%s: bad record %q", path, word)
			}
			s = append(s, recordedRecord{word[0] == '-', byte(k), n, grease})
		}
		if len(s) > 0 {
			streams = append(streams, s)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return streams
}

// segments turns the records into what the reassembly hands over: runs of one direction, cut into pieces of
// at most size bytes. Real segments and merged ones differ only in that size.
func (s recordedStream) segments(size int) (revs []bool, data [][]byte) {
	for i := 0; i < len(s); {
		var run []byte
		rev := s[i].rev
		for ; i < len(s) && s[i].rev == rev; i++ {
			run = append(run, s[i].kind, 3, 3, byte(s[i].length>>8), byte(s[i].length))
			body := make([]byte, s[i].length)
			if s[i].grease {
				body[helloSession], body[helloSuites+32], body[helloSuites+33] = 32, 0x3a, 0x3a
			}
			run = append(run, body...)
		}
		for len(run) > 0 {
			n := min(size, len(run))
			revs, data = append(revs, rev), append(data, run[:n])
			run = run[n:]
		}
	}
	return
}

// playTLSProxy feeds one stream and returns the properties the engine would hold at its end.
func playTLSProxy(a *TLSProxyAnalyzer, info analyzer.TCPInfo, s recordedStream, size int) analyzer.PropMap {
	var props analyzer.PropMap
	stream := a.NewTCP(info, nil)
	left := a.Limit()
	revs, data := s.segments(size)
	for i := range data {
		piece := data[i][:min(len(data[i]), left)]
		u, done := stream.Feed(revs[i], i == 0, false, 0, piece)
		if u != nil {
			props = u.M
		}
		if left -= len(piece); done || left <= 0 {
			break
		}
	}
	return props
}

func testInfo(server byte) analyzer.TCPInfo {
	return analyzer.TCPInfo{
		SrcIP: net.IPv4(192, 0, 2, 10), DstIP: net.IPv4(198, 51, 100, server), SrcPort: 40000, DstPort: 443,
	}
}

func testAddr(i int) netip.Addr {
	return netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
}

func recordings(t testing.TB) []string {
	t.Helper()
	paths, err := filepath.Glob("testdata/tlsproxy/*.txt")
	if err != nil || len(paths) == 0 {
		t.Fatalf("no recordings: %v", err)
	}
	return paths
}

func TestTLSProxyRecordings(t *testing.T) {
	for _, path := range recordings(t) {
		name := strings.TrimSuffix(filepath.Base(path), ".txt")
		want, _, _ := strings.Cut(name, ".")
		streams := readRecording(t, path)
		// Whole segments, segments merged on their way into 64 KB, and the worst cut there is.
		for _, size := range []int{1448, 65535, 1} {
			t.Run(name+"/"+strconv.Itoa(size), func(t *testing.T) {
				a := &TLSProxyAnalyzer{}
				var last analyzer.PropMap
				for _, s := range streams {
					if m := playTLSProxy(a, testInfo(1), s, size); m != nil {
						last = m
					}
				}
				if want == "none" {
					if last != nil && last["maybe"] == true {
						t.Fatalf("reported %v", last)
					}
					return
				}
				verdict := "yes"
				if want == "exchange" || want == "hellos" {
					verdict = "maybe"
				}
				if last == nil || last[verdict] != true {
					t.Fatalf("not reported: %v", last)
				}
				if signs := last["signs"].([]string); !contains(signs, want) {
					t.Fatalf("signs %v, want %s among them", signs, want)
				}
			})
		}
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// TestTLSProxyCuts: the verdict on a stream must not depend on where its bytes were cut.
func TestTLSProxyCuts(t *testing.T) {
	for _, path := range recordings(t) {
		for i, s := range readRecording(t, path) {
			want := playTLSProxy(&TLSProxyAnalyzer{}, testInfo(1), s, 1448)
			for _, size := range []int{1, 2, 5, 7, 536, 1460, 9000, 65535} {
				if got := playTLSProxy(&TLSProxyAnalyzer{}, testInfo(1), s, size); !reflect.DeepEqual(got, want) {
					t.Fatalf("%s stream %d in pieces of %d: %v, in segments %v", path, i, size, got, want)
				}
			}
		}
	}
}

func TestTLSProxyLeavesOtherStreams(t *testing.T) {
	tests := []struct {
		name string
		rev  bool
		skip int
		data string
	}{
		{name: "plain HTTP", data: "GET / HTTP/1.1\r\n"},
		{name: "server first", rev: true, data: "\x16\x03\x03\x00\x7a"},
		{name: "SSH", data: "SSH-2.0-OpenSSH_10.0\r\n"},
		{name: "bytes lost", skip: 10, data: "\x16\x03\x01\x02\x00"},
		{name: "impossible length", data: "\x16\x03\x01\xff\xff"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := (&TLSProxyAnalyzer{}).NewTCP(testInfo(1), nil)
			if u, done := s.Feed(tt.rev, true, false, tt.skip, []byte(tt.data)); u != nil || !done {
				t.Fatalf("update %v, done %t; want none and done", u, done)
			}
		})
	}
}

// TestTLSProxyNoPreface: a client that agreed on HTTP/2 may put a large request into its first record and send more of
// it before it acknowledges the server's settings. Lengths are of real sessions down to Chromium's.
func TestTLSProxyNoPreface(t *testing.T) {
	tests := []struct {
		name string
		recs []int16
		want bool
	}{
		{"VLESS with Vision", []int16{1426, -1203, -342, 543, -19}, true},
		{"VLESS with Vision, a hello in two records", []int16{3222, 2038, -1203, -597, 1866, -1540}, true},
		{"VLESS with Vision and encryption", []int16{3322, 3163, -1203, -728, 2279, -3575}, true},
		{"Node, a large request", []int16{13436, -57, 26, -39, -4058, 459}, false},
		{"Node, settings acknowledged before the answer", []int16{-57, 13436, 26, -39, -4058, 459}, false},
		{"Node, an upload", []int16{16401, 16401, -62, 16401, 16401, 126, 26, -30, -56}, false},
		{"curl, an upload", []int16{16401, -57, 16401, -39, 16401, 16401, 39, 185, 36, 16401}, false},
		{"nghttp, an upload", []int16{-57, 16401, 16401, -39, 16401, 16401, 232, 36, 16401, -1324}, false},
		{"Chromium", []int16{93, 480, -62, 26, -1200}, false},
		{"a large upload answered at once", []int16{16401, 16401, -1203, 543}, false},
		{"an upload in small pieces", []int16{2000, -62, 2000, 2000, 26, -1500}, false},
		{"answered before the acknowledgement", []int16{2000, -62, -1500, 26, 900}, false},
		{"no second word yet", []int16{2100, -1203}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := tlsRun{tls13: true, flight: [4]int16{36, 2205, 281, 53}, recs: tt.recs}
			if got := run.evidence().signs&signNoPreface != 0; got != tt.want {
				t.Fatalf("no-preface %t, want %t", got, tt.want)
			}
		})
	}
}

// TestTLSProxyNested: the handshake inside is found over the acknowledgements between its messages, and by its exact
// lengths alone. The first two are of real sessions.
func TestTLSProxyNested(t *testing.T) {
	tests := []struct {
		name string
		recs []int16
		want uint8
	}{
		{"HTTP upgrade", []int16{1610, -3835, 81, 109, 100, -304}, 1},
		{"XHTTP", []int16{87, 1077, 1040, 2091, -57, -62, -39, 26, -902, -4124, -776, 90, 118, 367}, 1},
		{"a request between them", []int16{2091, -57, -62, 100, -902, -4124, -776, 90, 118, 367}, 0},
		{"one byte more", []int16{1610, -3835, 81, 110, 100, -304}, 0},
		{"a short answer", []int16{1610, -835, 81, 109, 100, -304}, 0},
		{"a question shorter than a hello", []int16{1223, -3835, 81, 109, 100, -304}, 0},
		{"cut by a program in Go", []int16{1203, 488, -1203, -731, 81, 109, -256}, 1},
		{"two questions, not cut", []int16{1204, 488, -1203, -731, 81, 109, -256}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := tlsRun{tls13: true, recs: tt.recs}
			if got := run.evidence().exact; got != tt.want {
				t.Fatalf("%d exact, want %d", got, tt.want)
			}
		})
	}
}

// TestTLSProxyTailscale: lengths of tailscaled 1.106 with headscale 0.29, and what comes close to them.
func TestTLSProxyTailscale(t *testing.T) {
	tests := []struct {
		name string
		recs []int16
		want bool
	}{
		{"relay", []int16{136, -242, 126, 23, -75, 1402, 134}, true},
		{"relay, its answer before the client's second message", []int16{136, -242, 126, -75, 23, 1402, 134}, true},
		{"relay of another server version", []int16{136, -242, 126, 23, -76, 1402, 134}, false},
		{"control", []int16{345, -229, -81, 106, 165, 1053, 45, -49, -45, -94, -291}, true},
		{"control, other settings", []int16{345, -229, -83, 106, 165, 1053, 45, -49, -45, -94, -291}, false},
		{"control, never acknowledged", []int16{345, -229, -81, 106, 165, 1053, -49, -94, -291}, false},
		{"HTTP/2 by itself", []int16{87, 109, -62, 26, -26, 165, -291}, false},
		{"an answer and no more", []int16{136, -242}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := tlsRun{tls13: true, recs: tt.recs}
			if got := run.evidence().signs&signTailscale != 0; got != tt.want {
				t.Fatalf("recognised %t, want %t", got, tt.want)
			}
		})
	}
}

// TestTLSProxyPair: signs that chance can make need several streams of one pair, and are forgotten with it.
func TestTLSProxyPair(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	a := &TLSProxyAnalyzer{now: func() time.Time { return now }}
	key := tlsProxyKey{port: 443}
	none := tlsEvidence{}
	exact, loose := tlsEvidence{signs: signNested, exact: 1, all: 1}, tlsEvidence{signs: signExchange, all: 1}
	for i := 1; i <= tlsProxyExact; i++ {
		if p := a.count(key, true, none, exact); p.certain() != (i == tlsProxyExact) || !p.likely() {
			t.Fatalf("after %d streams with exact lengths: certain %t, likely %t", i, p.certain(), p.likely())
		}
	}
	key.port++
	for i := 1; i <= tlsProxyLoose; i++ {
		if p := a.count(key, true, none, loose); p.certain() || p.likely() != (i == tlsProxyLoose) {
			t.Fatalf("after %d streams with loose ones: certain %t, likely %t", i, p.certain(), p.likely())
		}
	}
	for i := 0; i < 3*tlsProxyLoose; i++ {
		a.count(key, true, none, none)
	}
	if p := a.count(key, true, none, none); p.likely() {
		t.Fatal("reported although few of the pair's streams are marked")
	}
	now = now.Add(tlsProxyPairAge + time.Second)
	if p := a.count(key, true, none, exact); p.streams != 1 || p.marked != 1 {
		t.Fatalf("not forgotten: %+v", p)
	}
	for i := 0; i < 2*tlsProxyPairs; i++ {
		a.count(tlsProxyKey{port: uint16(i), client: testAddr(i >> 16)}, true, none, none)
	}
	if len(a.pairs) > tlsProxyPairs || a.order.Len() != len(a.pairs) {
		t.Fatalf("%d pairs kept, %d in order; want at most %d", len(a.pairs), a.order.Len(), tlsProxyPairs)
	}
}

func BenchmarkTLSProxyDownload(b *testing.B) {
	// A stream past its handshake that takes a download: one record header in every eleventh segment.
	s := (&TLSProxyAnalyzer{}).NewTCP(testInfo(1), nil).(*tlsProxyStream)
	s.phase, s.tls13 = phaseData, true
	record := append([]byte{recordData, 3, 3, 0x40, 0x11}, make([]byte, 0x4011)...)
	var stream []byte
	for i := 0; i < 64; i++ {
		stream = append(stream, record...)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i, at := 0, 0; i < b.N; i++ {
		if at+1448 > len(stream) {
			at = 0
			s.dir[1] = tlsRecords{}
		}
		s.Feed(true, false, false, 0, stream[at:at+1448])
		at += 1448
	}
}

func BenchmarkTLSProxyStream(b *testing.B) {
	// Whole streams, from the hello to the point of giving up: ordinary browsing, a proxy, and the longest there
	// is, a proxy that carries a whole browser in one connection.
	for _, path := range recordings(b) {
		name := strings.TrimSuffix(filepath.Base(path), ".txt")
		switch name {
		case "none.chromium", "no-preface.vless-reality-vision", "hellos.naive":
		default:
			continue
		}
		s := readRecording(b, path)[0]
		revs, data := s.segments(1448)
		b.Run(name, func(b *testing.B) {
			a := &TLSProxyAnalyzer{}
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				stream := a.NewTCP(testInfo(1), nil)
				for j := range data {
					if _, done := stream.Feed(revs[j], j == 0, false, 0, data[j]); done {
						break
					}
				}
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*len(data)), "ns/packet")
		})
	}
}
