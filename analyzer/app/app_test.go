package app

import (
	"crypto/tls"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
	"github.com/q0wkp/omgfw/apps"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// quicInitial is taken from <https://quic.xargs.org/#client-initial-packet/annotated>. Its hello names
// example.ulfheim.net.
const quicInitial = "cd0000000108000102030405060705635f636964004103981c36a7ed78716be9711ba498b7ed868443bb2e0c514d4d848eadcc7a00d25c" +
	"e9f9afa483978088de836be68c0b32a24595d7813ea5414a9199329a6d9f7f760dd8bb249bf3f53d9a77fbb7b395b8d66d7879a51fe59e" +
	"f9601f79998eb3568e1fdc789f640acab3858a82ef2930fa5ce14b5b9ea0bdb29f4572da85aa3def39b7efafffa074b9267070d50b5d07" +
	"842e49bba3bc787ff295d6ae3b514305f102afe5a047b3fb4c99eb92a274d244d60492c0e2e6e212cef0f9e3f62efd0955e71c768aa6bb" +
	"3cd80bbb3755c8b7ebee32712f40f2245119487021b4b84e1565e3ca31967ac8604d4032170dec280aeefa095d08b3b7241ef6646a6c86" +
	"e5c62ce08be099"

func newTestAnalyzer(t *testing.T) *Analyzer {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{
		"apps.tsv":      "id\tname\tkind\nt1\tOne VPN\tvpn\nt2\tTwo\t\n",
		"names.tsv":     "id\tapp\tmatch\tname\nx1\tt1\tsuffix\tone-api.example\nx2\tt2\texact\texample.ulfheim.net\n",
		"patterns.tsv":  "id\tapp\tconditions\tsign\nq1\tt1\tudp up@0=abcdef\t\nq2\tt2\ttcp up@0=1122 down@0=3344\t\nq3\tt2\tagent=TwoApp\t\n",
		"addresses.tsv": "id\tapp\taddress\tsign\ny1\tt1\t203.0.113.7\tpart\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tables, err := apps.Load([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	a := New(tables, nil)
	a.Now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	return a
}

// helloOf returns the first data of a TLS client that asks for the name.
func helloOf(t *testing.T, name string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() { _ = tls.Client(client, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake() }()
	b := make([]byte, 16<<10)
	n, err := server.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	return b[:n]
}

type feed struct {
	rev  bool
	data []byte
}

// verdict feeds a connection and returns the application it is taken for last, and whether the analyzer was done.
func verdict(s interface {
	Close(bool) *analyzer.PropUpdate
}, feeds []feed) (string, bool) {
	got, done := "", false
	for _, f := range feeds {
		if done {
			break
		}
		var u *analyzer.PropUpdate
		switch s := s.(type) {
		case analyzer.TCPStream:
			u, done = s.Feed(f.rev, false, false, 0, f.data)
		case analyzer.UDPStream:
			u, done = s.Feed(f.rev, f.data)
		}
		if u != nil {
			got = u.M["id"].(string)
			if u.M["sure"].(bool) {
				got += " sure"
			}
		}
	}
	return got, done
}

func TestTCP(t *testing.T) {
	named, unnamed := helloOf(t, "x.one-api.example"), helloOf(t, "")
	other := helloOf(t, "www.example.org")
	plain := net.IPv4(198, 51, 100, 1)
	for _, tt := range []struct {
		name  string
		to    net.IP
		feeds []feed
		want  string
		done  bool
	}{
		{"a TLS name", plain, []feed{{false, named}}, "t1", true},
		{"a hello in pieces", plain, []feed{{false, named[:3]}, {false, named[3:90]}, {false, named[90:]}}, "t1", true},
		{"a hello without a name", plain, []feed{{false, unnamed}}, "", true},
		{"an address that is known, too", net.IPv4(203, 0, 113, 7), []feed{{false, named}}, "t1 sure", true},
		{"a known address alone", net.IPv4(203, 0, 113, 7), []feed{{false, other}}, "", true},
		{"an HTTP request", plain, []feed{{false, []byte("GET / HTTP/1.1\r\nHost: A.One-Api.example:8080\r\n\r\n")}}, "t1", true},
		{"a request in pieces", plain, []feed{{false, []byte("PO")}, {false, []byte("ST / HTTP/1.1\r\nHost: one-api.example\r\n")}, {false, []byte("\r\n")}}, "t1", true},
		{"a User-Agent", plain, []feed{{false, []byte("GET / HTTP/1.1\r\nHost: 1.2.3.4\r\nUser-Agent: TwoApp/3 (x)\r\n\r\n")}}, "t2 sure", true},
		{"a form with the answer", plain, []feed{{false, []byte{0x11, 0x22, 0}}, {true, []byte{0x33, 0x44, 0}}}, "t2 sure", true},
		{"a form with another answer", plain, []feed{{false, []byte{0x11, 0x22, 0}}, {true, []byte{0x33, 0x45, 0}}}, "", true},
		{"a server that speaks first", plain, []feed{{true, []byte("220 hello")}, {false, []byte("EHLO x\r\n")}}, "", true},
		{"capital letters that are no request", plain, []feed{{false, []byte("SSTP_DUPLEX_POST and more")}}, "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestAnalyzer(t).NewTCP(analyzer.TCPInfo{SrcIP: net.IPv4(192, 168, 1, 2), DstIP: tt.to, DstPort: 443}, nil)
			if got, done := verdict(s, tt.feeds); got != tt.want || done != tt.done {
				t.Errorf("%q, done %v; want %q, %v", got, done, tt.want, tt.done)
			}
		})
	}
}

func TestUDP(t *testing.T) {
	initial, err := hex.DecodeString(quicInitial)
	if err != nil {
		t.Fatal(err)
	}
	initial = append(initial, make([]byte, 1200-len(initial))...)
	for _, tt := range []struct {
		name  string
		feeds []feed
		want  string
	}{
		{"a QUIC name", []feed{{false, initial}}, "t2"},
		{"a form", []feed{{false, []byte{0xab, 0xcd, 0xef, 1}}}, "t1 sure"},
		{"the form later on", []feed{{false, []byte{1, 2, 3, 4}}, {false, []byte{0xab, 0xcd, 0xef, 1}}}, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newTestAnalyzer(t).NewUDP(analyzer.UDPInfo{SrcIP: net.IPv4(192, 168, 1, 2), DstIP: net.IPv4(198, 51, 100, 1), DstPort: 443}, nil)
			if got, _ := verdict(s, tt.feeds); got != tt.want {
				t.Errorf("%q, want %q", got, tt.want)
			}
		})
	}
}

func TestStreamsEnd(t *testing.T) {
	a := newTestAnalyzer(t)
	junk := []feed{{false, []byte{1, 2, 3, 4}}}
	for len(junk) < maxClientPackets {
		junk = append(junk, junk[0])
	}
	if _, done := verdict(a.NewUDP(analyzer.UDPInfo{SrcIP: net.IPv4(192, 168, 1, 2), DstIP: net.IPv4(198, 51, 100, 1), DstPort: 9}, nil), junk); !done {
		t.Error("a UDP stream of an unknown protocol is looked at for ever")
	}
	long := []feed{{false, []byte("GET /")}}
	for range 20 {
		long = append(long, feed{false, make([]byte, 1000)})
	}
	if _, done := verdict(a.NewTCP(analyzer.TCPInfo{SrcIP: net.IPv4(192, 168, 1, 2), DstIP: net.IPv4(198, 51, 100, 1), DstPort: 80}, nil), long); !done {
		t.Error("a request whose head does not end is kept for ever")
	}
}

// TestDNS has a device look up a name and then connect to the address.
func TestDNS(t *testing.T) {
	a := newTestAnalyzer(t)
	server := net.IPv4(198, 51, 100, 9)
	m := layers.DNS{ID: 7, QR: true, QDCount: 1, ANCount: 2,
		Questions: []layers.DNSQuestion{{Name: []byte("node.one-api.example"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
		Answers: []layers.DNSResourceRecord{
			{Name: []byte("node.one-api.example"), Type: layers.DNSTypeCNAME, Class: layers.DNSClassIN, TTL: 60, CNAME: []byte("edge.example.org")},
			{Name: []byte("edge.example.org"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 60, IP: server},
		}}
	b := gopacket.NewSerializeBuffer()
	if err := m.SerializeTo(b, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		t.Fatal(err)
	}
	from := net.IPv4(192, 168, 1, 2)
	dns := a.NewUDP(analyzer.UDPInfo{SrcIP: from, DstIP: net.IPv4(192, 168, 1, 1), DstPort: 53}, nil)
	if u, done := dns.Feed(true, b.Bytes()); u != nil || done {
		t.Fatalf("the answer gives %v, done %v", u, done)
	}
	for _, tt := range []struct {
		name string
		data []byte
		want string
	}{
		{"no name of its own", []byte{1, 2, 3, 4}, "t1"},
		{"a hello without a name", helloOf(t, ""), "t1"},
		{"another name", helloOf(t, "www.example.org"), ""},
	} {
		a.Tracker = apps.NewTracker()
		s := a.NewTCP(analyzer.TCPInfo{SrcIP: from, DstIP: server, DstPort: 443}, nil)
		if got, _ := verdict(s, []feed{{false, tt.data}}); got != tt.want {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
	bad := []feed{{true, []byte("no DNS")}, {true, []byte("no DNS")}, {true, []byte("no DNS")}, {true, []byte("no DNS")}}
	if _, done := verdict(a.NewUDP(analyzer.UDPInfo{SrcIP: from, DstIP: server, DstPort: 53}, nil), bad); !done {
		t.Error("what is no DNS is looked at for ever")
	}
}

func TestOpening(t *testing.T) {
	s := (&OpeningAnalyzer{}).NewUDP(analyzer.UDPInfo{}, nil)
	u, done := s.Feed(false, make([]byte, 100))
	if done || u.M.Get("up.len") != 100 || len(u.M.Get("up.hex").(string)) != 2*firstShown {
		t.Errorf("the client's first data: %v, done %v", u, done)
	}
	if u, done := s.Feed(false, []byte{1}); u != nil || done {
		t.Errorf("its second: %v, done %v", u, done)
	}
	if u, done := s.Feed(true, []byte{0xab}); !done || u.M.Get("down.hex") != "ab" {
		t.Errorf("the server's first data: %v, done %v", u, done)
	}
}

func FuzzTCP(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"), []byte{0x33, 0x44})
	f.Add([]byte{0x16, 3, 1, 0, 5, 1, 0, 0, 1, 0}, []byte{})
	f.Add([]byte{0x16, 3, 1, 0, 0, 0x16, 3, 1, 0, 0}, []byte{})
	tables, err := apps.Builtin()
	if err != nil {
		f.Fatal(err)
	}
	a := New(tables, nil)
	f.Fuzz(func(t *testing.T, up, down []byte) {
		s := a.NewTCP(analyzer.TCPInfo{SrcIP: net.IPv4(192, 168, 1, 2), DstIP: net.IPv4(198, 51, 100, 1)}, nil)
		half := len(up) / 2
		verdict(s, []feed{{false, up[:half]}, {false, up[half:]}, {true, down}})
		verdict(a.NewUDP(analyzer.UDPInfo{SrcIP: net.IPv4(192, 168, 1, 2), DstIP: net.IPv4(198, 51, 100, 1), DstPort: 53}, nil), []feed{{true, up}, {true, down}})
	})
}
