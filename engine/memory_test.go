package engine

import (
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
	anTCP "github.com/q0wkp/omgfw/analyzer/tcp"
	anUDP "github.com/q0wkp/omgfw/analyzer/udp"
	"github.com/q0wkp/omgfw/ruleset"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// maxStreamMemory is what one stream may take in a worker, whatever it carries.
const maxStreamMemory = 16 << 10

// newFullWorker returns a worker on whose streams every analyzer is at work, with
// a clock of its own.
func newFullWorker(t testing.TB, config workerConfig) (w *worker, logger *recordLogger, now *time.Time) {
	t.Helper()
	logger = &recordLogger{}
	ans := []analyzer.Analyzer{
		&anTCP.FETAnalyzer{}, &anTCP.HTTPAnalyzer{}, &anTCP.SocksAnalyzer{}, &anTCP.SSHAnalyzer{},
		&anTCP.StreamAnalyzer{}, &anTCP.TLSAnalyzer{}, &anTCP.TLSProxyAnalyzer{}, &anTCP.TrojanAnalyzer{},
		&anUDP.AmneziaWGAnalyzer{}, &anUDP.DNSAnalyzer{}, &anUDP.FETAnalyzer{}, &anUDP.OpenVPNAnalyzer{},
		&anUDP.TunnelAnalyzer{}, &anUDP.WireGuardAnalyzer{},
	}
	var use []string
	for _, a := range ans {
		use = append(use, a.Name()+"?.none == true")
	}
	rs, err := ruleset.CompileExprRules([]ruleset.ExprRule{
		{Name: "gap", Log: true, Expr: "tcp?.gap == true"},
		{Name: "ssh", Log: true, Expr: "ssh?.client?.software != nil && ssh?.server?.software != nil"},
		{Name: "outside", Log: true, Expr: `proto == "tcp" && port.src == 2222`}, // the server's port in these tests
		{Name: "all", Log: true, Expr: strings.Join(use, " || ")},
	}, ans, nil, &ruleset.BuiltinConfig{Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	now = new(time.Time)
	*now = time.Unix(1_800_000_000, 0)
	config.Logger, config.Ruleset, config.Monitor = logger, rs, true
	config.Now = func() time.Time { return *now }
	if w, err = newWorker(config); err != nil {
		t.Fatal(err)
	}
	return w, logger, now
}

func heapInUse() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

func dnsMessage(questions, answers int, response bool) string {
	h := make([]byte, 12)
	if response {
		h[2] = 0x80
	}
	binary.BigEndian.PutUint16(h[4:], uint16(questions))
	binary.BigEndian.PutUint16(h[6:], uint16(answers))
	name := strings.Repeat("\x3f"+strings.Repeat("n", 63), 3) + "\x00"
	return string(h) + strings.Repeat(name+"\x00\x10\x00\x01", questions) +
		strings.Repeat("\xc0\x0c\x00\x02\x00\x01\x00\x00\x00\x00\x00\x02\xc0\x0c", answers)
}

func withLength(message string, length int) string {
	return string(binary.BigEndian.AppendUint16(nil, uint16(length))) + message
}

// A device may open as many connections as it likes and send in them what it
// likes. The memory of each is bounded, so that the limit on their number is one
// on the memory.
func TestStreamMemoryIsBounded(t *testing.T) {
	var headers string
	for i := range 1000 {
		headers += fmt.Sprintf("%x:\r\n", i) // names that differ, so that a map has to keep each
	}
	r := rand.New(rand.NewPCG(1, 2))
	random := make([]byte, 100_000)
	for i := range random {
		random[i] = byte(r.Uint32())
	}
	long := strings.Repeat("a", 60_000)
	for name, sent := range map[string][2]string{ // by the client, by the server
		"nothing":                        {},
		"one byte":                       {"x", ""},
		"random bytes":                   {string(random[:600]), string(random[600:1200])},
		"many random bytes":              {string(random[:50_000]), string(random[50_000:])},
		"a TLS record without its end":   {"\x16\x03\x01\x3f\xf0\x01\x00\x3f\xec\x03\x03" + long[:16_000], ""},
		"an HTTP request line, no end":   {"GET /" + long, ""},
		"an HTTP header line, no end":    {"GET / HTTP/1.1\r\nHost: " + long, "HTTP/1.1 200 OK\r\nServer: " + long},
		"many HTTP headers":              {"GET / HTTP/1.1\r\n" + headers + "\r\n", "HTTP/1.1 200 OK\r\n" + headers},
		"an SSH line without its end":    {"SSH-" + long, "SSH-" + long},
		"lines before SSH's":             {"SSH-2.0-a\r\n", strings.Repeat("a\r\n", 10_000)},
		"a SOCKS 4 user without its end": {"\x04\x01\x00\x50\x01\x02\x03\x04" + long, ""},
		"a SOCKS 5 upload, not answered": {"\x05\x01\x00\x05\x01\x00\x01\x01\x02\x03\x04\x00\x50" + long, ""},
		"a DNS message without its end": {
			withLength(dnsMessage(1, 0, false), 65_000) + long,
			withLength(dnsMessage(1, 1, true), 65_000) + long[:50_000],
		},
		"DNS answers with long names": {
			withLength(dnsMessage(1, 0, false), len(dnsMessage(1, 0, false))),
			withLength(dnsMessage(1, 250, true), len(dnsMessage(1, 250, true))),
		},
		"DNS answers of the largest size": {"", withLength(dnsMessage(1, 4000, true), len(dnsMessage(1, 4000, true)))},
	} {
		t.Run(name, func(t *testing.T) {
			const streams = 50
			w, _, _ := newFullWorker(t, workerConfig{})
			before := heapInUse()
			for i := range streams {
				port := 10_000 + i
				w.handle(segment{seq: 99, syn: true}.packet(t, port), false)
				w.handle(segment{rev: true, seq: 999, syn: true, ack: true, ackTo: 100}.packet(t, port), false)
				for d, text := range sent {
					for at := 0; at < len(text); at += 1400 {
						s := segment{rev: d == 1, seq: 100, ackTo: 1000, data: text[at:min(at+1400, len(text))]}
						if s.rev {
							s.seq, s.ackTo = 1000, uint32(100+len(sent[0]))
						}
						s.seq += uint32(at)
						w.handle(s.packet(t, port), false)
					}
				}
			}
			if per := (heapInUse() - before) / streams; per > maxStreamMemory {
				t.Errorf("a stream takes %d bytes", per)
			} else {
				t.Logf("%d bytes a stream", per)
			}
			runtime.KeepAlive(w)
		})
	}
}

func udpPacket(t testing.TB, client net.IP, port int, rev bool, data string) gopacket.Packet {
	t.Helper()
	udp := &layers.UDP{SrcPort: layers.UDPPort(port), DstPort: 5353}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: client, DstIP: testServerIP}
	if rev {
		udp.SrcPort, udp.DstPort = udp.DstPort, udp.SrcPort
		ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
	}
	_ = udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		ip, udp, gopacket.Payload(data)); err != nil {
		t.Fatal(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
}

func TestUDPStreamMemoryIsBounded(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	random := make([]byte, 20_000)
	for i := range random {
		random[i] = byte(r.Uint32())
	}
	for name, datagrams := range map[string][]string{
		"one byte":                    {"x"},
		"random bytes":                {string(random[:1200]), string(random[1200:2600]), string(random[2600:4000])},
		"DNS answers with long names": {dnsMessage(1, 85, true), dnsMessage(1, 85, true)},
		"many DNS questions":          {dnsMessage(7, 0, false)},
		"the largest DNS answer":      {dnsMessage(1, 4000, true)},
	} {
		t.Run(name, func(t *testing.T) {
			const streams = 50
			w, _, _ := newFullWorker(t, workerConfig{})
			before := heapInUse()
			for i := range streams {
				for k, d := range datagrams {
					w.handle(udpPacket(t, testClientIP, 10_000+i, k%2 == 1, d), false)
				}
			}
			if per := (heapInUse() - before) / streams; per > maxStreamMemory {
				t.Errorf("a stream takes %d bytes", per)
			} else {
				t.Logf("%d bytes a stream", per)
			}
			runtime.KeepAlive(w)
		})
	}
}
