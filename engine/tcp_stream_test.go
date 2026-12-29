package engine

import (
	"net"
	"runtime"
	"strings"
	"testing"

	"github.com/q0wkp/omgfw/analyzer"
	anTCP "github.com/q0wkp/omgfw/analyzer/tcp"
	"github.com/q0wkp/omgfw/io"
	"github.com/q0wkp/omgfw/ruleset"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// textAnalyzer collects what the client of a TCP stream sends, up to 64 bytes.
type textAnalyzer struct{}

func (textAnalyzer) Name() string { return "text" }
func (textAnalyzer) Limit() int   { return 0 }
func (textAnalyzer) NewTCP(analyzer.TCPInfo, analyzer.Logger) analyzer.TCPStream {
	return &textStream{}
}

type textStream struct{ got []byte }

func (s *textStream) Feed(rev, start, end bool, skip int, data []byte) (*analyzer.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	if !rev {
		s.got = append(s.got, data...)
	}
	return &analyzer.PropUpdate{Type: analyzer.PropUpdateReplace, M: analyzer.PropMap{"got": string(s.got)}},
		len(s.got) >= 64
}

func (s *textStream) Close(bool) *analyzer.PropUpdate { return nil }

func newTextWorker(t testing.TB, monitor bool, rules []ruleset.ExprRule) (*worker, *recordLogger) {
	t.Helper()
	logger := &recordLogger{}
	rs, err := ruleset.CompileExprRules(rules,
		[]analyzer.Analyzer{textAnalyzer{}, &anTCP.StreamAnalyzer{}}, nil,
		&ruleset.BuiltinConfig{Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	w, err := newWorker(workerConfig{Logger: logger, Ruleset: rs, Monitor: monitor})
	if err != nil {
		t.Fatal(err)
	}
	return w, logger
}

// segment is a segment of a connection between the client's port and the server's port 2222.
type segment struct {
	client             net.IP // testClientIP when it is nil
	rev                bool
	seq, ackTo         uint32
	syn, ack, fin, rst bool
	data               string
}

func (s segment) packet(t testing.TB, clientPort int) gopacket.Packet {
	t.Helper()
	tcp := &layers.TCP{
		SrcPort: layers.TCPPort(clientPort), DstPort: 2222, Seq: s.seq, Ack: s.ackTo, Window: 65535,
		SYN: s.syn, ACK: s.ack || !s.syn, FIN: s.fin, RST: s.rst,
	}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolTCP, SrcIP: testClientIP, DstIP: testServerIP}
	if s.client != nil {
		ip.SrcIP = s.client
	}
	if s.rev {
		tcp.SrcPort, tcp.DstPort = tcp.DstPort, tcp.SrcPort
		ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
	}
	_ = tcp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		ip, tcp, gopacket.Payload(s.data)); err != nil {
		t.Fatal(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
}

func matchedRules(l *recordLogger) string {
	var got []string
	for _, m := range l.matches {
		got = append(got, m.Rule)
	}
	return strings.Join(got, ",")
}

func TestTCPReassembly(t *testing.T) {
	const wanted = "the secret word"
	rules := []ruleset.ExprRule{
		{Name: "rewritten", Log: true, Expr: `tcp?.rewritten == true`},
		{Name: "gap", Log: true, Expr: `tcp?.gap == true`},
		{Name: "word", Log: true, Expr: `text?.got == "` + wanted + `"`},
	}
	open := []segment{{seq: 99, syn: true}, {rev: true, seq: 999, syn: true, ack: true}}
	beyond := make([]segment, defaultTCPMaxBufferedPagesPerConnection+2)
	for i := range beyond {
		beyond[i] = segment{seq: uint32(100 + 10 + 10*i), data: "0123456789"}
	}
	tests := []struct {
		name     string
		segments []segment
		want     string
	}{
		{"in order", []segment{{seq: 100, data: "the secret"}, {seq: 110, data: " word"}}, "word"},
		{"out of order", []segment{{seq: 110, data: " word"}, {seq: 104, data: "secret"}, {seq: 100, data: "the "}}, "word"},
		{"sent again", []segment{{seq: 100, data: "the secret"}, {seq: 100, data: "the secret"}, {seq: 104, data: "secret word"}}, "word"},
		{"overlapping what waits", []segment{{seq: 108, data: "et word"}, {seq: 104, data: "secret w"}, {seq: 100, data: "the "}}, "word"},
		{
			"another text sent first", // as with a TTL that ends before the server
			[]segment{{seq: 100, data: "the common word"}, {seq: 100, data: wanted}}, "rewritten",
		},
		{
			"another text while waiting",
			[]segment{{seq: 104, data: "common word"}, {seq: 104, data: "secret word"}, {seq: 100, data: "the "}}, "rewritten",
		},
		{"a reset the server does not see", []segment{{seq: 100, rst: true}, {rev: true, seq: 1000, rst: true}, {seq: 100, data: wanted}}, "word"},
		{"an end the server does not see", []segment{{seq: 100, fin: true}, {seq: 100, data: wanted}}, "word"},
		{
			"another text after the server has the first",
			[]segment{{seq: 100, data: "the common word"}, {rev: true, seq: 1000, ackTo: 115}, {seq: 100, data: wanted}}, "",
		},
		{
			"another text where the server has only the beginning of the first",
			[]segment{{seq: 100, data: "the common word"}, {rev: true, seq: 1000, ackTo: 104}, {seq: 100, data: wanted}}, "rewritten",
		},
		{
			"a keep-alive after data that was not seen",
			[]segment{{seq: 110, data: "word"}, {rev: true, seq: 1000, ackTo: 114}, {seq: 113, data: "\x17"}, {seq: 100, data: "0123456789"}}, "",
		},
		{"the beginning held back", append(beyond, segment{seq: 100, data: "the secret"}), "gap"},
		{"the beginning not seen", append([]segment{{rev: true, seq: 1000, ackTo: 110}}, beyond...), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, logger := newTextWorker(t, false, rules)
			for _, s := range append(append([]segment{}, open...), tt.segments...) {
				w.handle(s.packet(t, 40000), false)
			}
			if got := matchedRules(logger); got != tt.want {
				t.Fatalf("matched %q, want %q", got, tt.want)
			}
		})
	}
}

// The sequence numbers of a stream may pass 2^32.
func TestTCPSequenceWraps(t *testing.T) {
	w, logger := newTextWorker(t, false, []ruleset.ExprRule{{Name: "word", Log: true, Expr: `text?.got == "abcdefgh"`}})
	for _, s := range []segment{
		{seq: 0xfffffffb, syn: true}, {seq: 2, data: "gh"}, {seq: 0xfffffffc, data: "abcd"}, {seq: 0, data: "ef"},
	} {
		w.handle(s.packet(t, 40000), false)
	}
	if got := matchedRules(logger); got != "word" {
		t.Fatalf("matched %q", got)
	}

	// The receiver has a beginning that was not seen here
	w, logger = newTextWorker(t, false, []ruleset.ExprRule{{Name: "gap", Log: true, Expr: `tcp?.gap == true`}})
	w.handle(segment{seq: 0xfffffffb, syn: true}.packet(t, 40000), false)
	w.handle(segment{rev: true, seq: 1000, ackTo: 6}.packet(t, 40000), false)
	for i := range uint32(defaultTCPMaxBufferedPagesPerConnection + 2) {
		w.handle(segment{seq: 6 + 10*i, data: "0123456789"}.packet(t, 40000), false)
	}
	if got := matchedRules(logger); got != "" {
		t.Fatalf("matched %q", got)
	}
}

// A connection that uses the ports of one already decided is inspected anew,
// while what is still queued of the old one gets the old verdict.
func TestTCPPortsUsedAgain(t *testing.T) {
	w, logger := newTextWorker(t, false, []ruleset.ExprRule{
		{Name: "good", Action: "allow", Expr: `text?.got == "good"`},
		{Name: "bad", Action: "block", Expr: `text?.got == "bad"`},
	})
	steps := []struct {
		s    segment
		want io.Verdict
	}{
		{segment{seq: 99, syn: true}, io.VerdictAccept},
		{segment{seq: 100, data: "good"}, io.VerdictAcceptStream},
		{segment{seq: 104, data: "more"}, io.VerdictAcceptStream},
		{segment{seq: 99, syn: true}, io.VerdictAccept}, // with the same number, as small devices do
		{segment{seq: 100, data: "bad"}, io.VerdictDropStream},
		{segment{seq: 5000, syn: true}, io.VerdictAccept},
		{segment{seq: 5001, data: "bad"}, io.VerdictDropStream},
		// and while the one before it is still undecided
		{segment{seq: 7000, syn: true}, io.VerdictAccept},
		{segment{seq: 7001, data: "nothing"}, io.VerdictAccept},
		{segment{seq: 9000, syn: true}, io.VerdictAccept},
		{segment{rev: true, seq: 300, syn: true, ack: true, ackTo: 9001}, io.VerdictAccept},
		{segment{seq: 9001, data: "bad"}, io.VerdictDropStream},
	}
	for i, step := range steps {
		if v, _ := w.handle(step.s.packet(t, 40000), false); v != step.want {
			t.Fatalf("step %d: verdict %v, want %v", i+1, v, step.want)
		}
	}
	if got := matchedRules(logger); got != "good,bad,bad,bad" {
		t.Fatalf("matched %q", got)
	}
}

// A small device begins each connection with the same number and from the same
// port. The second is not the first one's bytes sent again.
func TestTCPNumbersUsedAgain(t *testing.T) {
	rules := []ruleset.ExprRule{
		{Name: "rewritten", Log: true, Expr: `tcp?.rewritten == true`},
		{Name: "second", Log: true, Expr: `text?.got == "second"`},
	}
	first := []segment{
		{seq: 99, syn: true}, {rev: true, seq: 999, syn: true, ack: true}, {seq: 100, data: "first"},
		{rev: true, seq: 1000, data: "answer"}, {seq: 105, fin: true},
	}
	for name, tt := range map[string]struct {
		answer segment
		want   string
	}{
		"answered":          {segment{rev: true, seq: 5999, syn: true, ack: true, ackTo: 100}, "second"},
		"the first answer":  {segment{rev: true, seq: 999, syn: true, ack: true, ackTo: 100}, "rewritten"},
		"to another number": {segment{rev: true, seq: 5999, syn: true, ack: true, ackTo: 7}, "rewritten"},
	} {
		t.Run(name, func(t *testing.T) {
			w, logger := newTextWorker(t, false, rules)
			for _, s := range append(append([]segment{}, first...), segment{seq: 99, syn: true}, tt.answer, segment{seq: 100, data: "second"}) {
				w.handle(s.packet(t, 40000), false)
			}
			if got := matchedRules(logger); got != tt.want {
				t.Fatalf("matched %q, want %q", got, tt.want)
			}
		})
	}
}

// What is kept of streams does not grow with the number there have been.
func TestTCPStreamsAreForgotten(t *testing.T) {
	w, logger := newTextWorker(t, false, []ruleset.ExprRule{{Name: "good", Action: "allow", Expr: `text?.got == "good"`}})
	heap := func() uint64 {
		*logger = recordLogger{}
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	run := func(from, to int) {
		for port := from; port < to; port++ {
			w.handle(segment{seq: 99, syn: true}.packet(t, port), false)
			w.handle(segment{seq: 100, data: "good"}.packet(t, port), false)
		}
	}
	run(1000, 11000)
	before := heap()
	run(11000, 61000)
	if after := heap(); after > before+2<<20 {
		t.Fatalf("50,000 streams that were decided still take %d KB", (after-before)>>10)
	}
	runtime.KeepAlive(w)
}

// In monitor mode a rule that would have ended a stream leaves the analyzers it
// used at work, so that a later rule on the same properties is still told of.
func TestTCPMonitorGoesOn(t *testing.T) {
	w, logger := newTextWorker(t, true, []ruleset.ExprRule{
		{Name: "second", Action: "block", Expr: `text?.got == "onetwo"`},
		{Name: "first", Action: "block", Expr: `text?.got == "one"`},
	})
	for i, s := range []segment{{seq: 99, syn: true}, {seq: 100, data: "one"}, {seq: 103, data: "two"}} {
		if v, _ := w.handle(s.packet(t, 40000), false); v != io.VerdictAccept {
			t.Fatalf("segment %d: verdict %v, want accept", i+1, v)
		}
	}
	if got := matchedRules(logger); got != "first,second" {
		t.Fatalf("matched %q", got)
	}
	last := segment{seq: 106, data: strings.Repeat("x", 64)}
	if v, _ := w.handle(last.packet(t, 40000), false); v != io.VerdictAcceptStream {
		t.Fatalf("verdict %v once no analyzer is at work, want accept stream", v)
	}
}
