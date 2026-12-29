package engine

import (
	"testing"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
	"github.com/q0wkp/omgfw/io"
	"github.com/q0wkp/omgfw/ruleset"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// countAnalyzer reports how many packets of a UDP stream it has been fed.
type countAnalyzer struct{}

func (countAnalyzer) Name() string { return "seen" }
func (countAnalyzer) Limit() int   { return 0 }
func (countAnalyzer) NewUDP(analyzer.UDPInfo, analyzer.Logger) analyzer.UDPStream {
	return &countStream{}
}

type countStream struct{ n int }

func (s *countStream) Feed(rev bool, data []byte) (*analyzer.PropUpdate, bool) {
	s.n++
	return &analyzer.PropUpdate{Type: analyzer.PropUpdateReplace, M: analyzer.PropMap{"n": s.n}}, false
}

func (s *countStream) Close(bool) *analyzer.PropUpdate { return nil }

func newCountWorker(t *testing.T, rules []ruleset.ExprRule) (*worker, *recordLogger) {
	t.Helper()
	logger := &recordLogger{}
	rs, err := ruleset.CompileExprRules(rules, []analyzer.Analyzer{countAnalyzer{}}, nil,
		&ruleset.BuiltinConfig{Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	w, err := newWorker(workerConfig{Logger: logger, Ruleset: rs})
	if err != nil {
		t.Fatal(err)
	}
	return w, logger
}

// udpTestPacket goes from the client's port to the server's port 7844, or
// with rev the other way.
func udpTestPacket(t *testing.T, clientPort layers.UDPPort, rev bool) gopacket.Packet {
	t.Helper()
	udp := &layers.UDP{SrcPort: clientPort, DstPort: 7844}
	if rev {
		udp.SrcPort, udp.DstPort = 7844, clientPort
	}
	return serializeIPv4(t, layers.IPProtocolUDP, udp, []byte("payload"), rev)
}

// A UDP stream is its two endpoints: packets of both directions are one
// stream whatever connection tracking ID each carried, and the analyzers see
// them together.
func TestUDPPacketsOfOneStream(t *testing.T) {
	w, logger := newCountWorker(t, []ruleset.ExprRule{
		{Name: "third packet", Action: "block", Expr: "seen.n == 3"},
	})
	steps := []struct {
		packet gopacket.Packet
		want   io.Verdict
	}{
		{udpTestPacket(t, 40000, false), io.VerdictAccept},
		{udpTestPacket(t, 40000, false), io.VerdictAccept},
		{udpTestPacket(t, 40000, true), io.VerdictDropStream},
	}
	for i, step := range steps {
		if v, _ := w.handle(step.packet, false); v != step.want {
			t.Fatalf("packet %d: verdict %v, want %v", i+1, v, step.want)
		}
	}
	if logger.udpStreams != 1 {
		t.Fatalf("%d streams were started, want 1", logger.udpStreams)
	}
	// Another port of the client is another stream, counted from 1
	if v, _ := w.handle(udpTestPacket(t, 40001, false), false); v != io.VerdictAccept {
		t.Fatalf("first packet of another stream: verdict %v, want %v", v, io.VerdictAccept)
	}
	if logger.udpStreams != 2 {
		t.Fatalf("%d streams were started, want 2", logger.udpStreams)
	}
}

func TestUDPStreamEndsWhenIdle(t *testing.T) {
	w, logger := newCountWorker(t, []ruleset.ExprRule{
		{Name: "second packet", Log: true, Expr: "seen.n == 2"},
	})
	now := time.Unix(1700000000, 0)
	w.udpStreamManager.now = func() time.Time { return now }
	feed := func(after time.Duration) {
		t.Helper()
		now = now.Add(after)
		if v, _ := w.handle(udpTestPacket(t, 40000, false), false); v != io.VerdictAccept {
			t.Fatalf("verdict %v, want %v", v, io.VerdictAccept)
		}
	}
	feed(0)
	feed(udpStreamIdleTimeout) // still the same stream: its second packet
	if logger.udpStreams != 1 || len(logger.matches) != 1 {
		t.Fatalf("within the idle timeout: %d streams, %d matches, want 1 and 1", logger.udpStreams, len(logger.matches))
	}
	feed(udpStreamIdleTimeout + time.Second) // a new stream: its first packet
	if logger.udpStreams != 2 || len(logger.matches) != 1 {
		t.Fatalf("after the idle timeout: %d streams, %d matches, want 2 and 1", logger.udpStreams, len(logger.matches))
	}
	feed(time.Second) // the new stream's second packet: the rule is matched and logged again
	if logger.udpStreams != 2 || len(logger.matches) != 2 {
		t.Fatalf("second packet of the new stream: %d streams, %d matches, want 2 and 2", logger.udpStreams, len(logger.matches))
	}
}

func TestUDPStreamKey(t *testing.T) {
	flows := func(p gopacket.Packet) (gopacket.Flow, gopacket.Flow) {
		return p.NetworkLayer().NetworkFlow(), p.TransportLayer().TransportFlow()
	}
	out := newStreamKey(flows(udpTestPacket(t, 40000, false)))
	back := newStreamKey(flows(udpTestPacket(t, 40000, true)))
	other := newStreamKey(flows(udpTestPacket(t, 40001, false)))
	if out != back {
		t.Error("the two directions of a stream have different keys")
	}
	if out == other {
		t.Error("two streams have the same key")
	}
}

// All packets of a UDP stream go to one worker, whatever ID each carries;
// TCP is spread by the connection tracking ID.
func TestWorkerHash(t *testing.T) {
	out := workerHash(1, udpTestPacket(t, 40000, false))
	if again := workerHash(2, udpTestPacket(t, 40000, false)); again != out {
		t.Errorf("UDP, another ID: %d, want %d", again, out)
	}
	if back := workerHash(3, udpTestPacket(t, 40000, true)); back != out {
		t.Errorf("UDP, the other direction: %d, want %d", back, out)
	}
	if other := workerHash(1, udpTestPacket(t, 40001, false)); other == out {
		t.Errorf("UDP, another stream: %d as well", other)
	}
	if got := workerHash(77, tcpClientPacket(t, 1000, true, nil)); got != 77 {
		t.Errorf("TCP: %d, want the ID 77", got)
	}
}
