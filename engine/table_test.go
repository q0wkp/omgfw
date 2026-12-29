package engine

import (
	"fmt"
	"math/rand/v2"
	"net"
	"strings"
	"testing"
	"time"
)

const (
	clientLine = "SSH-2.0-OpenSSH_9.9\r\n"
	serverLine = "SSH-2.0-dropbear_2025.89\r\n"
)

// sshOpening is a connection up to where both sides have named themselves.
func sshOpening(client net.IP, isn uint32) []segment {
	return []segment{
		{client: client, seq: isn, syn: true},
		{client: client, rev: true, seq: 999, syn: true, ack: true, ackTo: isn + 1},
		{client: client, rev: true, seq: 1000, ackTo: isn + 1, data: serverLine},
		{client: client, seq: isn + 1, ackTo: 1000 + uint32(len(serverLine)), data: clientLine},
	}
}

func send(t testing.TB, w *worker, port int, segments ...segment) {
	t.Helper()
	for _, s := range segments {
		w.handle(s.packet(t, port), false)
	}
}

// A client's SYN in the middle of a connection does not end its inspection: the
// server answers it with what it has, and the connection goes on.
func TestTCPSecondSYN(t *testing.T) {
	for _, isn := range []uint32{1_000_000, 4_000_000_000, 98} {
		w, logger, _ := newFullWorker(t, workerConfig{})
		opening := sshOpening(nil, 99)
		send(t, w, 40000, opening[:2]...)
		send(t, w, 40000, segment{seq: isn, syn: true}, segment{rev: true, seq: 1000, ackTo: 100})
		send(t, w, 40000, opening[2:]...)
		if got := matchedRules(logger); got != "ssh" {
			t.Errorf("after a SYN with number %d: matched %q", isn, got)
		}
	}
	// A server that has no such connection opens one
	w, logger, _ := newFullWorker(t, workerConfig{})
	send(t, w, 40000, segment{seq: 7, syn: true}, segment{seq: 8, data: "x"})
	send(t, w, 40000, sshOpening(nil, 5_000_000)...)
	if got := matchedRules(logger); got != "ssh" {
		t.Errorf("the second connection between the same ports: matched %q", got)
	}
	// The SYN of the second may carry its first data
	w, logger, _ = newFullWorker(t, workerConfig{})
	n := uint32(len(clientLine))
	send(t, w, 40000, segment{seq: 7, syn: true}, segment{seq: 8, data: "x"},
		segment{seq: 500, syn: true, data: clientLine},
		segment{rev: true, seq: 999, syn: true, ack: true, ackTo: 501 + n},
		segment{rev: true, seq: 1000, ackTo: 501 + n, data: serverLine})
	if got := matchedRules(logger); got != "ssh" {
		t.Errorf("a second connection with data in its SYN: matched %q", got)
	}
}

// Segments that never reach the server make the inspection wait and then go on
// behind them, past what follows. An honest loss looks alike but for the server,
// which asks for what is missing with every segment that arrives behind it.
func TestTCPDecoys(t *testing.T) {
	before := clientLine + strings.Repeat("b", 1000)
	for _, tt := range []struct {
		name  string
		place int // of the hole
		asks  bool
		want  string
	}{
		{"at the beginning", 0, false, "gap"},
		{"after one byte", 1, false, "gap"},
		{"far on", 1000, false, "ssh,gap"},
		{"far on, lost on the way", 1000, true, "ssh"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w, logger, _ := newFullWorker(t, workerConfig{})
			at, server := uint32(100+tt.place), uint32(1000+len(serverLine))
			send(t, w, 40000, sshOpening(nil, 99)[:3]...)
			send(t, w, 40000, segment{seq: 100, ackTo: server, data: before[:tt.place]},
				segment{rev: true, seq: server, ackTo: at})
			for i := range uint32(defaultTCPMaxBufferedPagesPerConnection + 5) {
				send(t, w, 40000, segment{seq: at + 50 + i, ackTo: server, data: "x"})
				if tt.asks {
					send(t, w, 40000, segment{rev: true, seq: server, ackTo: at})
				}
			}
			send(t, w, 40000, segment{seq: at, ackTo: server, data: strings.Repeat("r", 50)})
			if got := matchedRules(logger); got != tt.want {
				t.Fatalf("matched %q, want %q", got, tt.want)
			}
		})
	}
}

// One device that leaves holes in all its connections does not take the room in
// which another's segments are put in order.
func TestTCPHolesOfOneDevice(t *testing.T) {
	w, logger, _ := newFullWorker(t, workerConfig{})
	hostile, other := net.IP{192, 0, 2, 66}, net.IP{192, 0, 2, 77}
	for c := range 100 {
		send(t, w, 10_000+c, segment{client: hostile, seq: 99, syn: true})
		for i := range uint32(defaultTCPMaxBufferedPagesPerConnection) {
			send(t, w, 10_000+c, segment{client: hostile, seq: 200 + 2*i, data: "a"})
		}
		if pages := w.tcpStreamManager.pages; pages > defaultTCPMaxBufferedPagesTotal {
			t.Fatalf("%d pages wait", pages)
		}
	}
	o := sshOpening(other, 99)
	early, late := o[3], o[3]
	early.data, late.data = clientLine[:5], clientLine[5:]
	late.seq += 5
	send(t, w, 40000, o[0], o[1], o[2], late, early)
	if got := matchedRules(logger); got != "ssh" {
		t.Fatalf("matched %q", got)
	}
	// The connection that lost what waited says so when it goes on
	send(t, w, 10_000, segment{client: hostile, seq: 100, data: "a"})
	if got := matchedRules(logger); got != "ssh,gap" {
		t.Fatalf("matched %q", got)
	}
}

// Who opened a connection does not depend on whose packet is seen first.
func TestFirstPacketFromServer(t *testing.T) {
	for _, reply := range []bool{false, true} {
		w, logger, _ := newFullWorker(t, workerConfig{})
		w.handle(segment{rev: true, seq: 1000, data: serverLine}.packet(t, 40000), reply)
		w.handle(udpPacket(t, testClientIP, 40000, true, "x"), reply)
		opener, matched := testServerIP, "outside"
		if reply {
			opener, matched = testClientIP, ""
		}
		if got := matchedRules(logger); got != matched {
			t.Errorf("reply %t: the TCP stream matched %q", reply, got)
		}
		if n := len(w.udpStreamManager.streams.entries); n != 1 {
			t.Fatalf("%d UDP streams", n)
		}
		for _, e := range w.udpStreamManager.streams.entries {
			if info := e.value.Stream.info; !info.SrcIP.Equal(opener) || (info.SrcPort == 40000) != reply {
				t.Errorf("reply %t: a UDP stream from %v:%d", reply, info.SrcIP, info.SrcPort)
			}
		}
	}
}

// Connections that end without a verdict are let go.
func TestTCPEndedStreamsAreLetGo(t *testing.T) {
	for name, end := range map[string][]segment{
		"by both sides": {{seq: 101, ackTo: 1000, fin: true}, {rev: true, seq: 1000, ackTo: 102, fin: true}},
		"by a reset":    {{rev: true, seq: 1000, ackTo: 101, rst: true}},
	} {
		t.Run(name, func(t *testing.T) {
			w, logger, _ := newFullWorker(t, workerConfig{})
			for i := range tcpOverStreams + 1000 {
				send(t, w, 10_000+i, segment{seq: 99, syn: true},
					segment{rev: true, seq: 999, syn: true, ack: true, ackTo: 100}, segment{seq: 100, ackTo: 1000, data: "x"})
				send(t, w, 10_000+i, end...)
			}
			if n := len(w.tcpStreamManager.streams.entries); n > tcpOverStreams {
				t.Errorf("%d connections are kept that have ended", n)
			}
			if n := w.tcpStreamManager.missed.pushed.Load(); n != 0 {
				t.Errorf("%d count as pushed out", n)
			}
			if got := matchedRules(logger); got != "" {
				t.Fatalf("matched %q", got)
			}
			// A device that slept speaks to a server that has long gone, or that answers with what it had
			for _, port := range []int{10_000, 10_002} {
				send(t, w, port, segment{seq: 101, ackTo: 1000, data: "y"}, segment{seq: 101, ackTo: 1000, data: "y"},
					segment{rev: true, seq: 1000, ackTo: 101})
			}
			send(t, w, 10_002, segment{rev: true, seq: 1000, ackTo: 102, rst: true})
			if got := matchedRules(logger); got != "" {
				t.Errorf("speaking to nobody after the end: matched %q", got)
			}
			// The first one was not over after all
			send(t, w, 10_000, segment{rev: true, seq: 1000, ackTo: 102})
			if got := matchedRules(logger); got != "gap" {
				t.Errorf("going on after the end: matched %q", got)
			}
			// Another connection between the ports of the second is nothing special
			*logger = recordLogger{}
			send(t, w, 10_001, sshOpening(nil, 7000)...)
			if got := matchedRules(logger); got != "ssh" {
				t.Errorf("another connection between the same ports: matched %q", got)
			}
		})
	}
}

// A device that opens more connections than the table holds pushes out its own,
// and is named.
func TestFullTablePushesOutTheDeviceThatFillsIt(t *testing.T) {
	hostile, other := net.IP{192, 0, 2, 66}, net.IP{192, 0, 2, 77}
	w, logger, now := newFullWorker(t, workerConfig{TCPMaxStreams: 100, UDPMaxStreams: 100})
	missed := w.tcpStreamManager.missed
	o := sshOpening(other, 99)
	send(t, w, 40000, o[:3]...)
	flood := func(from, to int) {
		for i := from; i < to; i++ {
			send(t, w, i, segment{client: hostile, seq: 99, syn: true}, segment{client: hostile, seq: 100, data: "x"})
			w.handle(udpPacket(t, hostile, i, false, "x"), false)
		}
	}
	flood(10_000, 11_000)
	tcp, udp := len(w.tcpStreamManager.streams.entries), len(w.udpStreamManager.streams.entries)
	if tcp != 100 || udp != 100 {
		t.Errorf("%d TCP and %d UDP streams are kept", tcp, udp)
	}
	if n, from := missed.pushed.Load(), missed.from.Load(); n != 901+900 || from != hostile.String() {
		t.Errorf("%d streams were pushed out, the last of %v", n, from)
	}
	send(t, w, 40000, o[3])
	if got := matchedRules(logger); got != "ssh" {
		t.Errorf("the other device's connection: matched %q", got)
	}
	// What was left behind long ago gives way without a word
	*now = now.Add(tcpSilent + time.Minute)
	before := missed.pushed.Load()
	flood(12_000, 12_050)
	if n := missed.pushed.Load() - before; n != 0 {
		t.Errorf("%d silent streams count as pushed out", n)
	}
}

// Streams that many devices left behind do not take the room from the one that
// is busy.
func TestStreamsLeftBehindGoFirst(t *testing.T) {
	w, _, now := newFullWorker(t, workerConfig{TCPMaxStreams: 100, UDPMaxStreams: 100})
	open := func(client net.IP, n int) {
		for i := range n {
			send(t, w, 10_000+i, segment{client: client, seq: 99, syn: true}, segment{client: client, seq: 100, data: "x"})
			w.handle(udpPacket(t, client, 10_000+i, false, "x"), false)
		}
	}
	for i := range 3 {
		open(net.IP{192, 0, 2, byte(10 + i)}, 30)
	}
	*now = now.Add(tcpSilent + time.Minute)
	open(net.IP{192, 0, 2, 20}, 100)
	if n := w.tcpStreamManager.missed.pushed.Load(); n != 0 {
		t.Errorf("%d streams of the busy device gave way", n)
	}
}

// The table's lists, map and heap stay in line with one another.
func TestStreamTable(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	const most, over = 40, 5
	out := 0
	left := func(v int) bool { return v%7 == 0 } // some streams are left behind
	longest := 1                                 // the stream that is silent for longest
	table := newStreamTable(most, over, left, func(e *tableEntry[int]) {
		if out++; e.stage != stageOver && !left(e.value) && left(longest) {
			t.Fatal("a stream gave way before the one that was left behind")
		}
	})
	added, removed := 0, 0
	for step := range 50_000 {
		ip := net.IP{192, 0, 2, byte(r.IntN(6))}
		p := segment{client: ip, syn: true}.packet(t, 1000+r.IntN(30))
		flow := p.NetworkLayer().NetworkFlow()
		key := newStreamKey(flow, p.TransportLayer().TransportFlow())
		switch e := table.get(key); {
		case e == nil:
			if last := table.last.Back(); last != nil {
				longest = last.Value.(*tableEntry[int]).value
			}
			table.add(key, flow.Src(), streamStage(r.IntN(2)), step)
			added++
		case r.IntN(4) == 0:
			table.remove(e)
			removed++
		default:
			table.move(e, streamStage(r.IntN(int(streamStages))))
		}
		listed := 0
		for i, c := range table.most {
			if c.at != i || table.clients[c.addr] != c || c.count() == 0 || c.count() > table.most[0].count() {
				t.Fatalf("step %d: client %v at %d with %d streams", step, c.addr, i, c.count())
			}
			listed += c.count()
		}
		if listed > most || table.over.Len() > over || listed+table.over.Len() != len(table.entries) ||
			listed != table.last.Len() || len(table.clients) != len(table.most) || added-removed-out != len(table.entries) {
			t.Fatalf("step %d: %d streams, %d over, %d entries", step, listed, table.over.Len(), len(table.entries))
		}
	}
	if out == 0 {
		t.Fatal("nothing gave way")
	}
}

func BenchmarkNewStreamInFullTable(b *testing.B) {
	for _, clients := range []int{1, 4000} {
		b.Run(fmt.Sprintf("%d addresses", clients), func(b *testing.B) {
			table := newStreamTable(4096, 256, func(int) bool { return false }, func(*tableEntry[int]) {})
			keys := make([]streamKey, 60_000)
			for i := range keys {
				p := segment{client: net.IP{10, 1, byte(i % clients >> 8), byte(i % clients)}, syn: true}.packet(b, 1000+i)
				keys[i] = newStreamKey(p.NetworkLayer().NetworkFlow(), p.TransportLayer().TransportFlow())
			}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				k := keys[i%len(keys)]
				if table.get(k) == nil {
					table.add(k, k.ipA, stageJudged, i)
				}
				i++
			}
		})
	}
}
