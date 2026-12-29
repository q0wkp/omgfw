package engine

import (
	"bytes"
	"math/rand/v2"
	"testing"

	"github.com/google/gopacket/layers"
)

// Segments of a text in any order, cut anywhere, overlapping and sent several
// times, come out as the text.
func TestTCPHalfAnyOrder(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for round := range 2000 {
		text := make([]byte, 1+r.IntN(600))
		for i := range text {
			text[i] = byte(r.Uint32())
		}
		isn := r.Uint32()
		var got []byte
		starts, events := 0, 0
		reader := tcpReader{
			deliver: func(start, end bool, skip int, data []byte) bool {
				if skip != 0 || end {
					t.Fatalf("round %d: skip %d, end %t", round, skip, end)
				}
				if start {
					starts++
				}
				got = append(got, data...)
				return true
			},
			note: func(tcpEvents) bool { events++; return true },
		}
		var h tcpHalf
		h.add(&layers.TCP{Seq: isn, SYN: true}, 1000, reader)
		send := func(from, to int) {
			tcp := &layers.TCP{Seq: isn + 1 + uint32(from)}
			tcp.Payload = bytes.Clone(text[from:to])
			h.add(tcp, 1000, reader)
			clear(tcp.Payload) // the packet's memory is used again
		}
		for range r.IntN(12) {
			from := r.IntN(len(text))
			send(from, from+1+r.IntN(len(text)-from))
		}
		for _, i := range r.Perm(len(text)/50 + 1) {
			if from := i * 50; from < len(text) {
				send(from, min(from+50, len(text)))
			}
		}
		if !bytes.Equal(got, text) {
			t.Fatalf("round %d: %d bytes came out of %d", round, len(got), len(text))
		}
		if starts != 1 || events != 0 {
			t.Fatalf("round %d: %d starts, %d events", round, starts, events)
		}
		if h.queued != 0 || len(h.queue) != 0 {
			t.Fatalf("round %d: %d pages and %d segments are left waiting", round, h.queued, len(h.queue))
		}
	}
}

// A keep-alive with a byte in it and padding that was taken for data are no
// other contents, and leave the stream as it is.
func TestTCPHalfNoData(t *testing.T) {
	var h tcpHalf
	var got []byte
	reader := tcpReader{
		deliver: func(start, end bool, skip int, data []byte) bool { got = append(got, data...); return true },
		note:    func(ev tcpEvents) bool { t.Errorf("reported %+v", ev); return true },
	}
	send := func(seq uint32, push bool, data string) {
		tcp := &layers.TCP{Seq: seq, ACK: true, PSH: push}
		tcp.Payload = []byte(data)
		h.add(tcp, 64, reader)
	}
	h.add(&layers.TCP{SYN: true}, 64, reader)
	send(1, false, "\x00\x00\x00\x00\x00\x00") // padding of the ACK that opens the connection
	send(1, true, "hello")
	send(5, false, "\x00") // keep-alive
	send(5, false, "!")    // another
	send(6, false, "\x00\x00")
	send(6, true, "\x00\x00\x00\x00") // data: a length of zero, as BitTorrent sends
	send(10, true, "world")
	if want := "hello\x00\x00\x00\x00world"; string(got) != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// What waits stays within its limit, whatever is sent.
func TestTCPHalfLimit(t *testing.T) {
	const pages = 8
	var h tcpHalf
	delivered := 0
	reader := tcpReader{
		deliver: func(start, end bool, skip int, data []byte) bool { delivered += len(data); return true },
		note:    func(tcpEvents) bool { return true },
	}
	h.add(&layers.TCP{SYN: true}, pages, reader)
	for i := range 1000 {
		tcp := &layers.TCP{Seq: uint32(10 + 20*i)}
		tcp.Payload = make([]byte, 10)
		h.add(tcp, pages, reader)
		if h.queued > pages || len(h.queue) > pages {
			t.Fatalf("after %d segments: %d pages, %d segments wait", i+1, h.queued, len(h.queue))
		}
	}
	if want := (1000 - pages) * 10; delivered != want {
		t.Fatalf("%d bytes were handed on, want %d", delivered, want)
	}
}

func BenchmarkTCPSegmentInOrder(b *testing.B) {
	var h tcpHalf
	reader := tcpReader{
		deliver: func(start, end bool, skip int, data []byte) bool { return true },
		note:    func(tcpEvents) bool { return true },
	}
	h.add(&layers.TCP{SYN: true}, 64, reader)
	tcp := &layers.TCP{Seq: 1}
	tcp.Payload = make([]byte, 1448)
	b.ReportAllocs()
	for b.Loop() {
		h.add(tcp, 64, reader)
		tcp.Seq += 1448
	}
}
