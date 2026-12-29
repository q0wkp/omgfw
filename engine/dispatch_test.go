package engine

import (
	"encoding/binary"
	"testing"

	"github.com/google/gopacket/layers"

	"github.com/q0wkp/omgfw/io"
)

type fakePacket struct {
	reply bool
	data  []byte
}

func (p fakePacket) StreamID() uint32 { return 7 }
func (p fakePacket) Reply() bool      { return p.reply }
func (p fakePacket) Data() []byte     { return p.data }

var _ io.Packet = fakePacket{}

// The direction that the packet IO knows reaches the worker.
func TestDispatchReply(t *testing.T) {
	w := &worker{packetChan: make(chan *workerPacket, 1)}
	e := &engine{workers: []*worker{w}}
	data := tcpClientPacket(t, 1000, true, nil).Data()
	for _, reply := range []bool{false, true} {
		e.dispatch(fakePacket{reply, data})
		if got := <-w.packetChan; got.Reply != reply {
			t.Errorf("reply is %t, want %t", got.Reply, reply)
		}
	}
}

// Whatever options an IPv4 header holds, the transport layer is found.
func TestDecodePacketOptions(t *testing.T) {
	data := tcpClientPacket(t, 1000, false, []byte("payload")).Data()
	for _, options := range [][]byte{nil, {1, 1, 1, 0}, {0x94, 4, 0, 0}, {30, 2, 1, 0}, {30, 2, 30, 2}, {30, 9, 0, 0}} {
		b := append(append(append([]byte{}, data[:20]...), options...), data[20:]...)
		b[0] += byte(len(options) / 4)
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
		before := string(b)
		tcp, _ := decodePacket(b, layers.LayerTypeIPv4).TransportLayer().(*layers.TCP)
		if tcp == nil || string(tcp.Payload) != "payload" || string(b) != before {
			t.Errorf("options %x: %v", options, tcp)
		}
	}
	// A header that says it is longer than the packet
	b := append([]byte{}, data[:30]...)
	b[0] = 0x4f
	if decodePacket(b, layers.LayerTypeIPv4).TransportLayer() != nil {
		t.Error("a transport layer was found in a header without an end")
	}
}
