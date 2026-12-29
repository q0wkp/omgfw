package io

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

var _ PacketIO = (*RecordingPacketIO)(nil)

const (
	// recordingUDPIdle and recordingTCPIdle are how long a connection is known without a packet, about as long as
	// the kernel's connection tracking keeps one.
	recordingUDPIdle = 2 * time.Minute
	recordingTCPIdle = 2 * time.Hour
	// recordingSweep is how often the connections that are over are cleared out, in the recording's time.
	recordingSweep = 10 * time.Minute
)

// RecordingPacketIO gives an engine the packets of recordings (pcap or pcapng) one after another, each once the
// verdict on the one before it is in. It changes nothing on the network. Register's callback gets io.EOF at the end.
type RecordingPacketIO struct {
	files   []string
	now     atomic.Int64
	verdict chan Verdict
	flows   map[recordedFlow]*recordedConn
	swept   time.Time
	Packets uint64 // read so far, for when the engine has ended
}

// recordedFlow names a connection by its ends, the smaller first.
type recordedFlow struct {
	a, b  netip.AddrPort
	proto uint8
}

type recordedConn struct {
	client netip.AddrPort
	seen   time.Time
	over   bool // the engine wants no more of it
}

func NewRecordingPacketIO(files []string) *RecordingPacketIO {
	return &RecordingPacketIO{files: files, verdict: make(chan Verdict, 1), flows: make(map[recordedFlow]*recordedConn)}
}

// Now is the time of the packet read last, for engine.Config.Now.
func (r *RecordingPacketIO) Now() time.Time {
	return time.Unix(0, r.now.Load())
}

type packetSource interface {
	gopacket.ZeroCopyPacketDataSource
	LinkType() layers.LinkType
}

func openRecording(f io.Reader) (packetSource, error) {
	b := bufio.NewReaderSize(f, 1<<20)
	magic, err := b.Peek(4)
	if err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(magic) == 0x0a0d0d0a {
		return pcapgo.NewNgReader(b, pcapgo.DefaultNgReaderOptions)
	}
	return pcapgo.NewReader(b)
}

func (r *RecordingPacketIO) Register(ctx context.Context, cb PacketCallback) error {
	go func() {
		for _, name := range r.files {
			if err := r.read(ctx, name, cb); err != nil {
				if ctx.Err() == nil {
					cb(nil, fmt.Errorf("%s: %w", name, err))
				}
				return
			}
		}
		cb(nil, io.EOF)
	}()
	return nil
}

func (r *RecordingPacketIO) read(ctx context.Context, name string, cb PacketCallback) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	source, err := openRecording(f)
	if err != nil {
		return err
	}
	for {
		data, info, err := source.ZeroCopyReadPacketData()
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil // a recording that was cut off ends in the middle of a packet
		}
		if err != nil {
			return err
		}
		ip := withoutLink(data, source.LinkType())
		if len(ip) == 0 {
			continue
		}
		r.now.Store(info.Timestamp.UnixNano())
		conn, reply := r.track(ip, info.Timestamp)
		if conn != nil && conn.over {
			continue
		}
		r.Packets++
		// The engine keeps parts of a packet beyond its verdict, while the reader uses its buffer again
		if !cb(&recordedPacket{data: append([]byte(nil), ip...), reply: reply}, nil) {
			return nil
		}
		select {
		case v := <-r.verdict:
			if conn != nil && (v == VerdictAcceptStream || v == VerdictDropStream) {
				conn.over = true
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// withoutLink returns the IP packet of a frame, nil when it holds none.
func withoutLink(b []byte, link layers.LinkType) []byte {
	var kind uint16
	switch link {
	case layers.LinkTypeEthernet:
		if len(b) < 14 {
			return nil
		}
		kind, b = binary.BigEndian.Uint16(b[12:]), b[14:]
	case layers.LinkTypeLinuxSLL:
		if len(b) < 16 {
			return nil
		}
		kind, b = binary.BigEndian.Uint16(b[14:]), b[16:]
	case layers.LinkTypeRaw, layers.LinkTypeIPv4, layers.LinkTypeIPv6, 12, 14:
		if len(b) == 0 || b[0]>>4 != 4 && b[0]>>4 != 6 {
			return nil
		}
		return b
	default:
		return nil
	}
	for kind == 0x8100 || kind == 0x88a8 {
		if len(b) < 4 {
			return nil
		}
		kind, b = binary.BigEndian.Uint16(b[2:]), b[4:]
	}
	if len(b) == 0 || kind != 0x0800 && kind != 0x86dd {
		return nil
	}
	return b
}

// track finds the connection of a packet and tells whether its sender is the side that did not begin it. It returns
// none for what is neither TCP nor UDP, a later fragment included.
func (r *RecordingPacketIO) track(ip []byte, now time.Time) (conn *recordedConn, reply bool) {
	var from, to netip.Addr
	var proto uint8
	var rest []byte
	switch {
	case ip[0]>>4 == 4 && len(ip) >= 20:
		n := int(ip[0]&0x0f) * 4
		if n < 20 || len(ip) < n || binary.BigEndian.Uint16(ip[6:])&0x1fff != 0 {
			return nil, false
		}
		from, to = netip.AddrFrom4([4]byte(ip[12:16])), netip.AddrFrom4([4]byte(ip[16:20]))
		proto, rest = ip[9], ip[n:]
	case ip[0]>>4 == 6 && len(ip) >= 40:
		from, to = netip.AddrFrom16([16]byte(ip[8:24])), netip.AddrFrom16([16]byte(ip[24:40]))
		proto, rest = ip[6], ip[40:]
	default:
		return nil, false
	}
	if proto != 6 && proto != 17 || len(rest) < 8 {
		return nil, false
	}
	src := netip.AddrPortFrom(from, binary.BigEndian.Uint16(rest))
	dst := netip.AddrPortFrom(to, binary.BigEndian.Uint16(rest[2:]))
	key := recordedFlow{a: src, b: dst, proto: proto}
	if dst.Compare(src) < 0 {
		key.a, key.b = dst, src
	}
	idle := recordingUDPIdle
	opens, answers := false, false
	if proto == 6 {
		idle = recordingTCPIdle
		if len(rest) >= 14 {
			opens, answers = rest[13]&0x12 == 0x02, rest[13]&0x12 == 0x12
		}
	}
	conn = r.flows[key]
	if conn == nil || now.Sub(conn.seen) > idle || opens {
		conn = &recordedConn{client: src}
		if answers {
			conn.client = dst
		}
		r.flows[key] = conn
	}
	conn.seen = now
	if now.Sub(r.swept) > recordingSweep {
		r.swept = now
		for k, c := range r.flows {
			if k.proto == 17 && now.Sub(c.seen) > recordingUDPIdle || now.Sub(c.seen) > recordingTCPIdle {
				delete(r.flows, k)
			}
		}
	}
	return conn, conn.client != src
}

func (r *RecordingPacketIO) SetVerdict(p Packet, v Verdict, newPacket []byte) error {
	r.verdict <- v
	return nil
}

func (r *RecordingPacketIO) ProtectedDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return nil, errors.New("a recording reaches no network")
}

func (r *RecordingPacketIO) Close() error { return nil }

type recordedPacket struct {
	data  []byte
	reply bool
}

func (p *recordedPacket) StreamID() uint32 { return 0 }
func (p *recordedPacket) Reply() bool      { return p.reply }
func (p *recordedPacket) Data() []byte     { return p.data }
