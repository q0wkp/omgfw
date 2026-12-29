package udp

import (
	"bytes"
	"encoding/binary"

	"github.com/q0wkp/omgfw/analyzer"
)

var (
	_ analyzer.UDPAnalyzer = (*OpenVPNAnalyzer)(nil)
	_ analyzer.TCPAnalyzer = (*OpenVPNAnalyzer)(nil)
)

var (
	_ analyzer.UDPStream = (*openvpnUDPStream)(nil)
	_ analyzer.TCPStream = (*openvpnTCPStream)(nil)
)

// Ref paper:
// https://www.usenix.org/system/files/sec22fall_xue-diwen.pdf

// OpenVPN Opcodes definitions from:
// https://github.com/OpenVPN/openvpn/blob/master/src/openvpn/ssl_pkt.h
const (
	OpenVPNControlHardResetClientV1 = 1
	OpenVPNControlHardResetServerV1 = 2
	OpenVPNControlSoftResetV1       = 3
	OpenVPNControlV1                = 4
	OpenVPNAckV1                    = 5
	OpenVPNDataV1                   = 6
	OpenVPNControlHardResetClientV2 = 7
	OpenVPNControlHardResetServerV2 = 8
	OpenVPNDataV2                   = 9
	OpenVPNControlHardResetClientV3 = 10
	OpenVPNControlWkcV1             = 11
)

const (
	OpenVPNMinPktLen          = 6
	OpenVPNTCPPktDefaultLimit = 256
	OpenVPNUDPPktDefaultLimit = 256

	// openvpnHeadLen is how much of a packet is looked at: the longest head is
	// that of a server's reset under --tls-auth with SHA-512.
	openvpnHeadLen = 98
	// openvpnResetGrowth is how much longer the server's reset is than the
	// client's: it acknowledges one packet (4 bytes) and names the client's
	// session (8 bytes).
	openvpnResetGrowth = 12
	// openvpnXorConfirm is how many packets after the two resets must have a
	// valid first byte once the mask is taken off. A random byte is one in 6 of
	// 256 cases, so ten in a row are none.
	openvpnXorConfirm = 10
	// openvpnDataRun is how many data packets in one direction, each numbered
	// after the one before, show a tunnel whose handshake was not seen.
	openvpnDataRun = 12
	// openvpnDataGap is by how much two packets' numbers may differ, for what
	// was lost or came out of order.
	openvpnDataGap = 64
	// The packet number of a wrapped control channel's first packet is 1. A
	// client that can send its wrapped key again says so in the upper bytes.
	openvpnFirstID, openvpnIDMask = 1, 0x00ffff
)

// How the control channel is wrapped, as the option that does it is named.
const (
	openvpnPlain   = "none"
	openvpnAuth    = "tls-auth"
	openvpnCrypt   = "tls-crypt"
	openvpnCryptV2 = "tls-crypt-v2"
	openvpnXor     = "xor" // a patched OpenVPN that masks its packets ("scramble")
)

// openvpnHMACs are the sizes --tls-auth can have: MD5, SHA-1, SHA-224, SHA-256,
// SHA-384, SHA-512.
var openvpnHMACs = [...]int{16, 20, 28, 32, 48, 64}

// OpenVPNAnalyzer recognises OpenVPN over UDP and TCP on any port.
//
// The two packets that open a session are enough. In clear or under
// --tls-auth the server's reset holds the client's random session number (8
// bytes), and under --tls-crypt the number and time of each packet stay in
// clear. "handshake" then says how the control channel is wrapped. The XOR patch
// masks the first byte of every packet with the same value, which leaves the
// differences between the packet types: its two resets are told by them and by
// their sizes, and the packets that follow have to agree.
//
// A stream that began before it was watched is told by its data packets:
// "data".
type OpenVPNAnalyzer struct{}

func (a *OpenVPNAnalyzer) Name() string {
	return "openvpn"
}

func (a *OpenVPNAnalyzer) Limit() int {
	return 0
}

func (a *OpenVPNAnalyzer) NewUDP(info analyzer.UDPInfo, logger analyzer.Logger) analyzer.UDPStream {
	return &openvpnUDPStream{}
}

func (a *OpenVPNAnalyzer) NewTCP(info analyzer.TCPInfo, logger analyzer.Logger) analyzer.TCPStream {
	return &openvpnTCPStream{}
}

// openvpnState follows the packets of one stream, whatever carries them.
type openvpnState struct {
	packets int
	mode    string  // the wrapping the client's reset fits, "" for none
	mask    byte    // what the first bytes are masked with
	size    int     // of the client's reset
	session [8]byte // the client's
	agreed  bool    // the server's reset fits too
	rx, tx  int     // packets after the resets

	data [2]openvpnRun
}

// openvpnRun follows the data packets of one direction.
type openvpnRun struct {
	n    int
	head uint32 // opcode, key and peer number
	last uint32 // the packet number
}

// packet takes the first bytes of a packet and its whole size.
func (s *openvpnState) packet(rev bool, head []byte, size int) (u *analyzer.PropUpdate, done bool) {
	s.packets++
	if s.packets == 1 {
		if !rev {
			s.clientReset(head, size)
		}
		s.dataPacket(rev, head)
		return nil, s.mode == "" && s.data[0].n+s.data[1].n == 0
	}
	if s.mode == "" {
		return s.dataPacket(rev, head)
	}
	first := head[0] ^ s.mask
	opcode, key := first>>3, first&7
	if !s.agreed {
		if !rev {
			// The client's reset sent again, or its next packet
			return nil, s.packets > OpenVPNUDPPktDefaultLimit
		}
		if key != 0 || !s.serverReset(opcode, head, size) {
			return nil, true
		}
		s.agreed = true
		if s.mask == 0 {
			return openvpnFound(s.mode), true
		}
		return nil, false
	}
	// A masked stream: the packet types have to go on making sense
	switch opcode {
	case OpenVPNControlV1, OpenVPNAckV1, OpenVPNDataV1, OpenVPNDataV2,
		OpenVPNControlHardResetClientV2, OpenVPNControlHardResetServerV2:
	default:
		return nil, true
	}
	if key != 0 {
		return nil, true
	}
	if rev {
		s.rx++
	} else {
		s.tx++
	}
	if s.rx+s.tx >= openvpnXorConfirm && s.rx > 0 && s.tx > 0 {
		return openvpnFound(openvpnXor), true
	}
	return nil, s.packets > OpenVPNUDPPktDefaultLimit
}

func openvpnFound(mode string) *analyzer.PropUpdate {
	return &analyzer.PropUpdate{
		Type: analyzer.PropUpdateReplace,
		M:    analyzer.PropMap{"handshake": mode},
	}
}

// clientReset sets the mode a client's first packet fits.
func (s *openvpnState) clientReset(p []byte, size int) {
	s.size = size
	switch p[0] {
	case OpenVPNControlHardResetClientV2 << 3:
		copy(s.session[:], p[1:])
		if size == 14 && allZero(p[9:14]) {
			s.mode = openvpnPlain
			return
		}
		for _, h := range openvpnHMACs {
			// HMAC, packet number, time, no acknowledgement, message 0
			if at := 9 + h; size == at+13 && openvpnFirst(p[at:]) && allZero(p[at+8:at+13]) {
				s.mode = openvpnAuth
				return
			}
		}
		if size == 54 && openvpnFirst(p[9:]) {
			s.mode = openvpnCrypt
		}
	case OpenVPNControlHardResetClientV3 << 3:
		// The client's key follows, wrapped, its size in the last two bytes
		if size > 54+2 && openvpnFirst(p[9:]) {
			s.mode = openvpnCryptV2
		}
	default:
		if size == 14 {
			s.mode = openvpnPlain
		}
		for _, h := range openvpnHMACs {
			if size == 9+h+13 {
				s.mode = openvpnAuth
			}
		}
		s.mask = p[0] ^ OpenVPNControlHardResetClientV2<<3
	}
}

// serverReset tells whether a server's first packet answers the client's.
func (s *openvpnState) serverReset(opcode byte, p []byte, size int) bool {
	if opcode != OpenVPNControlHardResetServerV2 {
		return false
	}
	if s.mask != 0 {
		return size == s.size+openvpnResetGrowth
	}
	if s.mode == openvpnCrypt || s.mode == openvpnCryptV2 {
		return size >= 54+openvpnResetGrowth && openvpnFirst(p[9:])
	}
	// Behind the server's own session, and the HMAC if there is one, it names
	// the client's. Where exactly does not matter: eight random bytes do not
	// come back by chance.
	return len(p) > 9 && !allZero(s.session[:]) && bytes.Contains(p[9:], s.session[:])
}

// openvpnFirst tells whether p begins with the number and time of a wrapped
// channel's first packet. The time is not compared with the clock: a device
// that has none yet starts at its firmware's date.
func openvpnFirst(p []byte) bool {
	return binary.BigEndian.Uint32(p)&openvpnIDMask == openvpnFirstID
}

// dataPacket follows a stream that did not begin with a reset.
func (s *openvpnState) dataPacket(rev bool, p []byte) (u *analyzer.PropUpdate, done bool) {
	r := &s.data[0]
	if rev {
		r = &s.data[1]
	}
	if len(p) < 8 {
		return nil, true
	}
	head, id := binary.BigEndian.Uint32(p), binary.BigEndian.Uint32(p[4:])
	if head>>27 != OpenVPNDataV2 {
		return nil, true
	}
	if r.n > 0 {
		step := int32(id - r.last)
		if head != r.head || step == 0 || step > openvpnDataGap || step < -openvpnDataGap {
			return nil, true
		}
	}
	r.n++
	r.head, r.last = head, id
	if r.n >= openvpnDataRun {
		return &analyzer.PropUpdate{Type: analyzer.PropUpdateReplace, M: analyzer.PropMap{"data": true}}, true
	}
	return nil, false
}

func allZero(p []byte) bool {
	for _, b := range p {
		if b != 0 {
			return false
		}
	}
	return true
}

type openvpnUDPStream struct {
	state openvpnState
}

func (o *openvpnUDPStream) Feed(rev bool, data []byte) (u *analyzer.PropUpdate, d bool) {
	if len(data) == 0 {
		return nil, false
	}
	if len(data) < OpenVPNMinPktLen {
		return nil, true
	}
	return o.state.packet(rev, data[:min(len(data), openvpnHeadLen)], len(data))
}

func (o *openvpnUDPStream) Close(limited bool) *analyzer.PropUpdate {
	return nil
}

// openvpnTCPStream cuts a TCP stream into packets, each after its length in two
// bytes. It keeps a packet's head only.
type openvpnTCPStream struct {
	state openvpnState
	dirs  [2]openvpnRecord
}

type openvpnRecord struct {
	head []byte // the length and the head read so far
	skip int    // what is left of the packet's body
}

func (o *openvpnTCPStream) Feed(rev, start, end bool, skip int, data []byte) (u *analyzer.PropUpdate, d bool) {
	if skip != 0 {
		return nil, true
	}
	r := &o.dirs[0]
	if rev {
		r = &o.dirs[1]
	}
	for len(data) > 0 {
		if r.skip > 0 {
			n := min(r.skip, len(data))
			r.skip -= n
			data = data[n:]
			continue
		}
		want := 2
		if len(r.head) >= 2 {
			size := int(binary.BigEndian.Uint16(r.head))
			if size < OpenVPNMinPktLen {
				return nil, true
			}
			want += min(size, openvpnHeadLen)
		}
		n := min(want-len(r.head), len(data))
		r.head = append(r.head, data[:n]...)
		data = data[n:]
		if len(r.head) < want || want == 2 {
			continue
		}
		size := int(binary.BigEndian.Uint16(r.head))
		u, d = o.state.packet(rev, r.head[2:], size)
		r.skip = size - (want - 2)
		r.head = r.head[:0]
		if u != nil || d {
			return u, d
		}
	}
	return nil, o.state.packets > OpenVPNTCPPktDefaultLimit
}

func (o *openvpnTCPStream) Close(limited bool) *analyzer.PropUpdate {
	return nil
}
