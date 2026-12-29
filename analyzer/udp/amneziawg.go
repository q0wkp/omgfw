package udp

import (
	"bytes"
	"encoding/binary"

	"github.com/q0wkp/omgfw/analyzer"
)

var _ analyzer.UDPAnalyzer = (*AmneziaWGAnalyzer)(nil)

// AmneziaWGAnalyzer finds WireGuard whose packets were changed so that they do
// not look like it: AmneziaWG 1.0, 1.5 and 2.0, and clients that write into the
// reserved bytes. These replace the message type by other numbers, put random
// bytes in front of each message, and send junk or imitated packets before the
// handshake. They do not touch what is behind the type, so the two ends still
// name each other's index in clear:
//
//	initiation  S1 random bytes, type, sender's index A, ... (148 bytes and S1)
//	response    S2 random bytes, type, sender's index B, receiver's index A, ... (92 and S2)
//	transport   S4 random bytes, type, receiver's index B, counter (8 bytes), ...
//
// S1 and S2 follow from the two sizes, so the index of an initiation is looked
// for at one place in each packet that could be its response. Random packets
// agree there once in 4 billion times. The transport packet that carries the
// other index, with a small counter after it, confirms it.
//
// AmneziaWG 3 with header protection encrypts these fields. FETAnalyzer finds it.
type AmneziaWGAnalyzer struct{}

const (
	awgMinData = 32 // of a transport packet: header and tag
	// awgCandidates is how many packets of each side are kept as a possible
	// initiation. The real one is the last before the response, but for what
	// was sent again meanwhile.
	awgCandidates = 8
	// awgMaxPackets is how many packets are looked at. The junk before a
	// handshake is at most 128 packets, 4 to 12 as its authors advise.
	awgMaxPackets = 160
	// awgMaxCounter is the most a transport packet's counter may be to confirm
	// a handshake just made.
	awgMaxCounter = 4096
	// awgMaxConfirm is how many packets after the handshake are searched.
	awgMaxConfirm = 32
)

func (a *AmneziaWGAnalyzer) Name() string {
	return "amneziawg"
}

func (a *AmneziaWGAnalyzer) Limit() int {
	return 0
}

func (a *AmneziaWGAnalyzer) NewUDP(info analyzer.UDPInfo, logger analyzer.Logger) analyzer.UDPStream {
	return &awgStream{}
}

type awgStream struct {
	index   [2][awgCandidates]uint32 // possible senders' indexes of each side's initiation
	pad     [2][awgCandidates]int    // and the S1 each belongs to
	next    [2]int
	packets int

	matched   bool
	initiator int       // the side that sent the initiation
	indexes   [2]uint32 // the index each side goes by, by side
	junk      int       // packets before the initiation, at least
	searched  int
}

func (s *awgStream) Feed(rev bool, data []byte) (u *analyzer.PropUpdate, done bool) {
	side, other := 0, 1
	if rev {
		side, other = 1, 0
	}
	if s.matched {
		return s.confirm(other, data)
	}
	s.packets++
	if len(data) >= wireguardSizeHandshakeResponse {
		s2 := len(data) - wireguardSizeHandshakeResponse
		receiver := binary.LittleEndian.Uint32(data[s2+8:])
		for i, index := range s.index[other] {
			if index == 0 || index != receiver {
				continue
			}
			if s2 == 0 && s.pad[other][i] == 0 && binary.LittleEndian.Uint32(data) == wireguardTypeHandshakeResponse {
				return nil, true // WireGuard as it is, for the WireGuard analyzer
			}
			s.matched = true
			s.initiator = other
			s.indexes[other] = index
			s.indexes[side] = binary.LittleEndian.Uint32(data[s2+4:])
			return &analyzer.PropUpdate{
				Type: analyzer.PropUpdateReplace,
				M: analyzer.PropMap{
					"handshake": true,
					"s1":        s.pad[other][i],
					"s2":        s2,
					"before":    s.packets - 2,
				},
			}, false
		}
	}
	if len(data) >= wireguardSizeHandshakeInitiation {
		s1 := len(data) - wireguardSizeHandshakeInitiation
		if index := binary.LittleEndian.Uint32(data[s1+4:]); mixedBytes(index) {
			at := s.next[side] % awgCandidates
			s.index[side][at], s.pad[side][at] = index, s1
			s.next[side]++
		}
	}
	return nil, s.packets >= awgMaxPackets
}

// confirm looks for the index the receiver goes by in a packet sent to it,
// followed by a counter that has only begun.
func (s *awgStream) confirm(receiver int, data []byte) (u *analyzer.PropUpdate, done bool) {
	s.searched++
	var want [4]byte
	binary.LittleEndian.PutUint32(want[:], s.indexes[receiver])
	for from := 4; len(data) >= from+awgMinData-4; {
		i := bytes.Index(data[from:len(data)-awgMinData+8], want[:])
		if i < 0 {
			break
		}
		at := from + i
		if binary.LittleEndian.Uint64(data[at+4:]) <= awgMaxCounter {
			return &analyzer.PropUpdate{
				Type: analyzer.PropUpdateMerge,
				M:    analyzer.PropMap{"confirmed": true, "s4": at - 4},
			}, true
		}
		from = at + 1
	}
	return nil, s.searched >= awgMaxConfirm
}

func (s *awgStream) Close(limited bool) *analyzer.PropUpdate {
	return nil
}

// mixedBytes excludes the numbers that ordinary protocols have in many places
// (0, 1, a small counter): an index is random, and has at least three bytes that
// are neither 0 nor 255 in 99.8% of all cases.
func mixedBytes(v uint32) bool {
	n := 0
	for ; v != 0; v >>= 8 {
		if b := byte(v); b != 0 && b != 0xff {
			n++
		}
	}
	return n >= 3
}
