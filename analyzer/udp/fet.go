package udp

import (
	"encoding/binary"
	"math"

	"github.com/q0wkp/omgfw/analyzer"
	"github.com/q0wkp/omgfw/analyzer/utils"
)

var _ analyzer.UDPAnalyzer = (*FETAnalyzer)(nil)

// FETAnalyzer finds UDP streams whose packets are encrypted from their first
// byte: Shadowsocks over UDP, AmneziaWG with header protection, udp2raw,
// Hysteria with its obfuscation, the calls of some messengers.
//
// Every ordinary protocol has a header, and some bits of it are the same in
// every packet of a direction: a version, a type, a session's number, the upper
// bytes of a counter. After 20 packets not one of 128 random bits has kept its
// value, so one bit that did is a header. The bytes past the header say
// nothing, since they are encrypted in most protocols.
type FETAnalyzer struct{}

const (
	// fetMinPackets is how many packets one direction needs for a verdict: of
	// 128 random bits, one stays constant that long in 4,100 streams.
	fetMinPackets = 20
	// fetMinReply is how many the other direction needs. So few can only
	// exclude what has several constant bytes: fetAllowed says how many bits
	// may be constant by chance.
	fetMinReply = 8
	// fetMaxPackets is when a stream without a verdict is given up.
	fetMaxPackets = 96
	// fetShortest is the smallest packet with a tag of 16 bytes and anything in
	// it. A stream with a smaller one is not made of sealed packets.
	fetShortest = 17
)

func (a *FETAnalyzer) Name() string {
	return "fet_udp"
}

func (a *FETAnalyzer) Limit() int {
	return 0
}

func (a *FETAnalyzer) NewUDP(info analyzer.UDPInfo, logger analyzer.Logger) analyzer.UDPStream {
	return &fetStream{}
}

type fetStream struct {
	heads   [2]utils.HeadBits // the client's and the server's packets
	packets int
	opening string // what the client's first packet pretended to be
}

func (s *fetStream) Feed(rev bool, data []byte) (u *analyzer.PropUpdate, done bool) {
	if len(data) == 0 {
		return nil, false
	}
	if len(data) < fetShortest {
		return nil, true
	}
	if s.packets == 0 && !rev {
		s.opening = openingOf(data)
	}
	s.packets++
	side, other := &s.heads[0], &s.heads[1]
	if rev {
		side, other = other, side
	}
	side.Add(data)
	if side.Len() == fetMinReply && side.Constant() > fetAllowed(fetMinReply) {
		return nil, true // most protocols have a byte or more that stays, and are done here
	}
	if side.Len() < fetMinPackets {
		return nil, s.packets >= fetMaxPackets
	}
	if side.Constant() > 0 {
		return nil, true
	}
	if other.Len() < fetMinReply {
		return nil, s.packets >= fetMaxPackets
	}
	if other.Constant() > fetAllowed(other.Len()) {
		return nil, true
	}
	m := analyzer.PropMap{"yes": true}
	if s.opening != "" {
		m["opening"] = s.opening
	}
	return &analyzer.PropUpdate{Type: analyzer.PropUpdateReplace, M: m}, true
}

func (s *fetStream) Close(limited bool) *analyzer.PropUpdate {
	return nil
}

// fetAllowed is how many of 128 random bits may be constant over n packets:
// what is expected and four standard deviations.
func fetAllowed(n int) int {
	expected := 128 * math.Pow(2, float64(1-n))
	return int(expected + 4*math.Sqrt(expected))
}

// openingOf names the protocol a stream's first packet belongs to, for those
// that tools put in front of an encrypted stream to pass for ordinary traffic.
// STUN is left out: calls begin with it and go on with packets of their own.
func openingOf(data []byte) string {
	switch {
	case isQUICInitial(data):
		return "quic"
	case isDNSQuery(data):
		return "dns"
	case isSIPRequest(data):
		return "sip"
	}
	return ""
}

func isQUICInitial(data []byte) bool {
	if len(data) < 1200 || data[0]&0xc0 != 0xc0 { // a client's Initial is padded to 1,200 bytes
		return false
	}
	v := binary.BigEndian.Uint32(data[1:5])
	return v == 1 || v == 0x6b3343cf || v>>8 == 0xff0000 || v>>16 == 0x5130 // 1, 2, the drafts, Google's
}

// isDNSQuery: one question, no answers, and a name made of labels.
func isDNSQuery(data []byte) bool {
	if len(data) < 17 || data[2]&0xf8 != 0 || binary.BigEndian.Uint16(data[4:]) != 1 ||
		binary.BigEndian.Uint32(data[6:]) != 0 {
		return false
	}
	for at := 12; at < len(data); {
		n := int(data[at])
		if n == 0 {
			return at > 12 && at+5 <= len(data)
		}
		if n > 63 || at+1+n >= len(data) {
			return false
		}
		at += 1 + n
	}
	return false
}

func isSIPRequest(data []byte) bool {
	for _, m := range []string{"INVITE sip:", "REGISTER sip:", "OPTIONS sip:"} {
		if len(data) > len(m) && string(data[:len(m)]) == m {
			return true
		}
	}
	return false
}
