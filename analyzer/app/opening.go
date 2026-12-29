package app

import (
	"encoding/hex"

	"github.com/q0wkp/omgfw/analyzer"
)

// firstShown is how many bytes of each side's first data the rules get.
const firstShown = 64

var (
	_ analyzer.TCPAnalyzer = (*OpeningAnalyzer)(nil)
	_ analyzer.UDPAnalyzer = (*OpeningAnalyzer)(nil)
)

// OpeningAnalyzer gives the rules the name "opening": what each side of a connection sent first, for a protocol that no
// other analyzer knows.
//
//	up.len, down.len  its length: a datagram's, or what came in one piece over TCP
//	up.hex, down.hex  its first 64 bytes in hexadecimal
type OpeningAnalyzer struct{}

func (a *OpeningAnalyzer) Name() string { return "opening" }

func (a *OpeningAnalyzer) Limit() int { return 0 }

func (a *OpeningAnalyzer) NewTCP(info analyzer.TCPInfo, logger analyzer.Logger) analyzer.TCPStream {
	return &openingTCP{}
}

func (a *OpeningAnalyzer) NewUDP(info analyzer.UDPInfo, logger analyzer.Logger) analyzer.UDPStream {
	return &openingUDP{}
}

type opening struct{ up, down bool }

func (s *opening) feed(rev bool, data []byte) (u *analyzer.PropUpdate, done bool) {
	side, seen := "up", &s.up
	if rev {
		side, seen = "down", &s.down
	}
	if len(data) == 0 || *seen {
		return nil, false
	}
	*seen = true
	return &analyzer.PropUpdate{Type: analyzer.PropUpdateMerge, M: analyzer.PropMap{side: analyzer.PropMap{
		"len": len(data), "hex": hex.EncodeToString(data[:min(len(data), firstShown)]),
	}}}, s.up && s.down
}

func (s *opening) Close(limited bool) *analyzer.PropUpdate { return nil }

type openingTCP struct{ opening }

func (s *openingTCP) Feed(rev, start, end bool, skip int, data []byte) (*analyzer.PropUpdate, bool) {
	if skip != 0 {
		return nil, true
	}
	return s.feed(rev, data)
}

type openingUDP struct{ opening }

func (s *openingUDP) Feed(rev bool, data []byte) (*analyzer.PropUpdate, bool) {
	return s.feed(rev, data)
}
