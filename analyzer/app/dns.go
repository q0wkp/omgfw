package app

import (
	"net/netip"
	"time"

	"github.com/q0wkp/omgfw/analyzer"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const (
	// minAnswerKept is how long an answer is remembered at least: programs go on using an address long after the
	// answer's own time is over.
	minAnswerKept = time.Hour
	maxAnswerKept = 24 * time.Hour
	// maxBadAnswers is how many datagrams to port 53 may be no DNS before the stream is left alone.
	maxBadAnswers = 4
	maxDNSRecords = 64
)

// dnsStream learns from the DNS answers of a stream what names addresses were looked up by.
type dnsStream struct {
	a   *Analyzer
	bad int
}

func (s *dnsStream) Feed(rev bool, data []byte) (u *analyzer.PropUpdate, done bool) {
	if !rev {
		return nil, false
	}
	// The counts are read first, so that a message made to take long is not decoded
	var m layers.DNS
	if len(data) < 12 || int(data[6])<<8|int(data[7]) > maxDNSRecords || int(data[8])<<8|int(data[9]) > maxDNSRecords ||
		int(data[10])<<8|int(data[11]) > maxDNSRecords || m.DecodeFromBytes(data, gopacket.NilDecodeFeedback) != nil ||
		!m.QR || len(m.Questions) != 1 {
		s.bad++
		return nil, s.bad >= maxBadAnswers
	}
	s.bad = 0
	now := s.a.now()
	for _, r := range m.Answers {
		if r.Type != layers.DNSTypeA && r.Type != layers.DNSTypeAAAA {
			continue
		}
		if addr, ok := netip.AddrFromSlice(r.IP); ok {
			keep := min(max(time.Duration(r.TTL)*time.Second, minAnswerKept), maxAnswerKept)
			s.a.Answers.Learn(addr, string(m.Questions[0].Name), now.Add(keep))
		}
	}
	return nil, false
}

func (s *dnsStream) Close(limited bool) *analyzer.PropUpdate { return nil }
