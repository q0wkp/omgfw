package udp

import (
	"bytes"
	"encoding/binary"

	"github.com/q0wkp/omgfw/analyzer"
	"github.com/q0wkp/omgfw/analyzer/utils"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const (
	dnsUDPInvalidCountThreshold = 4

	dnsHeaderSize = 12
	// dnsTCPMaxKept is how much of a message over TCP is kept. Of a longer one
	// only the questions are read, which come first.
	dnsTCPMaxKept = 4096
	// dnsMaxRecords is how many questions, and how many records of all other
	// sections together, are read: a message can name a long name with two bytes,
	// so a few KB of it would otherwise take hundreds, and milliseconds to read.
	dnsMaxRecords = 8
)

// DNSAnalyzer is for both DNS over UDP and TCP.
var (
	_ analyzer.UDPAnalyzer = (*DNSAnalyzer)(nil)
	_ analyzer.TCPAnalyzer = (*DNSAnalyzer)(nil)
)

type DNSAnalyzer struct{}

func (a *DNSAnalyzer) Name() string {
	return "dns"
}

func (a *DNSAnalyzer) Limit() int {
	// DNS is a stateless protocol, with unlimited amount
	// of back-and-forth exchanges. Don't limit it here.
	return 0
}

func (a *DNSAnalyzer) NewUDP(info analyzer.UDPInfo, logger analyzer.Logger) analyzer.UDPStream {
	return &dnsUDPStream{logger: logger}
}

func (a *DNSAnalyzer) NewTCP(info analyzer.TCPInfo, logger analyzer.Logger) analyzer.TCPStream {
	return &dnsTCPStream{}
}

type dnsUDPStream struct {
	logger       analyzer.Logger
	invalidCount int
}

func (s *dnsUDPStream) Feed(rev bool, data []byte) (u *analyzer.PropUpdate, done bool) {
	m := parseDNSMessage(data)
	// To allow non-DNS UDP traffic to get offloaded,
	// we consider a UDP stream invalid and "done" if
	// it has more than a certain number of consecutive
	// packets that are not valid DNS messages.
	if m == nil {
		s.invalidCount++
		return nil, s.invalidCount >= dnsUDPInvalidCountThreshold
	}
	s.invalidCount = 0 // Reset invalid count on valid DNS message
	return &analyzer.PropUpdate{
		Type: analyzer.PropUpdateReplace,
		M:    m,
	}, false
}

func (s *dnsUDPStream) Close(limited bool) *analyzer.PropUpdate {
	return nil
}

type dnsTCPStream struct {
	dir [2]dnsTCPSide // from the client, from the server
}

// dnsTCPSide reads the messages of one direction, each behind its length.
type dnsTCPSide struct {
	buf  []byte // the length and the message, as far as they are here
	skip int    // what is left of a long message
}

func (s *dnsTCPStream) Feed(rev, start, end bool, skip int, data []byte) (u *analyzer.PropUpdate, done bool) {
	if skip != 0 {
		return nil, true
	}
	side := &s.dir[0]
	if rev {
		side = &s.dir[1]
	}
	m, ok := side.read(data, rev)
	if m != nil {
		u = &analyzer.PropUpdate{Type: analyzer.PropUpdateReplace, M: m}
	}
	return u, !ok
}

func (s *dnsTCPStream) Close(limited bool) *analyzer.PropUpdate {
	s.dir = [2]dnsTCPSide{}
	return nil
}

// read returns the last message that data completes, with the questions of all
// of them, and false when this is no DNS.
func (s *dnsTCPSide) read(data []byte, response bool) (m analyzer.PropMap, ok bool) {
	for len(data) > 0 {
		if s.skip > 0 {
			n := min(s.skip, len(data))
			s.skip, data = s.skip-n, data[n:]
			continue
		}
		want := 2 + dnsHeaderSize
		if len(s.buf) >= want {
			want = 2 + min(s.size(), dnsTCPMaxKept)
		}
		n := min(want-len(s.buf), len(data))
		s.buf, data = append(s.buf, data[:n]...), data[n:]
		if len(s.buf) < want {
			break
		}
		if want == 2+dnsHeaderSize && !isDNSHeader(s.buf[2:], s.size(), response) {
			return m, false
		}
		if len(s.buf) < 2+min(s.size(), dnsTCPMaxKept) {
			continue
		}
		msg := s.buf[2:]
		if s.skip = s.size() - len(msg); s.skip > 0 {
			clear(msg[6:dnsHeaderSize]) // no records but the questions
		}
		next := parseDNSMessage(msg)
		s.buf = nil
		if next == nil {
			return m, false
		}
		if before, _ := m["questions"].([]analyzer.PropMap); len(before) > 0 {
			asked, _ := next["questions"].([]analyzer.PropMap)
			asked = append(before[:len(before):len(before)], asked...)
			next["questions"] = asked[:min(len(asked), dnsMaxRecords)]
		}
		m = next
	}
	return m, true
}

func (s *dnsTCPSide) size() int {
	return int(binary.BigEndian.Uint16(s.buf))
}

// isDNSHeader tells whether a message of this size can begin so. The first bytes
// of another protocol read as a length too, and the message would be waited for.
func isDNSHeader(h []byte, size int, response bool) bool {
	opcode := h[2] >> 3 & 15
	return h[2]>>7 == 1 == response &&
		opcode <= 6 && opcode != 3 && // the ones that are assigned
		h[3]&0x40 == 0 && // reserved
		binary.BigEndian.Uint16(h[4:]) <= 1 && // RFC 9619
		size >= dnsMinSize(h)
}

// dnsMinSize is the size of a message whose names are all of one byte, by the
// counts in its header.
func dnsMinSize(h []byte) int {
	questions, records := dnsCounts(h)
	return dnsHeaderSize + questions*5 + records*11
}

func dnsCounts(h []byte) (questions, records int) {
	for at := 6; at < dnsHeaderSize; at += 2 {
		records += int(binary.BigEndian.Uint16(h[at:]))
	}
	return int(binary.BigEndian.Uint16(h[4:])), records
}

// withFewRecords returns a message whose header counts no more records than are
// to be read. What is left out are the last ones.
func withFewRecords(msg []byte) []byte {
	questions, records := dnsCounts(msg)
	if questions <= dnsMaxRecords && records <= dnsMaxRecords {
		return msg
	}
	msg = bytes.Clone(msg)
	left := dnsMaxRecords
	if questions > dnsMaxRecords {
		binary.BigEndian.PutUint16(msg[4:], dnsMaxRecords)
		left = 0
	}
	for at := 6; at < dnsHeaderSize; at += 2 {
		n := int(binary.BigEndian.Uint16(msg[at:]))
		binary.BigEndian.PutUint16(msg[at:], uint16(min(n, left)))
		left = max(0, left-n)
	}
	return msg
}

func parseDNSMessage(msg []byte) analyzer.PropMap {
	if len(msg) < dnsHeaderSize || len(msg) < dnsMinSize(msg) {
		return nil
	}
	dns := &layers.DNS{}
	err := dns.DecodeFromBytes(withFewRecords(msg), gopacket.NilDecodeFeedback)
	if err != nil {
		// Not a DNS packet
		return nil
	}
	m := analyzer.PropMap{
		"id":     dns.ID,
		"qr":     dns.QR,
		"opcode": dns.OpCode,
		"aa":     dns.AA,
		"tc":     dns.TC,
		"rd":     dns.RD,
		"ra":     dns.RA,
		"z":      dns.Z,
		"rcode":  dns.ResponseCode,
	}
	if len(dns.Questions) > 0 {
		mQuestions := make([]analyzer.PropMap, len(dns.Questions))
		for i, q := range dns.Questions {
			mQuestions[i] = analyzer.PropMap{
				"name":  string(q.Name),
				"type":  q.Type,
				"class": q.Class,
			}
		}
		m["questions"] = mQuestions
	}
	for _, section := range []struct {
		name    string
		records []layers.DNSResourceRecord
	}{{"answers", dns.Answers}, {"authorities", dns.Authorities}, {"additionals", dns.Additionals}} {
		if len(section.records) == 0 {
			continue
		}
		maps := make([]analyzer.PropMap, len(section.records))
		for i, rr := range section.records {
			maps[i] = dnsRRToPropMap(rr)
		}
		m[section.name] = maps
	}
	return m
}

func dnsRRToPropMap(rr layers.DNSResourceRecord) analyzer.PropMap {
	m := analyzer.PropMap{
		"name":  string(rr.Name),
		"type":  rr.Type,
		"class": rr.Class,
		"ttl":   rr.TTL,
	}
	switch rr.Type {
	// These are not everything, but is
	// all we decided to support for now.
	case layers.DNSTypeA:
		m["a"] = rr.IP.String()
	case layers.DNSTypeAAAA:
		m["aaaa"] = rr.IP.String()
	case layers.DNSTypeNS:
		m["ns"] = string(rr.NS)
	case layers.DNSTypeCNAME:
		m["cname"] = string(rr.CNAME)
	case layers.DNSTypePTR:
		m["ptr"] = string(rr.PTR)
	case layers.DNSTypeTXT:
		m["txt"] = utils.ByteSlicesToStrings(rr.TXTs)
	case layers.DNSTypeMX:
		m["mx"] = string(rr.MX.Name)
	}
	return m
}
