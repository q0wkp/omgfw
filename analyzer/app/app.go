// Package app gives the rules the name "app": the application a connection belongs to, by the tables of package apps.
//
//	id     the application's id in the tables
//	name   its name
//	kind   vpn, accelerator, remote, chat, social, game, video, audio, mail, or empty
//	sure   whether something of its own was seen, or two signs that do not depend on each other. A name alone
//	       is not sure, since a browser that opens the maker's page asks for it too.
//	signs  what it was recognised by, each as "source:what", those its device showed on other connections in the
//	       last minutes included
//
// It sets nothing while no application is known.
package app

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
	"github.com/q0wkp/omgfw/analyzer/internal/hello"
	"github.com/q0wkp/omgfw/analyzer/internal/quic"
	"github.com/q0wkp/omgfw/apps"
)

const (
	// maxFirst is how much of each side's first data is kept, about a packet.
	maxFirst = 1500
	// maxHead is how much of the client's data may go by before its hello or its request's head is whole.
	maxHead = 16 << 10
	// maxClientPackets is how many of the client's datagrams are looked at.
	maxClientPackets = 8
)

var (
	_ analyzer.TCPAnalyzer = (*Analyzer)(nil)
	_ analyzer.UDPAnalyzer = (*Analyzer)(nil)
)

// Analyzer recognises applications. New makes one.
type Analyzer struct {
	Tables  *apps.Tables
	Current *apps.Current // nil when there is no such file
	Answers *apps.Answers
	Tracker *apps.Tracker
	Now     func() time.Time // time.Now when it is nil; a recording is replayed with its own
}

// New returns an analyzer with the tables given. current may be nil.
func New(tables *apps.Tables, current *apps.Current) *Analyzer {
	return &Analyzer{Tables: tables, Current: current, Answers: apps.NewAnswers(tables), Tracker: apps.NewTracker()}
}

func (a *Analyzer) Name() string { return "app" }

func (a *Analyzer) Limit() int { return 0 }

func (a *Analyzer) NewTCP(info analyzer.TCPInfo, logger analyzer.Logger) analyzer.TCPStream {
	return &tcpStream{stream: a.stream(info.SrcIP, info.DstIP, info.DstPort, false)}
}

func (a *Analyzer) NewUDP(info analyzer.UDPInfo, logger analyzer.Logger) analyzer.UDPStream {
	if info.DstPort == 53 {
		return &dnsStream{a: a}
	}
	return &udpStream{stream: a.stream(info.SrcIP, info.DstIP, info.DstPort, true)}
}

func (a *Analyzer) stream(src, dst net.IP, port uint16, udp bool) stream {
	device, _ := netip.AddrFromSlice(src)
	server, _ := netip.AddrFromSlice(dst)
	return stream{
		a: a, device: device.Unmap(),
		first: apps.First{UDP: udp, Server: netip.AddrPortFrom(server.Unmap(), port)},
	}
}

// address returns what the server's address is a sign of.
func (a *Analyzer) address(addr netip.Addr) (apps.Sign, bool) {
	now := a.now()
	if a.Current != nil {
		if s, ok := a.Current.Address(addr, now); ok {
			return s, true
		}
	}
	if s, ok := a.Answers.Address(addr, now); ok {
		return s, true
	}
	return a.Tables.Address(addr, now)
}

func (a *Analyzer) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

// stream is what a TCP and a UDP connection have in common.
type stream struct {
	a      *Analyzer
	device netip.Addr
	first  apps.First
	waits  bool       // a form asks for the server's first data
	looked *apps.Sign // by the name the device looked up, until the connection shows one of its own
	told   apps.Verdict
}

// start takes the client's first data.
func (s *stream) start(data []byte) []apps.Sign {
	s.first.Up, s.first.UpLen = bytes.Clone(data[:min(len(data), maxFirst)]), len(data)
	signs, more := s.a.Tables.Forms(s.first)
	s.waits = more
	if sign, ok := s.a.address(s.first.Server.Addr()); ok {
		if sign.Source == apps.SourceDNS {
			s.looked = &sign
		} else {
			signs = append(signs, sign)
		}
	}
	return signs
}

// answer takes the server's first data.
func (s *stream) answer(data []byte) []apps.Sign {
	if !s.waits || s.first.Up == nil {
		return nil
	}
	s.waits = false
	s.first.Down = data[:min(len(data), maxFirst)]
	signs, _ := s.a.Tables.Forms(s.first)
	s.first.Down = nil
	return signs
}

// name adds what the connection's own name for the server is a sign of. When it has none, the name that the device
// looked up to get the address takes its place.
func (s *stream) name(signs []apps.Sign, name string) []apps.Sign {
	looked := s.looked
	s.looked = nil
	if name == "" {
		if looked != nil {
			signs = append(signs, *looked)
		}
		return signs
	}
	if sign, ok := s.a.Tables.Name(name); ok {
		signs = append(signs, sign)
	}
	return signs
}

// tell returns what the rules are to know once more signs were seen.
func (s *stream) tell(signs []apps.Sign) *analyzer.PropUpdate {
	v, ok := s.a.Tracker.Add(s.device, signs, s.a.now())
	if !ok || s.told.App == v.App && s.told.Sure == v.Sure && len(s.told.Signs) == len(v.Signs) || s.told.Sure && !v.Sure {
		return nil
	}
	s.told = v
	list := make([]string, len(v.Signs))
	for i, sign := range v.Signs {
		list[i] = sign.String()
	}
	return &analyzer.PropUpdate{Type: analyzer.PropUpdateReplace, M: analyzer.PropMap{
		"id": v.App.ID, "name": v.App.Name, "kind": v.App.Kind, "sure": v.Sure, "signs": list,
	}}
}

type tcpStream struct {
	stream
	head     []byte // the client's data until its hello or its request's head is whole
	headDone bool
}

func (s *tcpStream) Feed(rev, start, end bool, skip int, data []byte) (u *analyzer.PropUpdate, done bool) {
	if skip != 0 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}
	if rev {
		if s.first.Up == nil {
			return nil, false // a server that speaks first
		}
		signs := s.answer(data)
		return s.tell(signs), s.headDone && !s.waits
	}
	var signs []apps.Sign
	if s.first.Up == nil {
		signs = s.start(data)
	}
	if !s.headDone {
		signs = append(signs, s.readHead(data)...)
	}
	return s.tell(signs), s.headDone && !s.waits
}

// readHead reads a TLS hello or the head of an HTTP request once it is whole.
func (s *tcpStream) readHead(data []byte) (signs []apps.Sign) {
	s.head = append(s.head, data[:min(len(data), maxHead-len(s.head))]...)
	name := ""
	switch b := s.head; {
	case b[0] == 0x16:
		message, whole, ok := helloMessage(b)
		if ok && !whole && len(b) < maxHead {
			return nil
		}
		if ch, parsed := hello.ParseClientHello(message); ok && whole && parsed {
			name = ch.SNI
			signs = append(signs, s.a.Tables.JA3(ch.JA3())...)
		}
	case b[0] >= 'A' && b[0] <= 'Z':
		end := bytes.Index(b, []byte("\r\n\r\n"))
		if end < 0 && len(b) < maxHead && looksLikeHTTP(b) {
			return nil
		}
		if end >= 0 && looksLikeHTTP(b) {
			host, agent := requestHead(b[:end])
			name = host
			if sign, ok := s.a.Tables.Agent(agent); ok {
				signs = append(signs, sign)
			}
		}
	}
	s.headDone, s.head = true, nil
	return s.name(signs, name)
}

func (s *tcpStream) Close(limited bool) *analyzer.PropUpdate {
	s.head = nil
	return nil
}

// helloMessage puts the ClientHello together that begins a TLS connection, which may take several records. It
// returns the message without its header. ok is false for what is no hello.
func helloMessage(b []byte) (message []byte, whole, ok bool) {
	for len(b) >= 5 {
		if b[0] != 0x16 || b[1] != 3 {
			return nil, false, false
		}
		n := int(b[3])<<8 | int(b[4])
		if n == 0 {
			return nil, false, false
		}
		record := b[5:min(len(b), 5+n)]
		message = append(message, record...)
		b = b[5+len(record):]
		if len(message) > 0 && message[0] != 1 {
			return nil, false, false
		}
		if len(message) >= 4 {
			if want := 4 + int(message[1])<<16 + int(message[2])<<8 + int(message[3]); len(message) >= want {
				return message[4:want], true, true
			}
		}
	}
	return nil, false, true
}

var methods = []string{"GET ", "POST ", "HEAD ", "PUT ", "CONNECT ", "OPTIONS ", "DELETE ", "PATCH "}

func looksLikeHTTP(b []byte) bool {
	for _, m := range methods {
		if n := min(len(b), len(m)); string(b[:n]) == m[:n] {
			return true
		}
	}
	return false
}

// requestHead returns the Host, without its port, and the User-Agent of an HTTP request.
func requestHead(head []byte) (host, agent string) {
	for line := range bytes.SplitSeq(head, []byte("\r\n")) {
		key, value, ok := bytes.Cut(line, []byte(":"))
		if !ok {
			continue
		}
		switch strings.ToLower(string(key)) {
		case "host":
			host = string(bytes.TrimSpace(value))
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
		case "user-agent":
			agent = string(bytes.TrimSpace(value))
		}
	}
	return host, agent
}

type udpStream struct {
	stream
	packets int
	crypto  quic.CryptoStream
	begun   bool // a QUIC Initial was seen, so that a name may come
	done    bool // nothing more is read of the client's
}

func (s *udpStream) Feed(rev bool, data []byte) (u *analyzer.PropUpdate, done bool) {
	if len(data) == 0 {
		return nil, false
	}
	if rev {
		signs := s.answer(data)
		return s.tell(signs), s.done && !s.waits
	}
	var signs []apps.Sign
	if s.first.Up == nil {
		signs = s.start(data)
	}
	if !s.done {
		s.packets++
		name, read := s.quicName(data)
		s.done = read || s.packets >= maxClientPackets
		if s.done || !s.begun {
			signs = s.name(signs, name)
		}
	}
	if s.done {
		s.crypto = quic.CryptoStream{}
	}
	// A server that is silent is not waited for longer than the client's packets are looked at
	return s.tell(signs), s.done && (!s.waits || s.packets >= maxClientPackets)
}

// quicName reads the server's name from the client's Initial packets.
func (s *udpStream) quicName(data []byte) (name string, read bool) {
	if s.crypto.Feed(data) != nil {
		return "", false
	}
	s.begun = true
	b := s.crypto.Stream()
	if len(b) < 4 || b[0] != 1 {
		return "", false
	}
	n := int(b[1])<<16 | int(b[2])<<8 | int(b[3])
	if len(b)-4 < n {
		return "", false
	}
	ch, ok := hello.ParseClientHello(b[4 : 4+n])
	if !ok {
		return "", true
	}
	return ch.SNI, true
}

func (s *udpStream) Close(limited bool) *analyzer.PropUpdate {
	s.crypto = quic.CryptoStream{}
	return nil
}
