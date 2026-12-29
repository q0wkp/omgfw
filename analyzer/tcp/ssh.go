package tcp

import (
	"bytes"
	"strings"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
)

var _ analyzer.TCPAnalyzer = (*SSHAnalyzer)(nil)

// SSHAnalyzer recognises SSH on any port and tells when a session is used from
// the server's end.
//
// "client" and "server" hold the identification strings. A program can leave
// them out, write something else there or put junk before them; its key exchange
// still lists the algorithms by name, and "hidden" is then true.
//
// "reverse" is true once the server has started exchanges that the client
// answered, as when somebody works through a reverse tunnel (ssh -R) into the
// client's machine. In an ordinary session the client starts: a key is pressed,
// a command sent, a file asked for, and what the server sends by itself (the
// output of a running command) gets no answer but TCP's.
type SSHAnalyzer struct {
	// Now is the clock, time.Now when nil
	Now func() time.Time
}

const (
	// sshMaxGreeting is how much a side may say before its identification. A
	// server may put lines of text there (RFC 4253, section 4.2); OpenSSH's
	// client reads 8 MB of them, so an ordinary client works with a server that
	// hides behind some. This much is read once the other side is known to
	// speak SSH, or while a server sends text and its client is silent.
	sshMaxGreeting = 65536
	// sshMaxLine is how much is kept of a line. OpenSSH reads 8192 bytes of one,
	// and an identification has at most 255.
	sshMaxLine = 1024
	// sshMaxProbe is how many pieces of data of a side are looked at when
	// nothing yet points to SSH. Pieces of a line that begins like an
	// identification do not count: it can come a byte at a time.
	sshMaxProbe = 4

	// sshQuiet is how long nobody has to have sent anything for the next data
	// to begin a new exchange. It is longer than any round trip, so an answer
	// is not taken for a beginning.
	sshQuiet = 2 * time.Second
	// sshAnswer is how soon the client's data has to follow the server's to
	// be its answer. What a reverse tunnel leads to is in the client's own
	// network and answers in a few milliseconds.
	sshAnswer = 500 * time.Millisecond
	// sshFirstAnswer is how soon after the server began the client's first data
	// has to come for the exchange to count. A program that prints something
	// after a pause also begins one, and its user types on; a person needs
	// longer than this to react.
	sshFirstAnswer = 150 * time.Millisecond
	// sshReverseTurns is how many answers in exchanges that the server began
	// make a session "reverse". A connection through a reverse tunnel to an
	// SSH server has about ten before the login. A rekeying that the server
	// asks for has three, and what keeps a session alive has one, which is not
	// counted at all.
	sshReverseTurns = 8
	// sshMaxPackets is when a session is left alone: about 300 MB of a file
	// copy. A reverse tunnel waits for hours before it is used, but is quiet.
	sshMaxPackets = 200_000
)

// sshAlgorithms are names that every key exchange of the last twenty years
// holds one of.
var sshAlgorithms = [][]byte{
	[]byte("curve25519-sha256"), []byte("diffie-hellman-group"), []byte("ecdh-sha2-nistp"),
}

func (a *SSHAnalyzer) Name() string {
	return "ssh"
}

func (a *SSHAnalyzer) Limit() int {
	return 0
}

func (a *SSHAnalyzer) NewTCP(info analyzer.TCPInfo, logger analyzer.Logger) analyzer.TCPStream {
	now := a.Now
	if now == nil {
		now = time.Now
	}
	return &sshStream{now: now}
}

type sshStream struct {
	now   func() time.Time
	sides [2]sshSide // the client's and the server's
	found bool       // both sides are known to speak SSH

	packets    int
	last       time.Time // when either side last sent data
	lastRev    bool
	begun      bool // an exchange is going on that the server began
	began      time.Time
	turns      int // answers in it
	total      int // answers in all exchanges the server began that had more than one
	serverSent time.Time
}

type sshSide struct {
	line   []byte // the beginning of a line that has not ended yet
	probes int
	size   int  // bytes before the identification
	text   bool // which are all text
	known  bool // identified itself
	kex    bool // named algorithms
}

func (d *sshSide) found() bool {
	return d.known || d.kex
}

// identifying tells whether the line that has not ended yet can be the
// identification.
func (d *sshSide) identifying() bool {
	const begin = "SSH-"
	n := min(len(d.line), len(begin))
	return n > 0 && string(d.line[:n]) == begin[:n]
}

func (s *sshStream) Feed(rev, start, end bool, skip int, data []byte) (u *analyzer.PropUpdate, done bool) {
	if s.found {
		return s.follow(rev, skip+len(data))
	}
	if skip != 0 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}
	side, other, name := &s.sides[0], &s.sides[1], "client"
	if rev {
		side, other, name = other, side, "server"
	}
	m := analyzer.PropMap{}
	if !side.known {
		if id := side.identify(data); id != nil {
			m[name] = id
		}
	}
	if !side.found() {
		for _, a := range sshAlgorithms {
			side.kex = side.kex || bytes.Contains(data, a)
		}
		side.text = (side.text || side.size == 0) && isText(data)
		side.size += len(data)
		if !side.identifying() {
			side.probes++
		}
		switch {
		case side.kex:
		case side.size >= sshMaxGreeting:
			return nil, true
		case other.found() || (rev && side.text && other.size == 0):
		case side.probes >= sshMaxProbe || (side.probes == 1 && isTLSorHTTP(data)):
			return nil, true
		}
	}
	if side.found() && other.found() {
		s.found = true
		s.last = s.now()
		side.line, other.line = nil, nil
		if !side.known || !other.known {
			m["hidden"] = true
		}
	}
	if len(m) == 0 {
		return nil, false
	}
	return &analyzer.PropUpdate{Type: analyzer.PropUpdateMerge, M: m}, false
}

// identify reads the line in which a side names its version and software:
// "SSH-protoversion-softwareversion SP comments CR LF". The comments are
// optional, there can be other lines before it, and implementations accept a
// line that ends without CR.
func (d *sshSide) identify(data []byte) analyzer.PropMap {
	for len(data) > 0 {
		end := bytes.IndexByte(data, '\n')
		part := data
		if end >= 0 {
			part = data[:end]
		}
		d.line = append(d.line, part[:min(len(part), sshMaxLine-len(d.line))]...)
		if end < 0 {
			return nil
		}
		data = data[end+1:]
		line := strings.TrimSuffix(string(d.line), "\r")
		d.line = d.line[:0]
		rest, ok := strings.CutPrefix(line, "SSH-")
		if !ok {
			continue
		}
		protocol, software, ok := strings.Cut(rest, "-")
		if !ok {
			continue
		}
		software, comments, _ := strings.Cut(software, " ")
		d.known, d.line = true, nil
		m := analyzer.PropMap{"protocol": protocol, "software": software}
		if comments != "" {
			m["comments"] = comments
		}
		return m
	}
	return nil
}

func isText(data []byte) bool {
	for _, b := range data {
		if b < 0x20 && b != '\t' && b != '\r' && b != '\n' {
			return false
		}
	}
	return true
}

// follow counts the answers of the client to what the server began.
func (s *sshStream) follow(rev bool, size int) (u *analyzer.PropUpdate, done bool) {
	if size == 0 {
		return nil, false
	}
	now := s.now()
	s.packets++
	if now.Sub(s.last) >= sshQuiet {
		s.endExchange()
		s.begun, s.began, s.turns = rev, now, 0
	}
	if rev {
		s.serverSent = now
	} else if s.begun && s.turns == 0 && now.Sub(s.began) > sshFirstAnswer {
		s.begun = false
	} else if s.begun && s.lastRev && now.Sub(s.serverSent) <= sshAnswer {
		s.turns++
		if s.total+s.turns >= sshReverseTurns && s.turns > 1 {
			return &analyzer.PropUpdate{
				Type: analyzer.PropUpdateMerge,
				M:    analyzer.PropMap{"reverse": true},
			}, true
		}
	}
	s.last, s.lastRev = now, rev
	return nil, s.packets >= sshMaxPackets
}

// endExchange adds an exchange that is over to the count. One with a single
// answer is what keeps a session alive (ServerAliveInterval on the server's
// side), or a key pressed after a pause, which is followed by others.
func (s *sshStream) endExchange() {
	if s.begun && s.turns > 1 {
		s.total += s.turns
	}
}

func (s *sshStream) Close(limited bool) *analyzer.PropUpdate {
	return nil
}
