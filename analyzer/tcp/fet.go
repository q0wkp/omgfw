package tcp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"math/bits"

	"github.com/q0wkp/omgfw/analyzer"
	"github.com/q0wkp/omgfw/analyzer/utils"
)

var _ analyzer.TCPAnalyzer = (*FETAnalyzer)(nil)

// FETAnalyzer stands for "Fully Encrypted Traffic" analyzer.
//
// "yes" is the algorithm of the following paper on the first data a stream
// carries, for fully encrypted proxy protocols such as Shadowsocks:
// https://gfw.report/publications/usenixsecurity23/data/paper/paper.pdf
//
// "random" is stricter and comes with the answer: what each side sends first
// passes a statistical test for random bytes and holds no sign of a header.
// "prefix" comes with the answer too, and names the protocol that the client's
// first bytes claim while the bytes behind them do not keep to it and are random,
// as are the server's. Proxies of the Shadowsocks kind can put such bytes in
// front ("connection prefixes") to pass filters that let the claimed protocol
// through, as the paper's fifth rule does. A ClientHello is taken for TLS only
// when the server goes on with the handshake: one that random bytes answer is
// a prefix too.
// "nested" comes with the third change of direction: the sizes sent so far are
// those of a TLS handshake wrapped in encryption, as a proxy carrying HTTPS
// shows it ("Fingerprinting Obfuscated Proxy Traffic with Encapsulated TLS
// Handshakes", USENIX Security 2024).
type FETAnalyzer struct{}

const (
	// fetMinFirst is the least a side has to send for "random". The first data
	// of udp2raw's false TCP has 48 bytes, of a Shadowsocks client at least 50
	// (salt, length and address, each with its tag), and of the other protocols
	// meant here more; shorter messages are too short for the test.
	fetMinFirst = utils.RandomMinLen

	// The bursts of an encrypted TLS handshake. A ClientHello is 250 bytes
	// from a small device and up to 2,000 with a post-quantum key share; the
	// server's flight holds its certificates, and is a few hundred bytes in a
	// resumed session, which is not matched; the client's Finished follows in
	// a short burst, with the request behind it at times.
	fetHelloMin, fetHelloMax       = 250, 2600
	fetFlightMin, fetFlightMax     = 1000, 16000
	fetFinishedMin, fetFinishedMax = 70, 1200
	fetMaxBursts                   = 4
	fetMaxBytes                    = 32768 // of the stream, after which it is left alone
	fetTelegramInit                = 64    // bytes that open an obfuscated MTProto connection
	fetTelegramKey, fetTelegramIV  = 8, 40 // where in them the key and the counter are
	fetTelegramProtocol            = 56    // and the protocol's number
)

func (a *FETAnalyzer) Name() string {
	return "fet"
}

func (a *FETAnalyzer) Limit() int {
	return fetMaxBytes
}

func (a *FETAnalyzer) NewTCP(info analyzer.TCPInfo, logger analyzer.Logger) analyzer.TCPStream {
	return &fetStream{}
}

type fetStream struct {
	// For each side, 0 the client's and 1 the server's
	seen   [2]bool
	random [2]bool

	prefix string // what the client's first bytes claim to be and are not
	hello  bool   // the client's first bytes are a TLS ClientHello by their lengths

	bursts  [fetMaxBursts]int // payload bytes of each run of data in one direction
	nBursts int
	lastRev bool
}

func (s *fetStream) Feed(rev, start, end bool, skip int, data []byte) (u *analyzer.PropUpdate, done bool) {
	if skip != 0 {
		return nil, true
	}
	if len(data) == 0 {
		return nil, false
	}
	if s.nBursts == 0 && rev {
		// The server speaks first: a greeting, as in SMTP, SSH or MySQL. The
		// protocols meant here all begin with the client.
		return nil, true
	}
	if s.nBursts == 0 || rev != s.lastRev {
		s.nBursts++
		if s.nBursts > fetMaxBursts {
			return nil, true
		}
		s.lastRev = rev
	}
	s.bursts[s.nBursts-1] += len(data)

	side := 0
	if rev {
		side = 1
	}
	if !s.seen[side] {
		s.seen[side] = true
		s.random[side] = isFullyRandom(data)
		if !rev {
			return s.first(data)
		}
		both := s.random[0] && s.random[1]
		m := analyzer.PropMap{"random": both}
		if s.hello && s.random[1] {
			// No ServerHello, no alert, no text: nothing of TLS came back
			s.prefix = "tls"
		}
		if s.prefix != "" && (s.random[1] || falseBeginning(data) != "") {
			m["prefix"] = s.prefix
			both = true
		}
		return &analyzer.PropUpdate{Type: analyzer.PropUpdateMerge, M: m}, !both
	}
	if s.nBursts == fetMaxBursts {
		// The third burst is complete once the fourth begins
		return &analyzer.PropUpdate{
			Type: analyzer.PropUpdateMerge,
			M:    analyzer.PropMap{"nested": s.nested()},
		}, true
	}
	return nil, false
}

// first judges the client's first data. Streams that fail both tests are done.
func (s *fetStream) first(data []byte) (u *analyzer.PropUpdate, done bool) {
	ex1 := averagePopCount(data)
	ex2 := isFirstSixPrintable(data)
	ex3 := printablePercentage(data)
	ex4 := contiguousPrintable(data)
	ex5 := isTLSorHTTP(data)
	exempt := (ex1 <= 3.4 || ex1 >= 4.6) || ex2 || ex3 > 0.5 || ex4 > 20 || ex5
	m := analyzer.PropMap{
		"ex1": ex1,
		"ex2": ex2,
		"ex3": ex3,
		"ex4": ex4,
		"ex5": ex5,
		"yes": !exempt,
	}
	if !exempt && isTelegram(data) {
		m["telegram"] = true
		s.random[0] = false
	}
	if !s.random[0] {
		s.prefix = falseBeginning(data)
		s.hello = len(data) >= 64 && data[0] == 0x16 && data[1] == 3 && data[2] <= 4 && isClientHello(data)
	}
	return &analyzer.PropUpdate{
		Type: analyzer.PropUpdateReplace,
		M:    m,
	}, !s.random[0] && s.prefix == "" && !s.hello
}

func (s *fetStream) nested() bool {
	hello, flight, finished := s.bursts[0], s.bursts[1], s.bursts[2]
	return hello >= fetHelloMin && hello <= fetHelloMax &&
		flight >= fetFlightMin && flight <= fetFlightMax &&
		finished >= fetFinishedMin && finished <= fetFinishedMax
}

func (s *fetStream) Close(limited bool) *analyzer.PropUpdate {
	if limited && s.nBursts == 3 {
		return &analyzer.PropUpdate{
			Type: analyzer.PropUpdateMerge,
			M:    analyzer.PropMap{"nested": s.nested()},
		}
	}
	return nil
}

// isFullyRandom tells whether the first data of a side is random throughout:
// long enough, evenly spread, and without the marks of a header.
func isFullyRandom(data []byte) bool {
	return len(data) >= fetMinFirst && !hasHeader(data) && utils.LooksRandom(data)
}

// hasHeader looks for what a binary protocol puts before an encrypted body: its
// length, zeros of a number written in more bytes than it needs, a TLS record,
// or a name in letters. Random bytes show one of them about once in 200 times.
// data holds at least 16 bytes.
func hasHeader(data []byte) bool {
	if bytes.Contains(data[:16], []byte{0, 0}) || isTLSorHTTP(data) {
		return true
	}
	// A record of TLS or SSL 2, or a message of WhatsApp, Spotify or SMB
	if data[0] >= 0x14 && data[0] <= 0x17 && data[1] == 3 {
		return true
	}
	if isFirstSixPrintable(data) {
		return true
	}
	// The length of what follows, in the first four bytes, counted from
	// itself, from its end, or as the whole
	n := len(data)
	for at := 0; at <= 2; at++ {
		be, le := int(binary.BigEndian.Uint16(data[at:])), int(binary.LittleEndian.Uint16(data[at:]))
		if (be <= n && be >= n-at-4) || (le <= n && le >= n-at-4) {
			return true
		}
	}
	return false
}

// falseBeginning returns the protocol that data begins like, when the bytes
// after the beginning do not keep to that protocol and are random; "" otherwise.
func falseBeginning(data []byte) string {
	const longest = 16 // of the prefixes in use; the rest has to be random
	if len(data) < longest+utils.RandomMinLen {
		return ""
	}
	claim := ""
	switch {
	case data[0] >= 0x14 && data[0] <= 0x17 && data[1] == 3 && data[2] <= 4:
		if data[0] == 0x16 && isClientHello(data) {
			return ""
		}
		// Any other record cannot be a connection's first
		claim = "tls"
	case bytes.HasPrefix(data, []byte("SSH-")):
		claim = "ssh"
	case isTLSorHTTP(data), bytes.HasPrefix(data, []byte("HTTP/1.")):
		claim = "http"
	default:
		return ""
	}
	if claim != "tls" {
		// The first line of both is text and ends
		line, _, ended := bytes.Cut(data, []byte{'\n'})
		if ended && isText(line) {
			return ""
		}
	}
	if !utils.LooksRandom(data[longest:]) {
		return ""
	}
	return claim
}

// isClientHello tells whether the lengths of a TLS record that holds a
// ClientHello or a ServerHello fit one another. data holds at least 64 bytes.
func isClientHello(data []byte) bool {
	record := int(binary.BigEndian.Uint16(data[3:]))
	message := int(data[6])<<16 | int(binary.BigEndian.Uint16(data[7:]))
	return (data[5] == 1 || data[5] == 2) &&
		message+4 >= record && // it may go on in the next record
		data[9] == 3 && data[10] <= 3 &&
		data[43] <= 32 // the session ID's length
}

// isTelegram tells whether data opens a connection to Telegram's own servers in
// its obfuscated form. The key is in the packet, so anyone can take the
// obfuscation off: https://core.telegram.org/mtproto/mtproto-transports#transport-obfuscation
// A connection to an MTProto proxy mixes the proxy's secret into the key and is
// not recognised.
func isTelegram(data []byte) bool {
	if len(data) < fetTelegramInit {
		return false
	}
	block, err := aes.NewCipher(data[fetTelegramKey:fetTelegramIV])
	if err != nil {
		return false
	}
	var plain [fetTelegramInit]byte
	iv := data[fetTelegramIV : fetTelegramIV+aes.BlockSize]
	cipher.NewCTR(block, iv).XORKeyStream(plain[:], data[:fetTelegramInit])
	switch binary.BigEndian.Uint32(plain[fetTelegramProtocol:]) {
	case 0xefefefef, 0xeeeeeeee, 0xdddddddd: // abridged, intermediate, padded
		return true
	}
	return false
}

// averagePopCount returns the average popcount of the given bytes.
// This is the "Ex1" metric in the paper.
func averagePopCount(bytes []byte) float32 {
	if len(bytes) == 0 {
		return 0
	}
	total := 0
	for _, b := range bytes {
		total += bits.OnesCount8(b)
	}
	return float32(total) / float32(len(bytes))
}

// isFirstSixPrintable returns true if the first six bytes are printable ASCII.
// This is the "Ex2" metric in the paper.
func isFirstSixPrintable(bytes []byte) bool {
	if len(bytes) < 6 {
		return false
	}
	for i := range bytes[:6] {
		if !isPrintable(bytes[i]) {
			return false
		}
	}
	return true
}

// printablePercentage returns the percentage of printable ASCII bytes.
// This is the "Ex3" metric in the paper.
func printablePercentage(bytes []byte) float32 {
	if len(bytes) == 0 {
		return 0
	}
	count := 0
	for i := range bytes {
		if isPrintable(bytes[i]) {
			count++
		}
	}
	return float32(count) / float32(len(bytes))
}

// contiguousPrintable returns the length of the longest contiguous sequence of
// printable ASCII bytes.
// This is the "Ex4" metric in the paper.
func contiguousPrintable(bytes []byte) int {
	if len(bytes) == 0 {
		return 0
	}
	maxCount := 0
	current := 0
	for i := range bytes {
		if isPrintable(bytes[i]) {
			current++
		} else {
			maxCount = max(maxCount, current)
			current = 0
		}
	}
	return max(maxCount, current)
}

// isTLSorHTTP returns true if the given bytes look like TLS or HTTP.
// This is the "Ex5" metric in the paper.
func isTLSorHTTP(bytes []byte) bool {
	if len(bytes) < 3 {
		return false
	}
	// "We observe that the GFW exempts any connection whose first
	// three bytes match the following regular expression:
	// [\x16-\x17]\x03[\x00-\x09]" - from the paper in Section 4.3
	if bytes[0] >= 0x16 && bytes[0] <= 0x17 &&
		bytes[1] == 0x03 && bytes[2] <= 0x09 {
		return true
	}
	// HTTP request
	str := string(bytes[:3])
	return str == "GET" || str == "HEA" || str == "POS" ||
		str == "PUT" || str == "DEL" || str == "CON" ||
		str == "OPT" || str == "TRA" || str == "PAT"
}

func isPrintable(b byte) bool {
	return b >= 0x20 && b <= 0x7e
}
