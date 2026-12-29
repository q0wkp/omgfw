package udp

import (
	"encoding/binary"

	"golang.org/x/crypto/blake2b"
)

// Salamander, Hysteria 2's obfuscation, sends each datagram as an 8-byte salt and the QUIC packet XORed with
// BLAKE2b-256(password || salt); Hysteria 1's obfuscation ("xplus") does the same with a 16-byte salt and
// SHA-256. Without the password the bytes look random, but two things still show:
//
//   - The official Hysteria programs take the salts from Go's math/rand, seeded with the time
//     (extras/obfs/salamander.go: rand.New(rand.NewSource(time.Now().UnixNano())), then Read). That generator
//     is the additive lagged Fibonacci generator x[n] = x[n-607] + x[n-273] mod 2^64, and Read hands out the
//     low 7 bytes of each output, little-endian. The salts of a client's consecutive datagrams are therefore
//     consecutive 7-byte words of one such sequence, and the low 56 bits obey the same recurrence. Random
//     salts satisfy one equation with probability 2^-56. sing-box's and Xray's Salamander take their salts
//     from crypto/rand and are not seen this way.
//   - A password copied from the documentation decrypts the first datagram into a QUIC Initial (Salamander)
//     or into a Gecko fragment frame (Gecko, which runs Salamander underneath).

const (
	saltLen = 8
	// saltLenXplus is the salt of Hysteria 1's obfuscation.
	saltLenXplus = 16
	// aflgLong and aflgShort are the lags of Go's math/rand source (rngLen and rngTap in math/rand/rng.go).
	aflgLong  = 607
	aflgShort = 273
	// saltWords is how many 7-byte words are kept: one full lag plus the equations checked.
	saltChecks = 24
	saltWords  = aflgLong + saltChecks
	// saltBytesNeeded is the salt bytes that yield saltWords words at any of the 7 alignments.
	saltBytesNeeded = (saltWords+1)*7 + 7
	// saltPackets is how many consecutive client datagrams that takes with 8-byte salts, and
	// saltPacketsXplus with 16-byte ones.
	saltPackets      = (saltBytesNeeded + saltLen - 1) / saltLen
	saltPacketsXplus = (saltBytesNeeded + saltLenXplus - 1) / saltLenXplus
	// saltTries is how many windows of saltPackets datagrams are tested before the stream is let go. One
	// datagram lost or reordered on the way to the gateway breaks the window it falls in: at a loss of 0.1 %
	// on the device's Wi-Fi a window of 560 is whole with probability 57 %, one of 4 windows with 97 %.
	saltTries = 4
)

// saltCollector keeps the first bytes of the device's datagrams on a stream, a window at a time: bytes 0 to 7
// of up to saltPackets of them, for 8-byte salts, and bytes 8 to 15 of the first saltPacketsXplus, which with
// the first 8 make 16-byte salts. A datagram lost or reordered before the gateway breaks the sequence, so a
// window that fails is followed by another, up to saltTries. The buffers grow as datagrams come, so that a
// stream given up after a few datagrams costs little.
type saltCollector struct {
	head  []byte // bytes 0 to 7 of each datagram
	tail  []byte // bytes 8 to 15 of each of the first saltPacketsXplus datagrams
	n     int    // datagrams in the window
	tries int    // windows tested
	on    bool
	no16  bool // a datagram shorter than 16 bytes came: the window's 16-byte salts cannot be followed
}

func (c *saltCollector) start() {
	c.on = true
}

// add keeps the salt of a datagram. It returns the salt length whose salts were found to be math/rand's, or
// -1 when both tests have failed in saltTries windows, or 0 while it is still collecting.
func (c *saltCollector) add(datagram []byte) int {
	if !c.on || len(datagram) < saltLen {
		return 0
	}
	c.n++
	c.head = append(c.head, datagram[:saltLen]...)
	if c.n <= saltPacketsXplus && !c.no16 {
		if len(datagram) < saltLenXplus {
			c.no16, c.tail = true, nil
		} else {
			c.tail = append(c.tail, datagram[saltLen:saltLenXplus]...)
		}
	}
	if c.n == saltPacketsXplus && !c.no16 {
		buf := make([]byte, 0, saltPacketsXplus*saltLenXplus)
		for i := 0; i < saltPacketsXplus; i++ {
			buf = append(buf, c.head[i*saltLen:(i+1)*saltLen]...)
			buf = append(buf, c.tail[i*saltLen:(i+1)*saltLen]...)
		}
		c.tail = nil
		if goMathRand(buf) {
			return saltLenXplus
		}
	}
	if c.n == saltPackets {
		if goMathRand(c.head) {
			return saltLen
		}
		if c.tries++; c.tries >= saltTries {
			return -1
		}
		c.head, c.tail, c.n, c.no16 = c.head[:0], nil, 0, false
	}
	return 0
}

func (c *saltCollector) release() {
	c.head, c.tail, c.on = nil, nil, false
}

// goMathRand reports whether the bytes are consecutive output of Go's math/rand Read: at one of the 7
// alignments of the 7-byte words, saltChecks equations of the recurrence all hold.
func goMathRand(buf []byte) bool {
	const mask = 1<<56 - 1
	var words [saltWords]uint64
	var w [8]byte
	for align := 0; align < 7; align++ {
		if align+saltWords*7 > len(buf) {
			break
		}
		for i := range words {
			copy(w[:7], buf[align+i*7:align+i*7+7])
			words[i] = binary.LittleEndian.Uint64(w[:]) & mask
		}
		ok := true
		for n := aflgLong; n < saltWords; n++ {
			if words[n] != (words[n-aflgLong]+words[n-aflgShort])&mask {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// salamanderExamplePasswords are the obfuscation passwords of the published examples: Hysteria's server and
// client configuration pages and sing-box's Hysteria 2 pages ("cry_me_a_r1ver"), and Xray's FinalMask page
// ("your-password").
var salamanderExamplePasswords = []string{"cry_me_a_r1ver", "your-password"}

// salamanderDecrypt undoes Salamander on the first bytes of a datagram with the given password, into out.
func salamanderDecrypt(password string, datagram, out []byte) int {
	if len(datagram) <= saltLen {
		return 0
	}
	in := make([]byte, 0, len(password)+saltLen)
	in = append(in, password...)
	in = append(in, datagram[:saltLen]...)
	key := blake2b.Sum256(in)
	n := min(len(out), len(datagram)-saltLen)
	for i := 0; i < n; i++ {
		out[i] = datagram[saltLen+i] ^ key[i%len(key)]
	}
	return n
}

// examplePassword tries the published passwords on a client datagram. It returns the password and "salamander"
// when the result is a QUIC long-header packet of version 1 or 2, or "gecko" when it is a Gecko fragment frame
// header (0x80, a chunk index below a chunk count of 2 to 8, padding that fits) whose payload, for chunk 0,
// starts such a QUIC packet; otherwise "".
func examplePassword(datagram []byte) (password, mode string) {
	var out [16]byte
	for _, pw := range salamanderExamplePasswords {
		n := salamanderDecrypt(pw, datagram, out[:])
		if n < 5 {
			continue
		}
		if isQUICLongV1V2(out[:n]) {
			return pw, "salamander"
		}
		if out[0] == 0x80 {
			idx, total := out[2]>>4, out[2]&0x0f
			pad := int(binary.BigEndian.Uint16(out[3:5]))
			if total < 2 || total > 8 || idx >= total || saltLen+5+pad >= len(datagram) {
				continue
			}
			if idx != 0 {
				// The frame header alone: 2^-8 of random datagrams start with 0x80, and about a fifth of
				// those have valid chunk fields. Only chunk 0 can be checked further.
				continue
			}
			var head [8]byte
			full := make([]byte, min(len(datagram)-saltLen, 5+pad+8))
			salamanderDecrypt(pw, datagram, full)
			copy(head[:], full[5+pad:])
			if isQUICLongV1V2(head[:]) {
				return pw, "gecko"
			}
		}
	}
	return "", ""
}

func isQUICLongV1V2(b []byte) bool {
	if len(b) < 5 || b[0]&0xc0 != 0xc0 {
		return false
	}
	v := binary.BigEndian.Uint32(b[1:5])
	return v == 1 || v == 0x6b3343cf
}
