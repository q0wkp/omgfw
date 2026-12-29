package utils

import (
	"math"
	"math/bits"
)

const (
	// RandomMinLen is the fewest bytes LooksRandom judges. The counts it
	// compares are too small below that to tell random bytes from others.
	RandomMinLen = 48
	// randomMaxLen bounds the work on one packet. More bytes would only
	// sharpen a test that is already sharp enough.
	randomMaxLen = 1024
	// randomMaxSigma: how far the number of set bits may be from a half of
	// all. Random bytes are further off once in 15,000 times.
	randomMaxSigma = 4.0
	// randomMaxChi2 is the value a chi-squared variable with 15 degrees of
	// freedom exceeds once in 10,000 times.
	randomMaxChi2 = 44.3
)

// LooksRandom tells whether data could be the output of a cipher: as many bits
// set as not, and the upper and lower halves of the bytes spread evenly. It is
// false for fewer than RandomMinLen bytes.
func LooksRandom(data []byte) bool {
	if len(data) < RandomMinLen {
		return false
	}
	if len(data) > randomMaxLen {
		data = data[:randomMaxLen]
	}
	var hi, lo [16]int
	for _, b := range data {
		hi[b>>4]++
		lo[b&15]++
	}
	// A bit is set in half of the values of a nibble, so both the number of set
	// bits and the two distributions follow from the nibbles' counts.
	ones := 0
	var chiHi, chiLo float64
	want := float64(len(data)) / 16
	for v := range hi {
		ones += bits.OnesCount8(uint8(v)) * (hi[v] + lo[v])
		dHi, dLo := float64(hi[v])-want, float64(lo[v])-want
		chiHi += dHi * dHi
		chiLo += dLo * dLo
	}
	off := math.Abs(float64(ones) - 4*float64(len(data)))
	return off <= randomMaxSigma*math.Sqrt(2*float64(len(data))) &&
		chiHi <= randomMaxChi2*want && chiLo <= randomMaxChi2*want
}

// HeadBits counts, over a number of packets, how often each bit of their first
// HeadLen bytes was set. A protocol with a header leaves bits that never change
// (a version, a type, an address, the upper bytes of a counter); output of a
// cipher leaves none.
type HeadBits struct {
	n    int
	ones [HeadLen * 8]uint8
}

const (
	// HeadLen is how many bytes at the start of a packet HeadBits compares.
	HeadLen = 16
	// headMaxPackets keeps the counters within their type.
	headMaxPackets = 255
)

// Add counts one packet. Packets shorter than HeadLen are ignored.
func (h *HeadBits) Add(data []byte) {
	if len(data) < HeadLen || h.n >= headMaxPackets {
		return
	}
	h.n++
	for i, b := range data[:HeadLen] {
		c := h.ones[i*8 : i*8+8 : i*8+8]
		c[0] += b & 1
		c[1] += b >> 1 & 1
		c[2] += b >> 2 & 1
		c[3] += b >> 3 & 1
		c[4] += b >> 4 & 1
		c[5] += b >> 5 & 1
		c[6] += b >> 6 & 1
		c[7] += b >> 7
	}
}

// Len is the number of packets counted.
func (h *HeadBits) Len() int {
	return h.n
}

// Constant returns how many of the bits had the same value in every packet.
// Of random bits, 128 * 2^(1-n) do after n packets.
func (h *HeadBits) Constant() int {
	n := 0
	for _, c := range h.ones {
		if c == 0 || int(c) == h.n {
			n++
		}
	}
	return n
}
