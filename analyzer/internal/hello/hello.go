// Package hello reads a TLS ClientHello for what tells one TLS or QUIC stack from another: the order and values of
// the TLS extensions and of QUIC's transport parameters, and the fingerprints made of them. analyzer/internal/tls.go
// parses the same message for the rules' properties; this parser keeps what that one leaves out.
package hello

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// TLS extension types read here.
const (
	extSNI                = 0x0000
	extSupportedGroups    = 0x000a
	extPointFormats       = 0x000b
	extSignatureAlgs      = 0x000d
	extALPN               = 0x0010
	extSupportedVersions  = 0x002b
	extKeyShare           = 0x0033
	extQUICTransportParam = 0x0039
	extQUICTransportDraft = 0xffa5
	extECH                = 0xfe0d
)

// QUIC transport parameters read here (RFC 9000 section 18.2, RFC 9368, RFC 9221, and Google's).
const (
	TPMaxIdleTimeout        = 0x01
	TPMaxUDPPayloadSize     = 0x03
	TPInitialMaxData        = 0x04
	TPInitialMaxStreamBidiL = 0x05
	TPInitialMaxStreamsBidi = 0x08
	TPInitialMaxStreamsUni  = 0x09
	TPAckDelayExponent      = 0x0a
	TPMaxAckDelay           = 0x0b
	TPDisableMigration      = 0x0c
	TPActiveCIDLimit        = 0x0e
	TPInitialSourceCID      = 0x0f
	TPVersionInformation    = 0x11
	TPMaxDatagramFrameSize  = 0x20
	TPGreaseQUICBit         = 0x2ab2
	TPGoogleConnOptions     = 0x3128
	TPGoogleVersion         = 0x4752
)

// ClientHello holds what the fingerprints are made of.
type ClientHello struct {
	Version    uint16 // the legacy one
	Ciphers    []uint16
	Exts       []uint16 // in the order sent, GREASE values kept
	Points     []uint8  // the point formats
	Groups     []uint16
	SigAlgs    []uint16
	ALPN       []string
	SNI        string
	Versions   []uint16
	KeyShares  []uint16
	ECH        bool
	TPIDs      []uint64 // transport parameter ids in the order sent, GREASE kept
	TP         map[uint64]uint64
	TPBytes    map[uint64][]byte
	GreaseExts int
}

func IsGREASE(v uint16) bool {
	return v&0x0f0f == 0x0a0a && v>>8 == v&0xff
}

// IsGREASETP reports whether id is a reserved transport parameter (31*N+27, RFC 9000 section 18.1).
func IsGREASETP(id uint64) bool {
	return id >= 27 && (id-27)%31 == 0
}

type reader struct {
	b  []byte
	ok bool
}

func (r *reader) u8() uint8 {
	if len(r.b) < 1 {
		r.ok = false
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

func (r *reader) u16() uint16 {
	if len(r.b) < 2 {
		r.ok = false
		return 0
	}
	v := binary.BigEndian.Uint16(r.b)
	r.b = r.b[2:]
	return v
}

func (r *reader) bytes(n int) []byte {
	if n < 0 || len(r.b) < n {
		r.ok = false
		return nil
	}
	v := r.b[:n:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) varint() uint64 {
	if len(r.b) < 1 {
		r.ok = false
		return 0
	}
	n := 1 << (r.b[0] >> 6)
	if len(r.b) < n {
		r.ok = false
		return 0
	}
	v := uint64(r.b[0] & 0x3f)
	for i := 1; i < n; i++ {
		v = v<<8 | uint64(r.b[i])
	}
	r.b = r.b[n:]
	return v
}

// ParseClientHello reads a ClientHello message body (after the 4-byte handshake header).
func ParseClientHello(body []byte) (*ClientHello, bool) {
	r := reader{b: body, ok: true}
	version := r.u16()
	r.bytes(32)          // random
	r.bytes(int(r.u8())) // session id
	cs := reader{b: r.bytes(int(r.u16())), ok: true}
	r.bytes(int(r.u8())) // compression methods
	if !r.ok {
		return nil, false
	}
	ch := &ClientHello{Version: version}
	for len(cs.b) >= 2 {
		ch.Ciphers = append(ch.Ciphers, cs.u16())
	}
	if len(r.b) < 2 {
		return ch, true
	}
	ext := reader{b: r.bytes(int(r.u16())), ok: true}
	for len(ext.b) >= 4 && ext.ok {
		typ := ext.u16()
		data := reader{b: ext.bytes(int(ext.u16())), ok: true}
		if !ext.ok {
			return nil, false
		}
		ch.Exts = append(ch.Exts, typ)
		if IsGREASE(typ) {
			ch.GreaseExts++
		}
		switch typ {
		case extSNI:
			list := reader{b: data.bytes(int(data.u16())), ok: true}
			for len(list.b) >= 3 {
				kind := list.u8()
				name := list.bytes(int(list.u16()))
				if kind == 0 && list.ok {
					ch.SNI = string(name)
				}
			}
		case extSupportedGroups:
			list := reader{b: data.bytes(int(data.u16())), ok: true}
			for len(list.b) >= 2 {
				ch.Groups = append(ch.Groups, list.u16())
			}
		case extPointFormats:
			ch.Points = data.bytes(int(data.u8()))
		case extSignatureAlgs:
			list := reader{b: data.bytes(int(data.u16())), ok: true}
			for len(list.b) >= 2 {
				ch.SigAlgs = append(ch.SigAlgs, list.u16())
			}
		case extALPN:
			list := reader{b: data.bytes(int(data.u16())), ok: true}
			for len(list.b) >= 1 && list.ok {
				p := list.bytes(int(list.u8()))
				if list.ok {
					ch.ALPN = append(ch.ALPN, string(p))
				}
			}
		case extSupportedVersions:
			list := reader{b: data.bytes(int(data.u8())), ok: true}
			for len(list.b) >= 2 {
				ch.Versions = append(ch.Versions, list.u16())
			}
		case extKeyShare:
			list := reader{b: data.bytes(int(data.u16())), ok: true}
			for len(list.b) >= 4 && list.ok {
				g := list.u16()
				list.bytes(int(list.u16()))
				ch.KeyShares = append(ch.KeyShares, g)
			}
		case extECH:
			ch.ECH = true
		case extQUICTransportParam, extQUICTransportDraft:
			ch.parseTransportParameters(data.b)
		}
	}
	return ch, true
}

func (ch *ClientHello) parseTransportParameters(b []byte) {
	ch.TP = make(map[uint64]uint64, 16)
	ch.TPBytes = make(map[uint64][]byte, 4)
	r := reader{b: b, ok: true}
	for len(r.b) > 0 && r.ok {
		id := r.varint()
		val := r.bytes(int(r.varint()))
		if !r.ok {
			return
		}
		ch.TPIDs = append(ch.TPIDs, id)
		switch id {
		case TPMaxIdleTimeout, TPMaxUDPPayloadSize, TPInitialMaxData, TPInitialMaxStreamBidiL,
			TPInitialMaxStreamsBidi, TPInitialMaxStreamsUni, TPAckDelayExponent, TPMaxAckDelay, TPActiveCIDLimit, TPMaxDatagramFrameSize:
			v := reader{b: val, ok: true}
			ch.TP[id] = v.varint()
		case TPDisableMigration, TPGreaseQUICBit:
			ch.TP[id] = 1
		case TPInitialSourceCID, TPGoogleConnOptions, TPVersionInformation, TPGoogleVersion:
			ch.TPBytes[id] = val
		}
	}
}

func hex4(v uint16) string {
	return fmt.Sprintf("%04x", v)
}

func sha12(s string) string {
	if s == "" {
		return "000000000000"
	}
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:6])
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// JA3 is Salesforce's JA3 client fingerprint (https://github.com/salesforce/ja3), GREASE values left out.
func (ch *ClientHello) JA3() string {
	b := strconv.AppendUint(make([]byte, 0, 256), uint64(ch.Version), 10)
	for _, list := range [][]uint16{ch.Ciphers, ch.Exts, ch.Groups} {
		b = append(b, ',')
		first := true
		for _, v := range list {
			if IsGREASE(v) {
				continue
			}
			if !first {
				b = append(b, '-')
			}
			first = false
			b = strconv.AppendUint(b, uint64(v), 10)
		}
	}
	b = append(b, ',')
	for i, v := range ch.Points {
		if i > 0 {
			b = append(b, '-')
		}
		b = strconv.AppendUint(b, uint64(v), 10)
	}
	sum := md5.Sum(b)
	return hex.EncodeToString(sum[:])
}

// JA4 is FoxIO's JA4 client fingerprint, transport being the protocol letter: 't' for TCP, 'q' for QUIC
// (https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md).
func (ch *ClientHello) JA4(transport byte) string {
	ver := "00"
	best := uint16(0)
	for _, v := range ch.Versions {
		if !IsGREASE(v) && v > best {
			best = v
		}
	}
	if best == 0 {
		best = ch.Version
	}
	switch best {
	case 0x0304:
		ver = "13"
	case 0x0303:
		ver = "12"
	case 0x0302:
		ver = "11"
	case 0x0301:
		ver = "10"
	case 0x0300:
		ver = "s3"
	}
	sni := "i"
	if ch.SNI != "" {
		sni = "d"
	}
	var ciphers, exts []string
	for _, c := range ch.Ciphers {
		if !IsGREASE(c) {
			ciphers = append(ciphers, hex4(c))
		}
	}
	nExt := 0
	for _, e := range ch.Exts {
		if IsGREASE(e) {
			continue
		}
		nExt++
		if e != extSNI && e != extALPN {
			exts = append(exts, hex4(e))
		}
	}
	alpn := "00"
	if len(ch.ALPN) > 0 && len(ch.ALPN[0]) > 0 {
		a := ch.ALPN[0]
		if isAlnum(a[0]) && isAlnum(a[len(a)-1]) {
			alpn = string([]byte{a[0], a[len(a)-1]})
		} else {
			h := hex.EncodeToString([]byte(a))
			alpn = string([]byte{h[0], h[len(h)-1]})
		}
	}
	var sig []string
	for _, s := range ch.SigAlgs {
		if !IsGREASE(s) {
			sig = append(sig, hex4(s))
		}
	}
	slices.Sort(ciphers)
	slices.Sort(exts)
	c := strings.Join(exts, ",")
	if len(sig) > 0 {
		c += "_" + strings.Join(sig, ",")
	}
	if len(exts) == 0 {
		c = ""
	}
	return fmt.Sprintf("%c%s%s%02d%02d%s_%s_%s", transport, ver, sni, min(len(ciphers), 99), min(nExt, 99), alpn,
		sha12(strings.Join(ciphers, ",")), sha12(c))
}

// tpOrder is the transport parameters' ids in the order sent, GREASE written as "G": "1,3,4,G,…".
func (ch *ClientHello) TPOrder() string {
	var b strings.Builder
	for i, id := range ch.TPIDs {
		if i > 0 {
			b.WriteByte(',')
		}
		if IsGREASETP(id) {
			b.WriteByte('G')
		} else {
			b.WriteString(strconv.FormatUint(id, 16))
		}
	}
	return b.String()
}

// tpSet is the sorted set of non-GREASE transport parameter ids, which a stack that shuffles them keeps.
func (ch *ClientHello) TPSet() string {
	ids := make([]uint64, 0, len(ch.TPIDs))
	for _, id := range ch.TPIDs {
		if !IsGREASETP(id) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	var b strings.Builder
	for i, id := range ids {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatUint(id, 16))
	}
	return b.String()
}

func (ch *ClientHello) HasTP(id uint64) bool {
	_, ok := ch.TP[id]
	if !ok {
		_, ok = ch.TPBytes[id]
	}
	return ok
}

func (ch *ClientHello) GreaseTPs() int {
	n := 0
	for _, id := range ch.TPIDs {
		if IsGREASETP(id) {
			n++
		}
	}
	return n
}
