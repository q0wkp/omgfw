package quic

import (
	"bytes"
	"crypto"
	"fmt"
	"strings"

	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/hkdf"
)

// DescribeClientInitial decrypts the client Initial packets of a datagram and describes each one: its packet
// number, then its frames in order, "C<offset>+<length>" for CRYPTO, "P<n>" for a run of n PADDING bytes and
// "I" for PING. It is for studying how a stack lays out its first flight, not for the packet path.
func DescribeClientInitial(data []byte) ([]string, error) {
	var out []string
	for len(data) > 0 {
		hdr, offset, err := ParseInitialHeader(data)
		if err != nil || (hdr.Version != V1 && hdr.Version != V2) ||
			hdr.Length == 0 || hdr.Length > int64(len(data))-offset {
			break
		}
		packet := bytes.Clone(data[:offset+hdr.Length])
		data = data[offset+hdr.Length:]
		initialSecret := hkdf.Extract(crypto.SHA256.New, hdr.DestConnectionID, getSalt(hdr.Version))
		clientSecret := hkdfExpandLabel(crypto.SHA256.New, initialSecret, "client in", nil, crypto.SHA256.Size())
		key, err := NewInitialProtectionKey(clientSecret, hdr.Version)
		if err != nil {
			return out, err
		}
		payload, err := NewPacketProtector(key).UnProtect(packet, offset, 2)
		if err != nil {
			return out, err
		}
		pnLen := int64(packet[0]&0x3 + 1)
		pn := 0
		for _, b := range packet[offset : offset+pnLen] {
			pn = pn<<8 | int(b)
		}
		var parts []string
		parts = append(parts, fmt.Sprintf("pn=%d", pn))
		r := bytes.NewReader(payload)
		pad := 0
		for r.Len() > 0 {
			typ, err := quicvarint.Read(r)
			if err != nil {
				break
			}
			if typ != paddingFrameType && pad > 0 {
				parts = append(parts, fmt.Sprintf("P%d", pad))
				pad = 0
			}
			switch typ {
			case paddingFrameType:
				pad++
			case pingFrameType:
				parts = append(parts, "I")
			case cryptoFrameType:
				off, _ := quicvarint.Read(r)
				n, _ := quicvarint.Read(r)
				parts = append(parts, fmt.Sprintf("C%d+%d", off, n))
				r.Seek(int64(n), 1)
			default:
				parts = append(parts, fmt.Sprintf("?%x", typ))
				r.Seek(0, 2)
			}
		}
		if pad > 0 {
			parts = append(parts, fmt.Sprintf("P%d", pad))
		}
		out = append(out, strings.Join(parts, " "))
	}
	return out, nil
}
