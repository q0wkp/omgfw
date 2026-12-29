package quic

import (
	"bytes"
	"cmp"
	"crypto"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/quic-go/quic-go/quicvarint"
	"golang.org/x/crypto/hkdf"
)

// MaxCryptoStreamSize bounds the ClientHello and all CRYPTO data kept for it.
// Browsers' take 2 KB with a post-quantum key share.
const MaxCryptoStreamSize = 6 * 1024

const (
	// maxCryptoFrames bounds the pieces that are kept. Chrome cuts each
	// datagram's part into about 10.
	maxCryptoFrames = 96
	// maxCryptoConns is how many connections of one stream are followed at once.
	// A client starts another when the server sends it a Retry, and one that
	// wants to hide puts a packet of another connection in front.
	maxCryptoConns = 3
	// maxInitials is how many Initial packets of one datagram are tried. A
	// client has a reason for two at most.
	maxInitials = 4
)

// CryptoStream collects the client Initial CRYPTO stream across datagrams.
// Like Hysteria's QUIC sniffer, it accepts shuffled and retransmitted fragments
// and only exposes the contiguous prefix starting at offset zero.
// The zero value is ready to use.
type CryptoStream struct {
	conns []*cryptoConn // the one that a packet was last read of comes last
}

// cryptoConn is what was read of one connection.
type cryptoConn struct {
	version uint32
	dcid    []byte // the destination connection ID that the keys are made from
	keys    *PacketProtector
	frames  []cryptoFrame
	size    int
}

// Feed collects fragments from Initial packets coalesced in a datagram. It does
// not modify or retain the caller's buffer. A successfully decrypted but incomplete Initial is
// valid; callers must wait for the complete TLS handshake message themselves.
func (c *CryptoStream) Feed(data []byte) error {
	var (
		tried []*cryptoConn // the connections the datagram can be of
		dcid  []byte
		buf   []byte // for the packet being decrypted
	)
	found := false
	for initials := 0; len(data) > 0 && initials < maxInitials; {
		hdr, offset, err := ParseInitialHeader(data)
		if err != nil || (hdr.Version != V1 && hdr.Version != V2) ||
			hdr.Length == 0 || hdr.Length > int64(len(data))-offset {
			break
		}
		packet := data[:offset+hdr.Length]
		data = data[len(packet):]
		initialType := uint8(0)
		if hdr.Version == V2 {
			initialType = 1
		}
		if hdr.Type != initialType {
			continue
		}
		initials++
		if tried == nil {
			dcid = hdr.DestConnectionID
			if tried, err = c.candidates(hdr); err != nil {
				return err
			}
		} else if !bytes.Equal(dcid, hdr.DestConnectionID) {
			// The packets of one datagram are of one connection (RFC 9000,
			// section 12.2), and a receiver ignores the others
			continue
		}
		for _, conn := range tried {
			if conn.version != hdr.Version {
				continue
			}
			// UnProtect decrypts in place. Own the packet so feeding a retransmission
			// or another analyzer the same datagram does not see mutated bytes.
			buf = append(buf[:0], packet...)
			payload, err := conn.keys.UnProtect(buf, offset, 2)
			if err != nil {
				continue
			}
			tried = []*cryptoConn{conn}
			frames, err := extractCryptoFrames(payload)
			if err != nil {
				break
			}
			c.use(conn)
			if err := c.keep(conn, frames); err != nil {
				return err
			}
			found = true
			break
		}
	}
	if !found {
		return errors.New("no valid client Initial packet")
	}
	return nil
}

// candidates returns the connections whose keys can open a packet: the one
// begun with its destination ID if there is one. Otherwise those followed
// already, since a client takes the ID its server chose as soon as it knows it
// and keeps the keys, and then a new one.
func (c *CryptoStream) candidates(hdr *Header) ([]*cryptoConn, error) {
	for _, conn := range c.conns {
		if conn.version == hdr.Version && bytes.Equal(conn.dcid, hdr.DestConnectionID) {
			return []*cryptoConn{conn}, nil
		}
	}
	initialSecret := hkdf.Extract(crypto.SHA256.New, hdr.DestConnectionID, getSalt(hdr.Version))
	clientSecret := hkdfExpandLabel(crypto.SHA256.New, initialSecret, "client in", nil, crypto.SHA256.Size())
	key, err := NewInitialProtectionKey(clientSecret, hdr.Version)
	if err != nil {
		return nil, err
	}
	return append(slices.Clone(c.conns),
		&cryptoConn{version: hdr.Version, dcid: hdr.DestConnectionID, keys: NewPacketProtector(key)}), nil
}

// use puts a connection last, and forgets the one not heard of for longest when
// there are too many.
func (c *CryptoStream) use(conn *cryptoConn) {
	if i := slices.Index(c.conns, conn); i >= 0 {
		c.conns = slices.Delete(c.conns, i, i+1)
	} else if len(c.conns) == maxCryptoConns {
		c.conns = slices.Delete(c.conns, 0, 1)
	}
	c.conns = append(c.conns, conn)
}

// keep adds fragments to a connection, in memory of their own. Those it has
// already are left out, and when there are too many, the other connections give
// theirs up.
func (c *CryptoStream) keep(conn *cryptoConn, frames []cryptoFrame) error {
	fresh := frames[:0]
	size := 0
	for _, f := range frames {
		if !slices.ContainsFunc(conn.frames, f.within) {
			fresh = append(fresh, f)
			size += len(f.Data)
		}
	}
	for {
		n, total := len(fresh), size
		for _, o := range c.conns {
			n += len(o.frames)
			total += o.size
		}
		if n <= maxCryptoFrames && total <= MaxCryptoStreamSize {
			break
		}
		if len(c.conns) == 1 {
			return errors.New("CRYPTO reassembly limit exceeded")
		}
		c.conns = slices.Delete(c.conns, 0, 1)
	}
	data := make([]byte, 0, size)
	kept := make([]cryptoFrame, 0, len(conn.frames)+len(fresh))
	kept = append(kept, conn.frames...)
	for _, f := range fresh {
		at := len(data)
		data = append(data, f.Data...)
		kept = append(kept, cryptoFrame{Offset: f.Offset, Data: data[at:]})
	}
	conn.frames = kept
	conn.size += size
	return nil
}

// Stream returns an owned copy of the contiguous start of the CRYPTO stream of
// the connection that a packet was last read of.
func (c *CryptoStream) Stream() []byte {
	if len(c.conns) == 0 {
		return nil
	}
	return assembleCryptoFrames(c.conns[len(c.conns)-1].frames)
}

// ReadCryptoPayload reads the contiguous CRYPTO prefix from a single datagram.
// Use CryptoStream when the ClientHello may span multiple datagrams.
func ReadCryptoPayload(packet []byte) ([]byte, error) {
	var c CryptoStream
	if err := c.Feed(packet); err != nil {
		return nil, err
	}
	data := c.Stream()
	if len(data) == 0 {
		return nil, errors.New("unable to assemble crypto frames")
	}
	return data, nil
}

const (
	paddingFrameType = 0x00
	pingFrameType    = 0x01
	ackFrameType     = 0x02
	ackECNFrameType  = 0x03
	cryptoFrameType  = 0x06
)

type cryptoFrame struct {
	Offset int64
	Data   []byte
}

func (f cryptoFrame) within(o cryptoFrame) bool {
	return f.Offset >= o.Offset && f.Offset+int64(len(f.Data)) <= o.Offset+int64(len(o.Data))
}

// extractCryptoFrames reads the CRYPTO frames of a payload. Their data is in the
// payload's memory.
func extractCryptoFrames(payload []byte) ([]cryptoFrame, error) {
	var frames []cryptoFrame
	r := bytes.NewReader(payload)
	for r.Len() > 0 {
		typ, err := quicvarint.Read(r)
		if err != nil {
			return nil, err
		}
		if typ == paddingFrameType || typ == pingFrameType {
			continue
		}
		if typ == ackFrameType || typ == ackECNFrameType {
			// In what a client sends again once the server has answered
			if err := skipACK(r, typ); err != nil {
				return nil, err
			}
			continue
		}
		if typ != cryptoFrameType {
			return nil, fmt.Errorf("encountered unexpected frame type: %d", typ)
		}
		var frame cryptoFrame
		offset, err := quicvarint.Read(r)
		if err != nil {
			return nil, err
		}
		frame.Offset = int64(offset)
		dataLen, err := quicvarint.Read(r)
		if err != nil {
			return nil, err
		}
		if dataLen > uint64(r.Len()) {
			return nil, io.ErrUnexpectedEOF
		}
		if offset > MaxCryptoStreamSize || dataLen > MaxCryptoStreamSize-offset || len(frames) >= maxCryptoFrames {
			return nil, errors.New("CRYPTO frame limit exceeded")
		}
		at := len(payload) - r.Len()
		frame.Data = payload[at : at+int(dataLen)]
		if _, err := r.Seek(int64(dataLen), io.SeekCurrent); err != nil {
			return nil, err
		}
		frames = append(frames, frame)
	}
	return frames, nil
}

// skipACK reads past an ACK frame (RFC 9000, section 19.3): the largest number
// acknowledged, the delay, how many ranges follow the first, the first, two
// numbers for each other range, and three counts in the kind with ECN.
func skipACK(r *bytes.Reader, typ uint64) error {
	left := uint64(4)
	for i := uint64(0); i < left; i++ {
		v, err := quicvarint.Read(r)
		if err != nil {
			return err
		}
		if i == 2 {
			if v > uint64(r.Len()) {
				return io.ErrUnexpectedEOF
			}
			left += 2 * v
			if typ == ackECNFrameType {
				left += 3
			}
		}
	}
	return nil
}

// assembleCryptoFrames returns the contiguous prefix, ignoring duplicate bytes
// in overlapping retransmissions and stopping at the first gap.
func assembleCryptoFrames(frames []cryptoFrame) []byte {
	slices.SortStableFunc(frames, func(a, b cryptoFrame) int { return cmp.Compare(a.Offset, b.Offset) })
	var data []byte
	for _, frame := range frames {
		n := int64(len(data))
		if frame.Offset > n {
			break
		}
		if end := frame.Offset + int64(len(frame.Data)); end > n {
			data = append(data, frame.Data[n-frame.Offset:]...)
		}
	}
	return data
}
