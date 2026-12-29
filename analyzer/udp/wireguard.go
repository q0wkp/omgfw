package udp

import (
	"container/ring"
	"encoding/binary"
	"slices"
	"sync"

	"github.com/q0wkp/omgfw/analyzer"
)

var (
	_ analyzer.UDPAnalyzer = (*WireGuardAnalyzer)(nil)
	_ analyzer.UDPStream   = (*wireGuardUDPStream)(nil)
)

const (
	wireguardUDPInvalidCountThreshold = 4
	// wireguardMaxSTUN is how many STUN packets may come before and between.
	// Programs that find a way between two devices behind routers, such as
	// NetBird, send them from the port of the tunnel.
	wireguardMaxSTUN              = 100
	wireguardRememberedIndexCount = 6
	wireguardPropKeyMessageType   = "message_type"
)

const (
	wireguardTypeHandshakeInitiation = 1
	wireguardTypeHandshakeResponse   = 2
	wireguardTypeData                = 4
	wireguardTypeCookieReply         = 3
)

const (
	wireguardSizeHandshakeInitiation = 148
	wireguardSizeHandshakeResponse   = 92
	wireguardMinSizePacketData       = 32 // 16 bytes header + 16 bytes AEAD overhead
	wireguardSizePacketCookieReply   = 64
)

const (
	// wireguardDataRun is how many data packets, some in each direction, show a
	// tunnel whose handshake was not seen: each names the index its receiver has
	// had before and is numbered shortly after the one before it.
	wireguardDataRun = 12
	// wireguardDataEach is how many of them each direction needs
	wireguardDataEach = 3
	// wireguardDataGap is by how much two packets' numbers may differ, for what
	// was lost or came out of order
	wireguardDataGap = 64
)

// WireGuardAnalyzer reports the messages of a WireGuard handshake and the first
// data packet after it, then leaves the stream alone. "data" is true for a
// tunnel that was up before it was watched.
type WireGuardAnalyzer struct{}

func (a *WireGuardAnalyzer) Name() string {
	return "wireguard"
}

func (a *WireGuardAnalyzer) Limit() int {
	return 0
}

func (a *WireGuardAnalyzer) NewUDP(info analyzer.UDPInfo, logger analyzer.Logger) analyzer.UDPStream {
	return newWireGuardUDPStream(logger)
}

type wireGuardUDPStream struct {
	logger                analyzer.Logger
	invalidCount          int
	stun                  int
	rememberedIndexes     *ring.Ring
	rememberedIndexesLock sync.RWMutex
	matched               bool // a response has named the index of an initiation
	runs                  [2]wireguardRun
}

// wireguardRun follows the data packets of one direction.
type wireguardRun struct {
	n       int
	index   uint32
	counter uint64
}

func newWireGuardUDPStream(logger analyzer.Logger) *wireGuardUDPStream {
	return &wireGuardUDPStream{
		logger:            logger,
		rememberedIndexes: ring.New(wireguardRememberedIndexCount),
	}
}

func (s *wireGuardUDPStream) Feed(rev bool, data []byte) (u *analyzer.PropUpdate, done bool) {
	if isSTUN(data) {
		s.stun++
		return nil, s.stun >= wireguardMaxSTUN
	}
	m := s.parseWireGuardPacket(rev, data)
	if m == nil {
		s.invalidCount++
		return nil, s.invalidCount >= wireguardUDPInvalidCountThreshold
	}
	s.invalidCount = 0 // Reset invalid count on valid WireGuard packet
	messageType := m[wireguardPropKeyMessageType].(byte)
	propUpdateType := analyzer.PropUpdateMerge
	switch messageType {
	case wireguardTypeHandshakeResponse:
		s.matched = s.matched || m["handshake_response"].(analyzer.PropMap)["receiver_index_matched"].(bool)
	case wireguardTypeData:
		if s.matched {
			done = true
			break
		}
		first := s.runs[0].n+s.runs[1].n == 0
		if s.follow(rev, data) {
			m["data"] = true
			done = true
		} else if !first {
			// One report of a data packet is enough: every report has the rules
			// evaluated again
			return nil, false
		}
	}
	if messageType == wireguardTypeHandshakeInitiation {
		propUpdateType = analyzer.PropUpdateReplace
	}
	return &analyzer.PropUpdate{
		Type: propUpdateType,
		M:    m,
	}, done
}

// follow counts the data packets that go on from the one before in their
// direction, and tells when there are enough.
func (s *wireGuardUDPStream) follow(rev bool, data []byte) bool {
	run, other := &s.runs[0], &s.runs[1]
	if rev {
		run, other = other, run
	}
	index, counter := binary.LittleEndian.Uint32(data[4:8]), binary.LittleEndian.Uint64(data[8:16])
	if step := int64(counter - run.counter); run.n > 0 &&
		(index != run.index || step == 0 || step > wireguardDataGap || step < -wireguardDataGap) {
		run.n = 0
	}
	run.n++
	run.index, run.counter = index, counter
	return run.n >= wireguardDataEach && other.n >= wireguardDataEach && run.n+other.n >= wireguardDataRun
}

func (s *wireGuardUDPStream) Close(limited bool) *analyzer.PropUpdate {
	return nil
}

func (s *wireGuardUDPStream) parseWireGuardPacket(rev bool, data []byte) analyzer.PropMap {
	if len(data) < 4 {
		return nil
	}
	if slices.Max(data[1:4]) != 0 {
		return nil
	}

	messageType := data[0]
	var propKey string
	var propValue analyzer.PropMap
	switch messageType {
	case wireguardTypeHandshakeInitiation:
		propKey = "handshake_initiation"
		propValue = s.parseWireGuardHandshakeInitiation(rev, data)
	case wireguardTypeHandshakeResponse:
		propKey = "handshake_response"
		propValue = s.parseWireGuardHandshakeResponse(rev, data)
	case wireguardTypeData:
		propKey = "packet_data"
		propValue = s.parseWireGuardPacketData(rev, data)
	case wireguardTypeCookieReply:
		propKey = "packet_cookie_reply"
		propValue = s.parseWireGuardPacketCookieReply(rev, data)
	}
	if propValue == nil {
		return nil
	}

	m := make(analyzer.PropMap)
	m[wireguardPropKeyMessageType] = messageType
	m[propKey] = propValue
	return m
}

func (s *wireGuardUDPStream) parseWireGuardHandshakeInitiation(rev bool, data []byte) analyzer.PropMap {
	if len(data) != wireguardSizeHandshakeInitiation {
		return nil
	}
	m := make(analyzer.PropMap)

	senderIndex := binary.LittleEndian.Uint32(data[4:8])
	m["sender_index"] = senderIndex
	s.putSenderIndex(rev, senderIndex)

	return m
}

func (s *wireGuardUDPStream) parseWireGuardHandshakeResponse(rev bool, data []byte) analyzer.PropMap {
	if len(data) != wireguardSizeHandshakeResponse {
		return nil
	}
	m := make(analyzer.PropMap)

	senderIndex := binary.LittleEndian.Uint32(data[4:8])
	m["sender_index"] = senderIndex
	s.putSenderIndex(rev, senderIndex)

	receiverIndex := binary.LittleEndian.Uint32(data[8:12])
	m["receiver_index"] = receiverIndex
	m["receiver_index_matched"] = s.matchReceiverIndex(rev, receiverIndex)

	return m
}

func (s *wireGuardUDPStream) parseWireGuardPacketData(rev bool, data []byte) analyzer.PropMap {
	if len(data) < wireguardMinSizePacketData {
		return nil
	}
	// The length is a multiple of 16, as WireGuard pads what it carries, but for
	// a packet that would then be longer than the tunnel's MTU.
	m := make(analyzer.PropMap)

	receiverIndex := binary.LittleEndian.Uint32(data[4:8])
	m["receiver_index"] = receiverIndex
	m["receiver_index_matched"] = s.matchReceiverIndex(rev, receiverIndex)

	m["counter"] = binary.LittleEndian.Uint64(data[8:16])

	return m
}

func (s *wireGuardUDPStream) parseWireGuardPacketCookieReply(rev bool, data []byte) analyzer.PropMap {
	if len(data) != wireguardSizePacketCookieReply {
		return nil
	}
	m := make(analyzer.PropMap)

	receiverIndex := binary.LittleEndian.Uint32(data[4:8])
	m["receiver_index"] = receiverIndex
	m["receiver_index_matched"] = s.matchReceiverIndex(rev, receiverIndex)

	return m
}

type wireGuardIndex struct {
	SenderIndex uint32
	Reverse     bool
}

func (s *wireGuardUDPStream) putSenderIndex(rev bool, senderIndex uint32) {
	s.rememberedIndexesLock.Lock()
	defer s.rememberedIndexesLock.Unlock()

	s.rememberedIndexes.Value = &wireGuardIndex{
		SenderIndex: senderIndex,
		Reverse:     rev,
	}
	s.rememberedIndexes = s.rememberedIndexes.Prev()
}

func (s *wireGuardUDPStream) matchReceiverIndex(rev bool, receiverIndex uint32) bool {
	s.rememberedIndexesLock.RLock()
	defer s.rememberedIndexesLock.RUnlock()

	var found bool
	ris := s.rememberedIndexes
	for it := ris.Next(); it != ris; it = it.Next() {
		if it.Value == nil {
			break
		}
		wgidx := it.Value.(*wireGuardIndex)
		if wgidx.Reverse == !rev && wgidx.SenderIndex == receiverIndex {
			found = true
			break
		}
	}
	return found
}
