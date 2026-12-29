package udp

import (
	"bytes"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

// The hop table remembers, for each pair of a device's address and a server's address, the server's QUIC
// connection IDs and the recent UDP streams between the two. Both analyzer workers share it: the engine puts
// the streams of one pair on different workers when their ports differ, which is what port hopping does.

const (
	// hopMaxPairs bounds the table: 50 devices with up to 80 servers each that use QUIC or opaque UDP at
	// the same time. A pair is dropped when the table is full and it is the one used longest ago; the cost of a
	// drop is a missed hop, never a false one.
	hopMaxPairs = 4096
	// hopCIDs is how many server connection IDs a pair keeps: the one the server chose in its handshake and
	// the ones the device switched to since (quic-go's client takes a new one when the handshake completes),
	// for each QUIC connection a device keeps open to one server, and browsers open one or two.
	hopCIDs = 4
	// hopStreams is how many recent streams a pair keeps, enough for the chain of handovers below.
	hopStreams = 8
	// hopMaxGap is how long before the new stream's first packet the old stream may have sent its last for
	// the new one to take over from it. Hysteria switches sockets on a timer, every 30 s by default, and the
	// device sends on the new one only when it has something to send: a keep-alive after 10 s at the latest,
	// or the next request after a pause in browsing.
	hopMaxGap = 40 * time.Second
	// hopOverlap is how long the old stream may go on after the new one began: Hysteria's client sends
	// nothing more on the old socket once it has switched.
	hopOverlap = 500 * time.Millisecond
	// hopQuiet is how long the new stream runs before the handover is decided, so that an old stream that
	// goes on is seen to.
	hopQuiet = 3 * time.Second
)

type pairKey [32]byte

func newPairKey(device, server net.IP) pairKey {
	var k pairKey
	copy(k[:16], device.To16())
	copy(k[16:], server.To16())
	return k
}

// hopStream is one stream of a pair, written by the worker that owns the stream and read by others.
type hopStream struct {
	serverPort uint16
	start      int64 // unix nanoseconds of its first packet
	*hopState
	took *hopState // of the stream it took over from, until the handover is confirmed
}

// hopState is what a later stream asks of an earlier one. It is apart from hopStream so that a stream that never
// confirms its handover holds on to one other stream, and not through that one to all before it.
type hopState struct {
	last  atomic.Int64 // unix nanoseconds of the stream's last packet from the device
	chain atomic.Int32 // handovers that led to it, counting its own
}

type hopCID struct {
	id   [20]byte
	n    uint8
	port uint16
}

type hopPair struct {
	heads   [2]bitAcc
	flows   int // streams whose heads were added since the last verdict
	cids    [hopCIDs]hopCID
	nCIDs   int
	streams [hopStreams]*hopStream
	next    int
}

type hopTable struct {
	mu    sync.Mutex
	pairs *simplelru.LRU[pairKey, *hopPair]
}

func newHopTable() *hopTable {
	pairs, err := simplelru.NewLRU[pairKey, *hopPair](hopMaxPairs, nil)
	if err != nil {
		panic(err) // only for a size below 1
	}
	return &hopTable{pairs: pairs}
}

// known returns the pair, nil when it is not in the table.
func (t *hopTable) known(k pairKey) *hopPair {
	p, _ := t.pairs.Get(k)
	return p
}

func (t *hopTable) pair(k pairKey) *hopPair {
	p := t.known(k)
	if p == nil {
		p = &hopPair{}
		t.pairs.Add(k, p)
	}
	return p
}

// begin registers a new stream of the pair and returns it. A stream that begins without a handshake
// (handshake false) may have taken over from another stream of the pair (hopPrev).
func (t *hopTable) begin(k pairKey, serverPort uint16, now int64, handshake bool) *hopStream {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.pair(k)
	s := &hopStream{serverPort: serverPort, start: now, hopState: &hopState{}}
	s.last.Store(now)
	if !handshake {
		var best *hopStream
		for _, o := range p.streams {
			if o == nil || o.serverPort == serverPort {
				continue
			}
			if d := now - o.last.Load(); d <= int64(hopMaxGap) && (best == nil || o.last.Load() > best.last.Load()) {
				best = o
			}
		}
		if best != nil {
			s.took = best.hopState
		}
	}
	p.streams[p.next] = s
	p.next = (p.next + 1) % hopStreams
	return s
}

// confirm decides a pending handover once the new stream has run for hopQuiet: the old stream must have
// stayed silent since the new one began. It returns the chain length of s.
func (s *hopStream) confirm(now int64) (chain int32, decided bool) {
	o := s.took
	if o == nil {
		return s.chain.Load(), true
	}
	if now-s.start < int64(hopQuiet) {
		return 0, false
	}
	s.took = nil
	if o.last.Load() <= s.start+int64(hopOverlap) {
		s.chain.Store(o.chain.Load() + 1)
	}
	return s.chain.Load(), true
}

// addCID remembers a server connection ID of the pair, seen on serverPort.
func (t *hopTable) addCID(k pairKey, cid []byte, serverPort uint16) {
	if len(cid) == 0 || len(cid) > 20 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.pair(k)
	for i := 0; i < p.nCIDs; i++ {
		c := &p.cids[i]
		if int(c.n) == len(cid) && bytes.Equal(c.id[:c.n], cid) {
			c.port = serverPort
			return
		}
	}
	i := p.nCIDs
	if i == hopCIDs {
		copy(p.cids[:], p.cids[1:])
		i--
	} else {
		p.nCIDs++
	}
	p.cids[i] = hopCID{n: uint8(len(cid)), port: serverPort}
	copy(p.cids[i].id[:], cid)
}

// cidLen is the length of the pair's newest server connection ID, or 0.
func (t *hopTable) cidLen(k pairKey) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	if p := t.known(k); p != nil && p.nCIDs > 0 {
		return int(p.cids[p.nCIDs-1].n)
	}
	return 0
}

// matchShort looks for a known server connection ID at the start of a short-header packet's destination
// connection ID. It returns the ID's length and the server port it was last seen on, or 0.
func (t *hopTable) matchShort(k pairKey, packet []byte) (n int, port uint16) {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.known(k)
	if p == nil {
		return 0, 0
	}
	for i := 0; i < p.nCIDs; i++ {
		c := &p.cids[i]
		if len(packet) > 1+int(c.n) && bytes.Equal(packet[1:1+c.n], c.id[:c.n]) {
			return int(c.n), c.port
		}
	}
	return 0, 0
}

// ports counts the distinct server ports among the pair's recent streams.
func (t *hopTable) ports(k pairKey) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.known(k)
	if p == nil {
		return 0
	}
	seen := make(map[uint16]struct{}, hopStreams)
	for _, s := range p.streams {
		if s != nil {
			seen[s.serverPort] = struct{}{}
		}
	}
	return len(seen)
}

// addHead adds the head of a stream's datagram to its pair's (newFlow for the stream's first), and gives the
// pair's verdict once both directions have qpRandomPackets heads: whether no more than qpRandomMaxConstBits
// bits are fixed, and over how many streams. Then the pair starts again, so that what a device sends later is
// judged on its own.
func (t *hopTable) addHead(k pairKey, dir int, v uint64, newFlow bool) (random bool, flows int, decided bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	p := t.known(k)
	if p == nil || p.heads[dir].n >= qpRandomPackets {
		return false, 0, false
	}
	if newFlow {
		p.flows++
	}
	p.heads[dir].add(v)
	if p.heads[0].n < qpRandomPackets || p.heads[1].n < qpRandomPackets {
		return false, 0, false
	}
	random = p.heads[0].constBits() <= qpRandomMaxConstBits && p.heads[1].constBits() <= qpRandomMaxConstBits
	flows = p.flows
	p.heads, p.flows = [2]bitAcc{}, 0
	return random, flows, true
}

// dropHeads forgets the heads of a pair, when some of them turned out to be of a QUIC connection.
func (t *hopTable) dropHeads(k pairKey) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if p := t.known(k); p != nil {
		p.heads, p.flows = [2]bitAcc{}, 0
	}
}
