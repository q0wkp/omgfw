package engine

import (
	"bytes"

	"github.com/google/gopacket/layers"
)

const (
	// tcpPageSize is the unit of the limits on what waits to be put in order: a
	// segment takes one page for each 1,900 bytes begun.
	tcpPageSize = 1900
	// tcpHeadSize is how much of the beginning of each direction is kept to be
	// compared with what is sent again. The names and handshakes that the rules
	// judge by are in it.
	tcpHeadSize = 256
	// tcpMaxPadding is how many bytes an Ethernet frame adds to an IPv4 packet
	// of 40 bytes to reach its least length.
	tcpMaxPadding = 6
)

// tcpHalf puts the segments of one direction in order.
//
// A segment that ends the connection does not end the inspection: it may have
// been made not to reach the other end, by a TTL that is too low or a number
// the receiver does not accept. What follows it is read all the same.
type tcpHalf struct {
	known  bool   // next is known: the SYN was seen
	lost   bool   // data came without a SYN before it, so its place is not known
	read   bool   // data was handed on
	next   uint32 // the sequence number of the byte to hand on next
	first  uint32 // that of the first byte
	acked  uint32 // that of the byte the receiver has asked for next
	ended  bool   // a FIN was seen
	reset  bool   // a RST was seen
	hole   tcpHole
	head   []byte // the first bytes, up to tcpHeadSize
	queue  []tcpSegment
	queued int // pages in queue
}

// tcpHole is where bytes are missing while later ones are here.
type tcpHole struct {
	at    uint32 // the number of the first
	open  bool   // the receiver lacks them too
	asked bool   // and asks for them, as it does whenever later ones reach it
	left  bool   // they were given up here
}

type tcpSegment struct {
	seq  uint32
	data []byte
}

func (s *tcpSegment) pages() int {
	return len(s.data)/tcpPageSize + 1
}

// tcpEvents is what a segment shows besides its data.
type tcpEvents struct {
	gap       bool // bytes the receiver was still to get were given up waiting for
	rewritten bool // a byte was sent again with another value
}

// tcpReader is told what a segment brings. Both functions return false when the
// reader wants no more of the stream.
type tcpReader struct {
	// deliver takes the data that is now in order, or an end without data. start
	// is true for the first data of the direction, and skip is how much was left
	// out before it, -1 when that is not known.
	deliver func(start, end bool, skip int, data []byte) bool
	// note takes what the segment showed, before the data
	note func(tcpEvents) bool
}

// open sets the number of the first byte.
func (h *tcpHalf) open(seq uint32) {
	h.known, h.next, h.first, h.acked = true, seq, seq, seq
}

// acknowledge takes the number that the receiver of this direction sent. alone
// tells that it sent nothing else: an answer to what has just reached it.
func (h *tcpHalf) acknowledge(ack uint32, alone bool) {
	if !h.known {
		return
	}
	if int32(ack-h.acked) > 0 {
		h.acked = ack
	}
	if h.hole.open && int32(ack-h.hole.at) > 0 {
		h.hole.open = false
	}
	if h.hole.open && alone && ack == h.hole.at {
		h.hole.asked = true
	}
}

// add takes a segment. pages is how many pages its direction may have waiting.
func (h *tcpHalf) add(tcp *layers.TCP, pages int, r tcpReader) {
	seq, data, end := tcp.Seq, tcp.Payload, tcp.FIN || tcp.RST
	h.ended = h.ended || tcp.FIN
	h.reset = h.reset || tcp.RST
	if tcp.SYN {
		seq++
		if !h.known {
			h.open(seq)
		}
	}
	if !h.known {
		if len(data) == 0 {
			return
		}
		// The connection was there before the inspection
		skip := -1
		if h.lost {
			skip = 0
		}
		h.lost = true
		r.deliver(false, end, skip, data)
		return
	}
	ahead := int32(seq - h.next)
	if isNoData(tcp, ahead) {
		data = nil
	}
	if ahead > 0 {
		if len(data) == 0 {
			return
		}
		if len(h.queue) == 0 && !(h.hole.left && h.hole.open) {
			h.hole = tcpHole{at: h.next, open: int32(h.acked-h.next) <= 0}
		}
		if h.hold(seq, data) && !r.note(tcpEvents{rewritten: true}) {
			return
		}
		if h.queued <= pages {
			return
		}
		// Too much is waiting: go on without what is missing. Nobody held it
		// back when the receiver has asked for what follows it: it went past the
		// inspection unseen. Farther on it is no sign either, since so much waits
		// behind every segment that a fast transfer loses.
		if h.next-h.first < tcpHeadSize && int32(h.acked-h.next) <= 0 && !r.note(tcpEvents{gap: true}) {
			return
		}
		if h.hole.at == h.next {
			h.hole.left = true
		}
		skip := int(h.queue[0].seq - h.next)
		h.next = h.queue[0].seq
		h.release(skip, r)
		return
	} else if ahead < 0 {
		if late := int32(h.hole.at - seq); h.hole.left && h.hole.open && late >= 0 && int(late) < len(data) {
			// What was given up comes after all, and nothing that waited behind it
			// had reached the receiver: it was sent for the inspection alone.
			decoys := !h.hole.asked
			h.hole = tcpHole{}
			if decoys && !r.note(tcpEvents{gap: true}) {
				return
			}
		}
		again := data[:min(len(data), int(-ahead))]
		if h.differs(seq, again) && !r.note(tcpEvents{rewritten: true}) {
			return
		}
		data = data[len(again):]
	}
	if len(data) == 0 {
		if end {
			r.deliver(false, true, 0, nil)
		}
		return
	}
	if h.differsQueued(h.next, data) && !r.note(tcpEvents{rewritten: true}) {
		return
	}
	more := r.deliver(!h.read, end, 0, data)
	h.took(data)
	if more {
		h.release(0, r)
	}
	if len(h.queue) > 0 && !h.hole.left {
		// The next hole. A receiver that lacks both asked for the first
		h.hole.at, h.hole.open = h.next, int32(h.acked-h.next) <= 0
	}
}

// isNoData tells whether what a segment carries is no part of the stream: the
// single byte below the next one that Windows sends to see whether the other
// side is still there, or the padding of a frame that a device on the way took
// for data, a few zeros on a segment that only acknowledges.
func isNoData(tcp *layers.TCP, ahead int32) bool {
	n := len(tcp.Payload)
	if ahead == -1 && n == 1 {
		return true
	}
	return n > 0 && n <= tcpMaxPadding && !tcp.PSH && len(bytes.Trim(tcp.Payload, "\x00")) == 0
}

// took moves on past data that was handed on, and keeps its beginning.
func (h *tcpHalf) took(data []byte) {
	if len(data) == 0 {
		return
	}
	h.read = true
	if at := h.next - h.first; at == uint32(len(h.head)) && at < tcpHeadSize {
		h.head = append(h.head, data[:min(len(data), tcpHeadSize-int(at))]...)
	}
	h.next += uint32(len(data))
}

// hold keeps a copy of a segment that came before its turn, in order. Of bytes
// that wait already, the ones that came first stay. It tells whether the ones
// sent again differ.
func (h *tcpHalf) hold(seq uint32, data []byte) (rewritten bool) {
	rewritten = h.differsQueued(seq, data)
	i := 0
	for ; i < len(h.queue) && len(data) > 0; i++ {
		q := &h.queue[i]
		if before := int32(q.seq - seq); before > 0 {
			// What lies before the waiting segment goes in front of it
			n := min(int(before), len(data))
			h.insert(i, seq, data[:n])
			i++
			seq, data = seq+uint32(n), data[n:]
			q = &h.queue[i]
		}
		if over := int32(q.seq + uint32(len(q.data)) - seq); over > 0 {
			n := min(int(over), len(data))
			seq, data = seq+uint32(n), data[n:]
		}
	}
	if len(data) > 0 {
		h.insert(len(h.queue), seq, data)
	}
	return rewritten
}

func (h *tcpHalf) insert(i int, seq uint32, data []byte) {
	s := tcpSegment{seq: seq, data: bytes.Clone(data)}
	h.queue = append(h.queue, tcpSegment{})
	copy(h.queue[i+1:], h.queue[i:])
	h.queue[i] = s
	h.queued += s.pages()
}

// release hands on the waiting segments whose turn has come. skip is what the
// first of them is told was left out.
func (h *tcpHalf) release(skip int, r tcpReader) {
	n := 0
	for ; n < len(h.queue); n++ {
		q := &h.queue[n]
		ahead := int32(q.seq - h.next)
		if ahead > 0 {
			break
		}
		h.queued -= q.pages()
		if int(-ahead) >= len(q.data) {
			continue // came again in the meantime
		}
		data := q.data[-ahead:]
		more := r.deliver(!h.read, false, skip, data)
		h.took(data)
		skip = 0
		if !more {
			n++
			break
		}
	}
	h.queue = append(h.queue[:0], h.queue[n:]...)
	if len(h.queue) == 0 {
		h.queue = nil
	}
}

// replaceable leaves out the bytes that the receiver has acknowledged. It keeps
// those whatever is sent in their place, which a keep-alive does with one byte
// of any value.
func (h *tcpHalf) replaceable(seq uint32, data []byte) (uint32, []byte) {
	n := max(0, min(int(int32(h.acked-seq)), len(data)))
	return seq + uint32(n), data[n:]
}

// differs compares bytes that are sent again with the ones that were handed on,
// as far as those are kept.
func (h *tcpHalf) differs(seq uint32, data []byte) bool {
	seq, data = h.replaceable(seq, data)
	at := int32(seq - h.first)
	if at < 0 { // a keep-alive names the byte before the first
		if int(-at) >= len(data) {
			return false
		}
		at, data = 0, data[-at:]
	}
	if int(at) >= len(h.head) {
		return false
	}
	n := min(len(data), len(h.head)-int(at))
	return !bytes.Equal(data[:n], h.head[at:int(at)+n])
}

// differsQueued compares bytes with the ones that wait already.
func (h *tcpHalf) differsQueued(seq uint32, data []byte) bool {
	seq, data = h.replaceable(seq, data)
	for i := range h.queue {
		q := &h.queue[i]
		from := int32(q.seq - seq) // where in data the waiting segment begins
		if from >= int32(len(data)) {
			break
		}
		a, b := data, q.data
		if from >= 0 {
			a = a[from:]
		} else if int(-from) < len(b) {
			b = b[-from:]
		} else {
			continue
		}
		n := min(len(a), len(b))
		if !bytes.Equal(a[:n], b[:n]) {
			return true
		}
	}
	return false
}
