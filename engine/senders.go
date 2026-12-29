package engine

import (
	"net/netip"
	"sync"
)

// sendersMax is how many addresses are counted apart. A house has fewer devices; what a device sends under
// more addresses than that is counted without a name.
const sendersMax = 256

// senders counts the packets that came in by the address that opened their stream, since it was last asked.
// When packets were lost because the program did not keep up, the address with the most is the one that
// sent the flood.
type senders struct {
	mu    sync.Mutex
	count map[netip.Addr]uint64
	total uint64
}

func (s *senders) add(a netip.Addr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.total++
	if s.count == nil {
		s.count = make(map[netip.Addr]uint64, 16)
	}
	if _, known := s.count[a]; known || len(s.count) < sendersMax {
		s.count[a]++
	}
}

// take returns the address with the most packets, its packets and all packets, and begins anew.
func (s *senders) take() (busiest string, packets, total uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var most netip.Addr
	for a, n := range s.count {
		if n > packets || n == packets && a.Less(most) {
			most, packets = a, n
		}
	}
	if packets > 0 {
		busiest = most.String()
	}
	total = s.total
	s.count, s.total = nil, 0
	return busiest, packets, total
}
