package engine

import (
	"net/netip"
	"testing"
)

func TestSendersBusiest(t *testing.T) {
	var s senders
	if from, n, total := s.take(); from != "" || n != 0 || total != 0 {
		t.Fatalf("nothing counted: %q %d %d", from, n, total)
	}
	flood, other := netip.MustParseAddr("10.77.0.9"), netip.MustParseAddr("10.77.0.4")
	for range 900 {
		s.add(flood)
	}
	for range 100 {
		s.add(other)
	}
	if from, n, total := s.take(); from != "10.77.0.9" || n != 900 || total != 1000 {
		t.Fatalf("got %q %d of %d", from, n, total)
	}
	if from, n, total := s.take(); from != "" || n != 0 || total != 0 {
		t.Fatalf("not begun anew: %q %d %d", from, n, total)
	}
}

// A device that sends under many addresses fills no memory: the addresses past the limit are counted without
// a name.
func TestSendersBounded(t *testing.T) {
	var s senders
	for i := range 100000 {
		s.add(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}))
	}
	if len(s.count) != sendersMax {
		t.Fatalf("%d addresses kept", len(s.count))
	}
	if _, n, total := s.take(); n != 1 || total != 100000 {
		t.Fatalf("got %d of %d", n, total)
	}
}
