package apps

import (
	"bytes"
	"net/netip"
	"time"
)

// First is what a connection began with.
type First struct {
	UDP    bool
	Server netip.AddrPort
	Up     []byte // the client's first data, as far as it was kept
	UpLen  int    // its whole length
	Down   []byte // the server's; nil until it came
}

// Forms returns the signs that the first data of a connection shows. more tells that others may follow once the
// server has answered. A form that asks for the server's data is looked at only when that is there, and one that
// does not only when it is not, so that each is told once.
func (t *Tables) Forms(f First) (signs []Sign, more bool) {
	for i := range t.forms {
		p := &t.forms[i]
		if p.udp != f.UDP || p.port != 0 && p.port != f.Server.Port() ||
			p.maxLen != 0 && (f.UpLen < p.minLen || f.UpLen > p.maxLen) || !hasPieces(p.up, f.Up) {
			continue
		}
		within := true
		for _, w := range p.within {
			within = within && bytes.Contains(f.Up, w)
		}
		switch {
		case !within:
		case !p.needsDown():
			if f.Down == nil {
				signs = append(signs, p.sign)
			}
		case f.Down == nil:
			more = true
		case hasPieces(p.down, f.Down):
			signs = append(signs, p.sign)
		}
	}
	return signs, more
}

// Address returns what a server's address is a sign of, by the tables.
func (t *Tables) Address(addr netip.Addr, now time.Time) (Sign, bool) {
	return t.addrs.find(addr.Unmap(), now)
}
