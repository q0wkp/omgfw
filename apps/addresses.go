package apps

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

// Addresses tells what is known of servers' addresses.
type Addresses struct {
	single   map[netip.Addr][]addressEntry
	prefixes map[int]map[netip.Prefix][]addressEntry // by length
}

type addressEntry struct {
	sign  Sign
	until time.Time // zero: it does not end
}

func newAddresses() *Addresses {
	return &Addresses{
		single:   make(map[netip.Addr][]addressEntry),
		prefixes: make(map[int]map[netip.Prefix][]addressEntry),
	}
}

func (a *Addresses) add(address string, e addressEntry) error {
	p, err := parsePrefix(address)
	if err != nil {
		return err
	}
	if p.IsSingleIP() {
		a.single[p.Addr()] = append(a.single[p.Addr()], e)
		return nil
	}
	of := a.prefixes[p.Bits()]
	if of == nil {
		of = make(map[netip.Prefix][]addressEntry)
		a.prefixes[p.Bits()] = of
	}
	of[p] = append(of[p], e)
	return nil
}

// find returns what the address is a sign of. An address known by names of several applications, as those of a
// content network are, is a sign of none.
func (a *Addresses) find(addr netip.Addr, now time.Time) (Sign, bool) {
	s, found, several := a.of(a.single[addr], now)
	for bits, of := range a.prefixes {
		if found || several {
			break
		}
		if bits > addr.BitLen() {
			continue
		}
		if p, err := addr.Prefix(bits); err == nil {
			s, found, several = a.of(of[p], now)
		}
	}
	return s, found && !several
}

func (a *Addresses) of(entries []addressEntry, now time.Time) (s Sign, found, several bool) {
	for _, e := range entries {
		if !e.until.IsZero() && now.After(e.until) {
			continue
		}
		if e.sign.App == nil || found && e.sign.App != s.App {
			return Sign{}, true, true
		}
		if !found || e.sign.Own && !s.Own {
			s = e.sign
		}
		found = true
	}
	return s, found, false
}

// addressesCheck is how often the file of current addresses is looked at.
const addressesCheck = 2 * time.Second

// Current is a file of addresses that another program keeps up while this one runs: the answers devices got to
// their DNS queries, and lists fetched from outside. Its columns are address (or a prefix), then name (what was
// looked up) or app (an application's id), and until (seconds since 1970, empty when it does not end). The file is
// read again when it has changed; the program that writes it puts a whole new one in its place.
type Current struct {
	path   string
	tables *Tables
	failed func(error)

	mu   sync.Mutex
	next atomic.Int64 // when the file is looked at again
	size int64
	mod  time.Time
	now  atomic.Pointer[Addresses]
}

// NewCurrent returns the addresses of a file, which need not be there yet. failed is told of a file that cannot be
// read; the last one that could stays in use.
func NewCurrent(path string, tables *Tables, failed func(error)) *Current {
	c := &Current{path: path, tables: tables, failed: failed}
	c.now.Store(newAddresses())
	return c
}

// Address returns what a server's address is a sign of, by the file as it is now.
func (c *Current) Address(addr netip.Addr, now time.Time) (Sign, bool) {
	if wall := time.Now(); wall.UnixNano() >= c.next.Load() && c.mu.TryLock() {
		c.look()
		c.next.Store(wall.Add(addressesCheck).UnixNano())
		c.mu.Unlock()
	}
	return c.now.Load().find(addr.Unmap(), now)
}

func (c *Current) look() {
	info, err := os.Stat(c.path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err == nil && info.Size() == c.size && info.ModTime().Equal(c.mod) {
		return
	}
	var read *Addresses
	if err == nil {
		c.size, c.mod = info.Size(), info.ModTime()
		read, err = c.tables.readCurrent(c.path)
	}
	if err != nil {
		c.failed(err)
		return
	}
	c.now.Store(read)
}

// maxAnswers is how many addresses Answers keeps.
const maxAnswers = 1 << 16

// maxAnswerNames is how many names Answers keeps of one address. One with more is a content network's.
const maxAnswerNames = 8

// Answers is what the DNS answers that went by said of addresses.
type Answers struct {
	tables *Tables
	mu     sync.Mutex
	of     *simplelru.LRU[netip.Addr, []addressEntry]
}

func NewAnswers(tables *Tables) *Answers {
	of, _ := simplelru.NewLRU[netip.Addr, []addressEntry](maxAnswers, nil) // fails for a size below 1 only
	return &Answers{tables: tables, of: of}
}

// Learn takes an answer: name has the address until then.
func (a *Answers) Learn(addr netip.Addr, name string, until time.Time) {
	addr = addr.Unmap()
	e := addressEntry{until: until}
	if s, ok := a.tables.Name(name); ok {
		s.Source = SourceDNS
		e.sign = s
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	old, _ := a.of.Get(addr)
	for i := range old {
		if old[i].sign == e.sign {
			old[i].until = until
			return
		}
	}
	if len(old) < maxAnswerNames {
		a.of.Add(addr, append(old, e))
	}
}

// Address returns what a server's address is a sign of, by the answers.
func (a *Answers) Address(addr netip.Addr, now time.Time) (Sign, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	entries, ok := a.of.Get(addr.Unmap())
	if !ok {
		return Sign{}, false
	}
	s, found, several := (&Addresses{}).of(entries, now)
	return s, found && !several
}

func (t *Tables) readCurrent(path string) (*Addresses, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	read := newAddresses()
	err = readTable(f, []string{"address"}, func(r row) error {
		var e addressEntry
		if name := r.get("name"); name != "" {
			// A name that is no application's stays, without one: it makes the address one that others use too
			if s, ok := t.Name(name); ok {
				s.Source = SourceDNS
				e.sign = s
			}
		} else {
			app, ok := t.apps[r.get("app")]
			if !ok {
				return errors.New("neither a name nor the id of an application")
			}
			e.sign = Sign{ID: "address", App: app, Source: SourceAddress, Own: true, What: r.get("address")}
		}
		if s := r.get("until"); s != "" {
			n, err := strconv.ParseInt(s, 10, 64)
			if err != nil {
				return err
			}
			e.until = time.Unix(n, 0)
		}
		return read.add(r.get("address"), e)
	})
	return read, err
}
