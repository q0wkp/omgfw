package capture

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/q0wkp/omgfw/apps"

	"golang.org/x/net/publicsuffix"
)

const (
	// minAlike is how many connections have to begin alike before their form is proposed. Two may by chance.
	minAlike = 3
	// minFixed is how many bytes have to be the same in all of them.
	minFixed = 4
	// minHosts is how many names of one domain, all the application's, make the domain its own.
	minHosts = 3
	maxRuns  = 4
)

// Background is what connections without the application showed.
type Background struct {
	names   map[string]bool
	domains map[string]bool
	ja3     map[string]bool
	agents  map[string]bool
	firsts  map[string]first // by transport and first bytes
}

type first struct {
	udp  bool
	port uint16
	len  int
	up   []byte
}

func NewBackground(conns []*Conn) *Background {
	b := &Background{names: map[string]bool{}, domains: map[string]bool{}, ja3: map[string]bool{},
		agents: map[string]bool{}, firsts: map[string]first{}}
	for _, c := range conns {
		for _, name := range []string{c.Name, c.Looked} {
			if name = hostName(name); name != "" {
				b.names[name] = true
				b.domains[domainOf(name)] = true
			}
		}
		b.ja3[c.JA3] = true
		b.agents[product(c.Agent)] = true
		b.firsts[firstKey(c)] =
			first{udp: c.Transport == "udp", port: c.Server.Port(), len: c.UpLen, up: c.Up}
	}
	return b
}

func firstKey(c *Conn) string {
	return fmt.Sprint(c.Transport, c.Server.Port(), c.UpLen, " ") + string(c.Up)
}

// has tells whether the background showed the connection's server name too or, for one without a name, a connection
// that began the same.
func (b *Background) has(c *Conn) bool {
	if name := hostName(cmp.Or(c.Name, c.Looked)); name != "" {
		return b.names[name]
	}
	_, ok := b.firsts[firstKey(c)]
	return ok
}

// Row is a proposal: a row for names.tsv (Match is set) or for patterns.tsv.
type Row struct {
	Match string // exact or suffix
	What  string // the name, or the conditions
	Own   bool
	Conns int    // how many of the application's connections it holds for
	Note  string // what is to be looked at before it is taken
}

// Proposal is what a recording of one application gives.
type Proposal struct {
	Rows  []Row
	Conns int
	Same  int // of them, those that the background shows too
	// Left are the others that no row holds for.
	Left []*Conn
}

// Propose returns what the application's connections have that the background's have not. tables tells which names
// are known as another application's.
func Propose(conns []*Conn, background *Background, tables *apps.Tables) Proposal {
	p := Proposal{Conns: len(conns)}
	covered := make([]bool, len(conns))
	add := func(r Row, holds func(*Conn) bool) {
		for i, c := range conns {
			if holds(c) {
				covered[i] = true
				r.Conns++
			}
		}
		p.Rows = append(p.Rows, r)
	}
	hosts := make(map[string][]string) // by domain
	for _, c := range conns {
		name := hostName(cmp.Or(c.Name, c.Looked))
		if name == "" || background.names[name] {
			continue
		}
		if d := domainOf(name); !slices.Contains(hosts[d], name) {
			hosts[d] = append(hosts[d], name)
		}
	}
	for _, domain := range sorted(hosts) {
		own := !background.domains[domain]
		names := hosts[domain]
		slices.Sort(names)
		note := ""
		if s, ok := tables.Name(names[0]); ok {
			note = "known as " + s.App.Name
		}
		if own && len(names) >= minHosts {
			add(Row{Match: "suffix", What: domain, Own: true, Note: note}, func(c *Conn) bool {
				n := hostName(cmp.Or(c.Name, c.Looked))
				return n == domain || strings.HasSuffix(n, "."+domain)
			})
			continue
		}
		for _, name := range names {
			add(Row{Match: "exact", What: name, Own: own, Note: note}, func(c *Conn) bool {
				return hostName(cmp.Or(c.Name, c.Looked)) == name
			})
		}
	}
	ja3, agents := map[string]int{}, map[string]int{}
	for _, c := range conns {
		ja3[c.JA3]++
		agents[product(c.Agent)]++
	}
	for _, hash := range sorted(ja3) {
		if hash != "" && !background.ja3[hash] {
			add(Row{What: "ja3=" + hash}, func(c *Conn) bool { return c.JA3 == hash })
		}
	}
	for _, agent := range sorted(agents) {
		if len(agent) >= 5 && !background.agents[agent] && !strings.ContainsAny(agent, ",= \t") {
			add(Row{What: "agent=" + agent, Own: true, Note: "a common library's name is no sign"},
				func(c *Conn) bool { return product(c.Agent) == agent })
		}
	}
	for _, f := range forms(conns) {
		if !f.inBackground(background) {
			add(Row{What: f.conditions(), Own: f.fixed() >= 2*minFixed}, f.holds)
		}
	}
	for i, c := range conns {
		switch {
		case covered[i]:
		case background.has(c):
			p.Same++
		default:
			p.Left = append(p.Left, c)
		}
	}
	return p
}

// alike is what the first data of several connections have in common.
type alike struct {
	udp  bool
	port uint16 // 0 when it differs
	len  int    // 0 when it differs
	runs []run
}

type run struct {
	at    int
	bytes []byte
}

func (f *alike) fixed() (n int) {
	for _, r := range f.runs {
		n += len(r.bytes)
	}
	return n
}

func (f *alike) matches(udp bool, port uint16, length int, up []byte) bool {
	if udp != f.udp || f.port != 0 && port != f.port || f.len != 0 && length != f.len {
		return false
	}
	for _, r := range f.runs {
		if len(up) < r.at+len(r.bytes) || !bytes.Equal(up[r.at:r.at+len(r.bytes)], r.bytes) {
			return false
		}
	}
	return true
}

func (f *alike) holds(c *Conn) bool {
	return !c.Known && f.matches(c.Transport == "udp", c.Server.Port(), c.UpLen, c.Up)
}

func (f *alike) inBackground(b *Background) bool {
	for _, x := range b.firsts {
		if f.matches(x.udp, x.port, x.len, x.up) {
			return true
		}
	}
	return false
}

func (f *alike) conditions() string {
	parts := []string{"tcp"}
	if f.udp {
		parts[0] = "udp"
	}
	if f.port != 0 {
		parts = append(parts, fmt.Sprintf("port=%d", f.port))
	}
	if f.len != 0 {
		parts = append(parts, fmt.Sprintf("up.len=%d", f.len))
	}
	for _, r := range f.runs {
		parts = append(parts, fmt.Sprintf("up@%d=%s", r.at, hex.EncodeToString(r.bytes)))
	}
	return strings.Join(parts, " ")
}

// forms groups the connections of unknown protocols by how they begin, and those that begin differently by their
// length and port, and returns what each group has in common. The more connections a form holds for, the earlier it
// comes; one that says nothing beyond an earlier one is left out.
func forms(conns []*Conn) []*alike {
	groups := make(map[string][]*Conn)
	for _, c := range conns {
		if c.Known || len(c.Up) < minFixed {
			continue
		}
		for _, key := range []string{
			fmt.Sprint(c.Transport, " begins ", hex.EncodeToString(c.Up[:minFixed])),
			fmt.Sprint(c.Transport, " length ", c.UpLen, " port ", c.Server.Port()),
			fmt.Sprint(c.Transport, " length ", c.UpLen),
		} {
			groups[key] = append(groups[key], c)
		}
	}
	keys := sorted(groups)
	slices.SortStableFunc(keys, func(a, b string) int { return len(groups[b]) - len(groups[a]) })
	taken := make(map[*Conn]bool)
	var list []*alike
	for _, key := range keys {
		group := groups[key]
		servers := make(map[netip.AddrPort]bool)
		news := false
		for _, c := range group {
			servers[c.Server] = true
			news = news || !taken[c]
		}
		if len(group) < minAlike || !news {
			continue
		}
		f := common(group)
		if f.fixed() < minFixed || plain(f) {
			continue
		}
		for _, c := range group {
			taken[c] = true
		}
		list = append(list, f)
	}
	return list
}

func common(group []*Conn) *alike {
	f := &alike{udp: group[0].Transport == "udp", port: group[0].Server.Port(), len: group[0].UpLen}
	n := len(group[0].Up)
	same := bytes.Repeat([]byte{1}, n)
	for _, c := range group[1:] {
		if c.Server.Port() != f.port {
			f.port = 0
		}
		if c.UpLen != f.len {
			f.len = 0
		}
		n = min(n, len(c.Up))
		for i := range n {
			if c.Up[i] != group[0].Up[i] {
				same[i] = 0
			}
		}
	}
	for i := 0; i < n; i++ {
		j := i
		for j < n && same[j] == 1 {
			j++
		}
		if j-i >= 2 {
			f.runs = append(f.runs, run{at: i, bytes: group[0].Up[i:j]})
		}
		i = j
	}
	// The longest say the most
	slices.SortStableFunc(f.runs, func(a, b run) int { return len(b.bytes) - len(a.bytes) })
	f.runs = f.runs[:min(len(f.runs), maxRuns)]
	slices.SortFunc(f.runs, func(a, b run) int { return a.at - b.at })
	return f
}

// plain tells that the common bytes are padding: one value over and over.
func plain(f *alike) bool {
	seen := make(map[byte]bool)
	for _, r := range f.runs {
		for _, b := range r.bytes {
			seen[b] = true
		}
	}
	return len(seen) < 2
}

// hostName returns a name in the form the tables have, empty for an address and for the local network's names.
func hostName(name string) string {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if _, err := netip.ParseAddr(name); err == nil || !strings.Contains(name, ".") || strings.HasSuffix(name, ".local") ||
		strings.HasSuffix(name, ".arpa") {
		return ""
	}
	return name
}

func domainOf(name string) string {
	if d, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil {
		return d
	}
	return name
}

// product is the first name in a User-Agent, without its version.
func product(agent string) string {
	name, _, _ := strings.Cut(agent, "/")
	name, _, _ = strings.Cut(name, " ")
	return name
}

func sorted[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
