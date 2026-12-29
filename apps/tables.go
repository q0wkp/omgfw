// Package apps names the application a connection belongs to, by tables of what is known of applications: the names
// of their servers, their servers' addresses, and the form of what they send. The tables are data (package data, and
// directories a configuration names); this package reads them and answers for one sign at a time. What the signs of
// a device say together is Tracker's.
package apps

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/q0wkp/omgfw/apps/data"
)

// App is an application.
type App struct {
	ID   string
	Name string
	Kind string // vpn, accelerator, remote, chat, social, game, video, audio, mail; empty when it is none of them
}

// Source is what a sign was read from.
type Source string

const (
	SourceName    Source = "name"    // a server's name that the connection itself carried
	SourceDNS     Source = "dns"     // the name the device looked up to get the address
	SourceAddress Source = "address" // the address is known as the application's
	SourceForm    Source = "form"    // the form of the first bytes
	SourceJA3     Source = "ja3"     // the TLS stack
	SourceAgent   Source = "agent"   // the User-Agent of plain HTTP
)

// Sign is one thing seen of an application.
type Sign struct {
	ID     string // of the table's row
	App    *App
	Source Source
	// Own tells that nothing else is known to have it. A sign that is not has been seen with this application
	// alone, but on ground it shares: a name below somebody's domain, a common TLS library.
	Own  bool
	What string // the name, the address or the fingerprint
}

func (s Sign) String() string {
	return string(s.Source) + ":" + s.What
}

// Tables is what is known of applications. It does not change once it is made.
type Tables struct {
	apps   map[string]*App
	exact  map[string]Sign
	suffix map[string]Sign
	ja3    map[string][]Sign
	agents []agentSign
	forms  []form
	addrs  *Addresses
}

type agentSign struct {
	text string
	sign Sign
}

// form is what the first data of a connection has to be. Only what is set has to hold.
type form struct {
	sign   Sign
	udp    bool
	port   uint16
	minLen int // of the client's first data
	maxLen int
	up     []piece
	down   []piece
	within [][]byte // somewhere in the client's first data
}

type piece struct {
	at    int
	bytes []byte
}

func (f *form) needsDown() bool { return len(f.down) > 0 }

func hasPieces(pieces []piece, data []byte) bool {
	for _, p := range pieces {
		if len(data) < p.at+len(p.bytes) || string(data[p.at:p.at+len(p.bytes)]) != string(p.bytes) {
			return false
		}
	}
	return true
}

var loadBuiltin = sync.OnceValues(func() (*Tables, error) { return Load(nil) })

// Builtin returns the tables that come with the program.
func Builtin() (*Tables, error) {
	return loadBuiltin()
}

// Load reads the tables that come with the program and then those of dirs, each a directory with any of the files
// apps.tsv, names.tsv, patterns.tsv and addresses.tsv. A row of a later table for the same name takes the place of
// an earlier one, and a table may add to an application of another.
func Load(dirs []string) (*Tables, error) {
	t := &Tables{
		apps: make(map[string]*App), exact: make(map[string]Sign), suffix: make(map[string]Sign),
		ja3: make(map[string][]Sign), addrs: newAddresses(),
	}
	if err := t.add(func(table string) (io.ReadCloser, error) { return data.Open(table) }); err != nil {
		return nil, err
	}
	for _, dir := range dirs {
		if _, err := os.Stat(dir); err != nil {
			return nil, err
		}
		if err := t.add(func(table string) (io.ReadCloser, error) { return os.Open(filepath.Join(dir, table+".tsv")) }); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Clean(dir), err)
		}
	}
	return t, nil
}

// Known is a server's name, and what it is a sign of.
type Known struct {
	Name  string
	Below bool // the names below it, too
	Sign  Sign
}

// Names returns every name in the tables, in order.
func (t *Tables) Names() []Known {
	list := make([]Known, 0, len(t.exact)+len(t.suffix))
	for name, s := range t.exact {
		list = append(list, Known{Name: name, Sign: s})
	}
	for name, s := range t.suffix {
		list = append(list, Known{Name: name, Below: true, Sign: s})
	}
	slices.SortFunc(list, func(a, b Known) int {
		if a.Below != b.Below {
			if a.Below {
				return 1
			}
			return -1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return list
}

func (t *Tables) add(open func(table string) (io.ReadCloser, error)) error {
	for _, table := range []struct {
		name    string
		columns []string
		row     func(r row) error
	}{
		{"apps", []string{"id", "name"}, t.addApp},
		{"names", []string{"id", "app", "match", "name"}, t.addName},
		{"patterns", []string{"id", "app", "conditions"}, t.addPattern},
		{"addresses", []string{"id", "app", "address"}, t.addAddress},
	} {
		f, err := open(table.name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		err = readTable(f, table.columns, table.row)
		_ = f.Close()
		if err != nil {
			return fmt.Errorf("%s.tsv: %w", table.name, err)
		}
	}
	return nil
}

func (t *Tables) addApp(r row) error {
	id, name := r.get("id"), r.get("name")
	if id == "" || name == "" {
		return errors.New("an application needs an id and a name")
	}
	if a, ok := t.apps[id]; ok {
		a.Name, a.Kind = name, r.get("kind")
		return nil
	}
	t.apps[id] = &App{ID: id, Name: name, Kind: r.get("kind")}
	return nil
}

func (t *Tables) sign(r row, source Source, what string) (Sign, error) {
	app, ok := t.apps[r.get("app")]
	if !ok {
		return Sign{}, fmt.Errorf("no application has the id %q", r.get("app"))
	}
	own := true
	switch s := r.get("sign"); s {
	case "own", "":
	case "part":
		own = false
	default:
		return Sign{}, fmt.Errorf("sign is %q, not own or part", s)
	}
	return Sign{ID: r.get("id"), App: app, Source: source, Own: own, What: what}, nil
}

func (t *Tables) addName(r row) error {
	name := plainName(r.get("name"))
	if name == "" {
		return errors.New("the name is empty")
	}
	s, err := t.sign(r, SourceName, name)
	if err != nil {
		return err
	}
	switch m := r.get("match"); m {
	case "exact":
		t.exact[name] = s
	case "suffix":
		t.suffix[name] = s
	default:
		return fmt.Errorf("match is %q, not exact or suffix", m)
	}
	return nil
}

func (t *Tables) addAddress(r row) error {
	s, err := t.sign(r, SourceAddress, r.get("address"))
	if err != nil {
		return err
	}
	return t.addrs.add(r.get("address"), addressEntry{sign: s})
}

// addPattern reads conditions that all have to hold, with spaces between them:
//
//	tcp, udp            the transport
//	port=N              the server's port
//	up.len=N, N-M       the length of the client's first data
//	up@N=HEX            those bytes at offset N of the client's first data
//	down@N=HEX          the same of the server's
//	up*=HEX             those bytes anywhere in the client's first data
//	ja3=HASH,HASH       one of these fingerprints (stands alone)
//	agent=TEXT,TEXT     one of these texts in the User-Agent of plain HTTP (stands alone)
func (t *Tables) addPattern(r row) error {
	conditions := strings.Fields(r.get("conditions"))
	if len(conditions) == 0 {
		return errors.New("no conditions")
	}
	if key, list, _ := strings.Cut(conditions[0], "="); key == "ja3" || key == "agent" {
		if len(conditions) > 1 {
			return fmt.Errorf("%s has to stand alone", key)
		}
		for _, v := range strings.Split(list, ",") {
			if v == "" {
				return fmt.Errorf("%s has an empty value", key)
			}
			s, err := t.sign(r, Source(key), v)
			if err != nil {
				return err
			}
			if key == "ja3" {
				t.ja3[v] = append(t.ja3[v], s)
			} else {
				t.agents = append(t.agents, agentSign{text: v, sign: s})
			}
		}
		return nil
	}
	s, err := t.sign(r, SourceForm, r.get("id"))
	if err != nil {
		return err
	}
	f := form{sign: s}
	transport := false
	for _, c := range conditions {
		if err := f.condition(c, &transport); err != nil {
			return fmt.Errorf("%q: %w", c, err)
		}
	}
	if !transport {
		return errors.New("neither tcp nor udp")
	}
	if len(f.up) == 0 && len(f.within) == 0 {
		return errors.New("nothing of the client's first data is given")
	}
	t.forms = append(t.forms, f)
	return nil
}

func (f *form) condition(c string, transport *bool) error {
	key, value, valued := strings.Cut(c, "=")
	where, offset, placed := strings.Cut(key, "@")
	switch {
	case !valued && (c == "tcp" || c == "udp"):
		f.udp, *transport = c == "udp", true
		return nil
	case key == "port":
		n, err := strconv.ParseUint(value, 10, 16)
		f.port = uint16(n)
		return err
	case key == "up.len":
		low, high, ranged := strings.Cut(value, "-")
		if !ranged {
			high = low
		}
		var err1, err2 error
		f.minLen, err1 = strconv.Atoi(low)
		f.maxLen, err2 = strconv.Atoi(high)
		return errors.Join(err1, err2)
	case key == "up*" || placed && (where == "up" || where == "down"):
		b, err := hex.DecodeString(value)
		if err != nil {
			return err
		}
		if len(b) < 2 {
			return errors.New("fewer than 2 bytes say nothing")
		}
		if !placed {
			f.within = append(f.within, b)
			return nil
		}
		n, err := strconv.Atoi(offset)
		if err != nil || n < 0 {
			return errors.New("not an offset")
		}
		if where == "up" {
			f.up = append(f.up, piece{n, b})
		} else {
			f.down = append(f.down, piece{n, b})
		}
		return nil
	}
	return errors.New("not a condition")
}

func plainName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// Name returns what the name of a server is a sign of. Of several entries that hold, the one that says the most of
// the name counts.
func (t *Tables) Name(name string) (Sign, bool) {
	name = plainName(name)
	s, ok := t.exact[name]
	for rest := name; !ok && rest != ""; {
		if s, ok = t.suffix[rest]; ok {
			break
		}
		_, rest, _ = strings.Cut(rest, ".")
	}
	s.What = name
	return s, ok
}

// JA3 returns what a TLS client's fingerprint is a sign of.
func (t *Tables) JA3(hash string) []Sign {
	return t.ja3[hash]
}

// Agent returns what the User-Agent of a request is a sign of.
func (t *Tables) Agent(agent string) (Sign, bool) {
	for _, a := range t.agents {
		if strings.Contains(agent, a.text) {
			return a.sign, true
		}
	}
	return Sign{}, false
}

// Len returns how many applications and names the tables have.
func (t *Tables) Len() (applications, names int) {
	return len(t.apps), len(t.exact) + len(t.suffix)
}

// row is one line of a table.
type row struct {
	columns map[string]int
	fields  []string
}

func (r row) get(column string) string {
	i, ok := r.columns[column]
	if !ok || i >= len(r.fields) {
		return ""
	}
	return strings.TrimSpace(r.fields[i])
}

// readTable reads tab-separated rows without quoting. The first line that is no comment names the columns.
func readTable(in io.Reader, columns []string, add func(row) error) error {
	var r row
	scan := bufio.NewScanner(in)
	for n := 1; scan.Scan(); n++ {
		line := scan.Text()
		if line == "" || line[0] == '#' {
			continue
		}
		fields := strings.Split(line, "\t")
		if r.columns == nil {
			r.columns = make(map[string]int, len(fields))
			for i, c := range fields {
				r.columns[strings.TrimSpace(c)] = i
			}
			for _, c := range columns {
				if _, ok := r.columns[c]; !ok {
					return fmt.Errorf("line %d: no column %q", n, c)
				}
			}
			continue
		}
		r.fields = fields
		if err := add(r); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
	}
	return scan.Err()
}

// parsePrefix reads an address or a prefix.
func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}
