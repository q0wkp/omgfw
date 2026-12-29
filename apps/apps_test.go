package apps

import (
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var start = time.Unix(1_700_000_000, 0)

// tablesOf loads tables with the given files after those of the program.
func tablesOf(t *testing.T, files map[string]string) (*Tables, error) {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return Load([]string{dir})
}

const testApps = "id\tname\tkind\nt1\tOne VPN\tvpn\nt2\tTwo\t\n"

func testTables(t *testing.T) *Tables {
	t.Helper()
	tables, err := tablesOf(t, map[string]string{
		"apps.tsv": testApps,
		"names.tsv": "id\tapp\tmatch\tname\tsign\n" +
			"x1\tt1\tsuffix\tone-api.example\town\nx2\tt1\texact\tone.shared.example\tpart\n" +
			"x3\tt2\tsuffix\tsub.one-api.example\town\nx4\tt1\tsuffix\tone-other.example\town\n",
		"patterns.tsv": "id\tapp\tconditions\tsign\n" +
			"q1\tt1\tudp port=1337 up.len=5-9 up@1=abcd\town\nq2\tt2\ttcp up@0=1122 down@0=3344\tpart\n" +
			"q3\tt2\ttcp up*=74776f61\town\nq4\tt1\tja3=aa,bb\tpart\nq5\tt2\tagent=TwoApp\t\n",
		"addresses.tsv": "id\tapp\taddress\tsign\ny1\tt1\t203.0.113.0/28\tpart\ny2\tt2\t2001:db8::1\t\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	return tables
}

func TestBuiltinTables(t *testing.T) {
	tables, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if n, names := tables.Len(); n < 900 || names < 10000 {
		t.Errorf("the program's tables hold %d applications and %d names", n, names)
	}
	seen := make(map[string]bool)
	for _, set := range []map[string]Sign{tables.exact, tables.suffix} {
		for name, s := range set {
			if seen[s.ID] {
				t.Errorf("the id %s is there twice, once for %s", s.ID, name)
			}
			seen[s.ID] = true
			if !strings.Contains(name, ".") {
				t.Errorf("%s: %q would hold for a whole top-level domain", s.ID, name)
			}
		}
	}
	if s, ok := tables.Name("node-7.nodes.gen4.ninja"); !ok || s.App.Name != "CyberGhost VPN" || !s.Own {
		t.Errorf("a CyberGhost server's name = %+v, %v", s, ok)
	}
	for _, name := range []string{"www.google.com", "www.apple.com", "example.com", "github.com", "cdn.jsdelivr.net"} {
		if s, ok := tables.Name(name); ok {
			t.Errorf("%s is taken for %s", name, s.App.Name)
		}
	}
}

func TestName(t *testing.T) {
	tables := testTables(t)
	for name, want := range map[string]string{
		"one-api.example": "x1", "A.b.One-Api.example.": "x1", "sub.one-api.example": "x3", "x.sub.one-api.example": "x3",
		"one.shared.example": "x2", "a.one.shared.example": "", "none-api.example": "", "example": "", "": "",
	} {
		if s, _ := tables.Name(name); s.ID != want {
			t.Errorf("Name(%q) = %q, want %q", name, s.ID, want)
		}
	}
}

func TestForms(t *testing.T) {
	tables := testTables(t)
	server := netip.MustParseAddrPort("198.51.100.7:1337")
	other := netip.MustParseAddrPort("198.51.100.7:1338")
	for _, tt := range []struct {
		name     string
		udp      bool
		server   netip.AddrPort
		up, down string
		upLen    int
		want     string
		more     bool
	}{
		{"all holds", true, server, "00abcd0000", "", 0, "q1", false},
		{"another port", true, other, "00abcd0000", "", 0, "", false},
		{"another transport", false, server, "00abcd0000", "", 0, "", false},
		{"too long", true, server, "00abcd0000", "", 10, "", false},
		{"cut off before the bytes", true, server, "00ab", "", 5, "", false},
		{"waits for the server", false, server, "112200", "", 0, "", true},
		{"the server answers so", false, server, "112200", "334455", 0, "q2", false},
		{"the server answers otherwise", false, server, "112200", "3345", 0, "", false},
		{"somewhere within", false, other, "000074776f6100", "", 0, "q3", false},
		{"not told again at the answer", false, other, "000074776f6100", "3344", 0, "", false},
	} {
		f := First{UDP: tt.udp, Server: tt.server, Up: unhex(t, tt.up), Down: unhex(t, tt.down)}
		if f.UpLen = tt.upLen; f.UpLen == 0 {
			f.UpLen = len(f.Up)
		}
		signs, more := tables.Forms(f)
		var got []string
		for _, s := range signs {
			got = append(got, s.ID)
		}
		if strings.Join(got, " ") != tt.want || more != tt.more {
			t.Errorf("%s: Forms = %q, more %v; want %q, %v", tt.name, got, more, tt.want, tt.more)
		}
	}
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	if s == "" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTableMistakes(t *testing.T) {
	for want, files := range map[string]map[string]string{
		"no application has the id": {"names.tsv": "id\tapp\tmatch\tname\nx\tnone\texact\ta.example\n"},
		"not exact or suffix":       {"apps.tsv": testApps, "names.tsv": "id\tapp\tmatch\tname\nx\tt1\tglob\ta.example\n"},
		"not own or part":           {"apps.tsv": testApps, "names.tsv": "id\tapp\tmatch\tname\tsign\nx\tt1\texact\ta.b\tsure\n"},
		"no column":                 {"apps.tsv": "id\ttitle\nx\ty\n"},
		"neither tcp nor udp":       {"apps.tsv": testApps, "patterns.tsv": "id\tapp\tconditions\nx\tt1\tup@0=aabb\n"},
		"nothing of the client":     {"apps.tsv": testApps, "patterns.tsv": "id\tapp\tconditions\nx\tt1\tudp port=1\n"},
		"fewer than 2 bytes":        {"apps.tsv": testApps, "patterns.tsv": "id\tapp\tconditions\nx\tt1\tudp up@0=aa\n"},
		"has to stand alone":        {"apps.tsv": testApps, "patterns.tsv": "id\tapp\tconditions\nx\tt1\tja3=aa tcp\n"},
		"not a condition":           {"apps.tsv": testApps, "patterns.tsv": "id\tapp\tconditions\nx\tt1\ttcp size=4\n"},
		"addresses.tsv: line 2":     {"apps.tsv": testApps, "addresses.tsv": "id\tapp\taddress\nx\tt1\t1.2.3\n"},
	} {
		if _, err := tablesOf(t, files); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want an error with %q", err, want)
		}
	}
	if _, err := Load([]string{filepath.Join(t.TempDir(), "missing")}); err == nil {
		t.Error("a directory that is not there passed")
	}
}

func TestAddress(t *testing.T) {
	tables := testTables(t)
	for addr, want := range map[string]string{
		"203.0.113.9": "y1", "203.0.113.16": "", "::ffff:203.0.113.9": "y1", "2001:db8::1": "y2", "2001:db8::2": "",
	} {
		if s, _ := tables.Address(netip.MustParseAddr(addr), start); s.ID != want {
			t.Errorf("Address(%s) = %q, want %q", addr, s.ID, want)
		}
	}
}

func TestAnswers(t *testing.T) {
	a := NewAnswers(testTables(t))
	server, shared := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2")
	a.Learn(server, "x.one-api.example", start.Add(time.Hour))
	a.Learn(shared, "x.one-api.example", start.Add(time.Hour))
	a.Learn(shared, "www.example.org", start.Add(2*time.Hour))
	if s, ok := a.Address(server, start); !ok || s.App.ID != "t1" || s.Source != SourceDNS || s.What != "x.one-api.example" {
		t.Errorf("Address = %+v, %v", s, ok)
	}
	if _, ok := a.Address(server, start.Add(61*time.Minute)); ok {
		t.Error("an answer outlived its time")
	}
	if s, ok := a.Address(shared, start); ok {
		t.Errorf("an address that other names share is taken for %s", s.App.Name)
	}
}

func TestCurrent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "current.tsv")
	var failures []error
	c := NewCurrent(path, testTables(t), func(err error) { failures = append(failures, err) })
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(path+".new", []byte("address\tname\tapp\tuntil\n"+text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
		c.next.Store(0) // the file is looked at again now
	}
	find := func(addr string) string {
		s, _ := c.Address(netip.MustParseAddr(addr), start)
		if s.App == nil {
			return ""
		}
		return s.App.ID + " " + string(s.Source)
	}
	if got := find("198.51.100.1"); got != "" || len(failures) != 0 {
		t.Errorf("without a file: %q, %v", got, failures)
	}
	write("198.51.100.1\tx.one-api.example\t\t1700000060\n198.51.100.0/24\t\tt2\t\n198.51.100.3\twww.example.org\t\t\n")
	for addr, want := range map[string]string{
		"198.51.100.1": "t1 dns", "198.51.100.2": "t2 address", "198.51.100.3": "", "198.51.101.1": "",
	} {
		if got := find(addr); got != want {
			t.Errorf("%s is %q, want %q", addr, got, want)
		}
	}
	write("198.51.100.9\t\tt1\t\n")
	if got := find("198.51.100.9") + find("198.51.100.2"); got != "t1 address" {
		t.Errorf("after the file changed: %q", got)
	}
	write("198.51.100.9\t\tnobody\t\n")
	if got := find("198.51.100.9"); got != "t1 address" || len(failures) != 1 {
		t.Errorf("after a file with a mistake: %q, %v", got, failures)
	}
}

func TestTracker(t *testing.T) {
	tables := testTables(t)
	device, other := netip.MustParseAddr("192.168.1.2"), netip.MustParseAddr("192.168.1.3")
	name := func(n string) Sign {
		s, ok := tables.Name(n)
		if !ok {
			t.Fatal(n)
		}
		return s
	}
	ja3 := tables.JA3("aa")[0]
	form, _ := tables.Forms(First{UDP: true, Server: netip.MustParseAddrPort("198.51.100.7:1337"), Up: []byte{0, 0xab, 0xcd, 0, 0}, UpLen: 5})
	type step struct {
		from netip.Addr
		sign Sign
		at   time.Duration
		want string
	}
	for title, steps := range map[string][]step{
		"a name alone is not sure":            {{device, name("a.one-api.example"), 0, "t1"}},
		"nor are two names of one domain":     {{device, name("a.one-api.example"), 0, "t1"}, {device, name("b.one-api.example"), 1, "t1"}},
		"nor are names of two domains":        {{device, name("a.one-api.example"), 0, "t1"}, {device, name("one-other.example"), 1, "t1"}},
		"a shared domain does not add":        {{device, name("a.one-api.example"), 0, "t1"}, {device, name("one.shared.example"), 1, "t1"}},
		"a common TLS library says nothing":   {{device, ja3, 0, ""}},
		"but it does beside a name":           {{device, name("a.one-api.example"), 0, "t1"}, {device, ja3, 1, "t1 sure"}},
		"not beside another device's name":    {{device, name("a.one-api.example"), 0, "t1"}, {other, ja3, 1, ""}},
		"not beside a name of long ago":       {{device, name("a.one-api.example"), 0, "t1"}, {device, ja3, 11 * time.Minute, ""}},
		"not beside another application's":    {{device, name("sub.one-api.example"), 0, "t2"}, {device, ja3, 1, ""}},
		"a form of its own is sure by itself": {{device, form[0], 0, "t1 sure"}},
	} {
		tracker := NewTracker()
		for i, s := range steps {
			v, ok := tracker.Add(s.from, []Sign{s.sign}, start.Add(s.at))
			got := ""
			if ok {
				got = v.App.ID
				if v.Sure {
					got += " sure"
				}
			}
			if got != s.want {
				t.Errorf("%s: step %d gives %q, want %q", title, i, got, s.want)
			}
		}
	}
}

func TestTrackerIsBounded(t *testing.T) {
	tables, tracker := testTables(t), NewTracker()
	s, _ := tables.Name("a.one-api.example")
	addr := netip.MustParseAddr("10.0.0.0")
	for i := range maxDevices + 100 {
		addr = addr.Next()
		tracker.Add(addr, []Sign{s}, start.Add(time.Duration(i)*time.Second))
	}
	if n := len(tracker.devices); n != maxDevices {
		t.Errorf("%d devices are kept", n)
	}
	if tracker.devices[addr] == nil {
		t.Error("the newest device gave way")
	}
	for i := range 100 {
		s.ID = string(rune('a' + i))
		tracker.Add(addr, []Sign{s}, start.Add(time.Hour))
	}
	if n := len(tracker.devices[addr].signs); n != maxSigns {
		t.Errorf("%d signs of a device are kept", n)
	}
}
