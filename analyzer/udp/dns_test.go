package udp

import (
	"encoding/binary"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/q0wkp/omgfw/analyzer"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func dnsQuery(t *testing.T, answers int, names ...string) string {
	t.Helper()
	m := &layers.DNS{ID: 7, RD: true, QR: answers > 0}
	for _, n := range names {
		m.Questions = append(m.Questions,
			layers.DNSQuestion{Name: []byte(n), Type: layers.DNSTypeA, Class: layers.DNSClassIN})
	}
	for i := range answers {
		m.Answers = append(m.Answers, layers.DNSResourceRecord{
			Name: []byte(names[0]), Type: layers.DNSTypeA, Class: layers.DNSClassIN, IP: []byte{192, 0, 2, byte(i)},
		})
	}
	buf := gopacket.NewSerializeBuffer()
	if err := m.SerializeTo(buf, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		t.Fatal(err)
	}
	return string(buf.Bytes())
}

func overTCP(message string) string {
	return string(binary.BigEndian.AppendUint16(nil, uint16(len(message)))) + message
}

func questionNames(m analyzer.PropMap) (names []string) {
	questions, _ := m["questions"].([]analyzer.PropMap)
	for _, q := range questions {
		names = append(names, q["name"].(string))
	}
	return names
}

// Queries over TCP are read however they are cut, several in one segment, and
// also when they are padded to more than is kept.
func TestDNSOverTCP(t *testing.T) {
	first, second := dnsQuery(t, 0, "one.example.com"), dnsQuery(t, 0, "two.example.com")
	padded := first + strings.Repeat("\x00", 60_000)
	for name, tt := range map[string]struct {
		data string
		want []string
	}{
		"one":          {overTCP(first), []string{"one.example.com"}},
		"two together": {overTCP(first) + overTCP(second), []string{"one.example.com", "two.example.com"}},
		"padded":       {overTCP(padded), []string{"one.example.com"}},
		"after padded": {overTCP(padded) + overTCP(second), []string{"one.example.com", "two.example.com"}},
	} {
		for _, size := range []int{1, 7, 1400, 100_000} {
			t.Run(fmt.Sprintf("%s, in pieces of %d", name, size), func(t *testing.T) {
				s := (&DNSAnalyzer{}).NewTCP(analyzer.TCPInfo{}, nil)
				var got []string
				for at := 0; at < len(tt.data); at += size {
					u, done := s.Feed(false, at == 0, false, 0, []byte(tt.data[at:min(at+size, len(tt.data))]))
					if done {
						t.Fatalf("given up at byte %d", at)
					}
					if u != nil {
						got = append(got, questionNames(u.M)...)
					}
				}
				if !reflect.DeepEqual(got, tt.want) {
					t.Fatalf("read %q, want %q", got, tt.want)
				}
			})
		}
	}
}

// The first bytes of other protocols read as a length too.
func TestDNSOverTCPGivesUp(t *testing.T) {
	for name, tt := range map[string]struct {
		rev  bool
		data string
	}{
		"TLS":                      {false, "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03abc"},
		"HTTP":                     {false, "GET / HTTP/1.1\r\n"},
		"an answer of the client":  {false, overTCP(dnsQuery(t, 1, "example.com"))},
		"a question of the server": {true, overTCP(dnsQuery(t, 0, "example.com"))},
		"two questions":            {false, overTCP(dnsQuery(t, 0, "a.example", "b.example"))},
	} {
		t.Run(name, func(t *testing.T) {
			s := (&DNSAnalyzer{}).NewTCP(analyzer.TCPInfo{}, nil)
			if u, done := s.Feed(tt.rev, true, false, 0, []byte(tt.data)); u != nil || !done {
				t.Fatalf("read %v, given up: %t", u, done)
			}
		})
	}
}

func TestDNSReadsFewRecords(t *testing.T) {
	for _, tt := range []struct{ answers, want int }{{3, 3}, {dnsMaxRecords, dnsMaxRecords}, {100, dnsMaxRecords}} {
		message := []byte(dnsQuery(t, tt.answers, "example.com"))
		before := string(message)
		m := parseDNSMessage(message)
		if answers, _ := m["answers"].([]analyzer.PropMap); len(answers) != tt.want || answers[0]["a"] != "192.0.2.0" {
			t.Errorf("of %d answers %d were read: %v", tt.answers, len(answers), answers)
		}
		if string(message) != before {
			t.Error("the packet was changed")
		}
	}
	m := parseDNSMessage([]byte("\x00\x01\x80\x00\xff\xff\x00\x00\x00\x00\x00\x00\x01a\x00\x00\x01\x00\x01"))
	if m != nil {
		t.Errorf("a message shorter than its counts was read as %v", m)
	}
}
