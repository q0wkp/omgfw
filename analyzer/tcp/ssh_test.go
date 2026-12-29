package tcp

import (
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
)

// say is data of one side, after a pause.
type say struct {
	server bool
	data   string
	after  time.Duration
}

// play feeds a conversation to a stream and returns the properties it leaves,
// and after how many pieces of data it was done, 0 when it was not.
func play(s analyzer.TCPStream, clock *time.Time, talk []say) (m analyzer.PropMap, doneAfter int) {
	m = analyzer.PropMap{}
	said := [2]bool{}
	for i, t := range talk {
		*clock = clock.Add(t.after)
		side := 0
		if t.server {
			side = 1
		}
		u, done := s.Feed(t.server, !said[side], false, 0, []byte(t.data))
		said[side] = true
		if u != nil {
			if u.Type == analyzer.PropUpdateReplace {
				m = analyzer.PropMap{}
			}
			for k, v := range u.M {
				m[k] = v
			}
		}
		if done {
			return m, i + 1
		}
	}
	return m, 0
}

func newSSH() (analyzer.TCPStream, *time.Time) {
	clock := time.Unix(1_800_000_000, 0)
	a := &SSHAnalyzer{Now: func() time.Time { return clock }}
	return a.NewTCP(analyzer.TCPInfo{}, nil), &clock
}

const (
	sshClientID = "SSH-2.0-OpenSSH_10.0p2 Debian-7\r\n"
	sshServerID = "SSH-2.0-dropbear_2025.88\r\n"
	sshKex      = "\x00\x00\x04\xdc\x05\x14 a cookie here \x00\x00\x00\xe6curve25519-sha256,ecdh-sha2-nistp256"
)

func byBytes(data string) (talk []say) {
	for i := range data {
		talk = append(talk, say{data: data[i : i+1]})
	}
	return talk
}

func TestSSHIdentification(t *testing.T) {
	client := analyzer.PropMap{"protocol": "2.0", "software": "OpenSSH_10.0p2", "comments": "Debian-7"}
	server := analyzer.PropMap{"protocol": "2.0", "software": "dropbear_2025.88"}
	both := analyzer.PropMap{"client": client, "server": server}
	banner := strings.Repeat(strings.Repeat("Welcome. ", 100)+"\r\n", 60) // 54 KB
	tests := []struct {
		name string
		talk []say
		want analyzer.PropMap
		done bool
	}{
		{name: "server first", talk: []say{{server: true, data: sshServerID}, {data: sshClientID}}, want: both},
		{name: "client first", talk: []say{{data: sshClientID}, {server: true, data: sshServerID}}, want: both},
		{name: "in pieces", talk: []say{
			{data: sshClientID[:3]}, {data: sshClientID[3:9]}, {data: sshClientID[9:]}, {server: true, data: sshServerID},
		}, want: both},
		{name: "a byte at a time, before the server says anything", talk: append(byBytes(sshClientID), say{server: true, data: sshServerID}), want: both},
		{name: "a line that begins like one and never ends", talk: []say{
			{data: "SSH-" + strings.Repeat("a", 40000)}, {data: strings.Repeat("a", 40000)},
		}, want: analyzer.PropMap{}, done: true},
		{name: "with the key exchange behind it", talk: []say{
			{data: sshClientID + sshKex}, {server: true, data: sshServerID + sshKex},
		}, want: both},
		{name: "long banner before", talk: []say{
			{server: true, data: banner[:30000]}, {server: true, data: banner[30000:] + sshServerID}, {data: sshClientID},
		}, want: both},
		{name: "binary junk before the server's", talk: []say{
			{data: sshClientID}, {server: true, data: strings.Repeat("\x01\xfe", 700)},
			{server: true, data: strings.Repeat("\x01\xfe", 700)}, {server: true, data: "x"}, {server: true, data: "y"},
			{server: true, data: "\n" + sshServerID},
		}, want: both},
		{name: "no identification", talk: []say{
			{server: true, data: sshKex}, {data: sshKex},
		}, want: analyzer.PropMap{"hidden": true}},
		{name: "another protocol's greeting in its place", talk: []say{
			{server: true, data: "* OK IMAP4 ready\r\n"}, {data: "a1 CAPABILITY\r\n"}, {server: true, data: sshKex}, {data: sshKex},
		}, want: analyzer.PropMap{"hidden": true}},
		{name: "a client that hides from a server that does not", talk: []say{
			{server: true, data: sshServerID}, {data: "GET / HTTP/1.1\r\n\r\n"}, {data: sshKex},
		}, want: analyzer.PropMap{"server": server, "hidden": true}},
		{name: "HTTP", talk: []say{{data: "GET / HTTP/1.1\r\n\r\n"}}, want: analyzer.PropMap{}, done: true},
		{name: "SMTP", talk: []say{
			{server: true, data: "220 mail.example.com ESMTP\r\n"}, {data: "EHLO me\r\n"}, {server: true, data: "250 ok\r\n"},
			{data: "MAIL FROM:<a@example.com>\r\n"}, {server: true, data: "250 ok\r\n"}, {data: "RCPT TO:<b@example.com>\r\n"},
			{server: true, data: "250 ok\r\n"}, {data: "DATA\r\n"},
		}, want: analyzer.PropMap{}, done: true},
		{name: "text without an end", talk: []say{
			{server: true, data: strings.Repeat("a", 40000)}, {server: true, data: strings.Repeat("a", 40000)},
		}, want: analyzer.PropMap{}, done: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, clock := newSSH()
			got, doneAfter := play(s, clock, tt.talk)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %v, want %v", got, tt.want)
			}
			if (doneAfter > 0) != tt.done {
				t.Errorf("done after %d pieces, want done %t", doneAfter, tt.done)
			}
		})
	}
}

func TestSSHReverse(t *testing.T) {
	const quick, pause = 20 * time.Millisecond, 3 * time.Second
	opened := []say{{data: sshClientID}, {server: true, data: sshServerID, after: quick}, {data: "login", after: quick}}
	// exchange is one side speaking after a pause and the other answering, n times back and forth
	exchange := func(serverFirst bool, n int) (talk []say) {
		for i := range n {
			after := quick
			if i == 0 {
				after = pause
			}
			talk = append(talk, say{server: serverFirst, data: "x", after: after}, say{server: !serverFirst, data: "y", after: quick})
		}
		return talk
	}
	repeat := func(talk []say, n int) (all []say) {
		for range n {
			all = append(all, talk...)
		}
		return all
	}
	tests := []struct {
		name string
		talk []say
		want bool
	}{
		{name: "somebody works in the client's machine", talk: exchange(true, sshReverseTurns), want: true},
		{name: "in several exchanges", talk: repeat(exchange(true, 4), 2), want: true},
		{name: "somebody works in the server", talk: repeat(exchange(false, 10), 10)},
		{name: "the server asks whether the client is there", talk: repeat(exchange(true, 1), 100)},
		{name: "the same, and then for new keys", talk: append(repeat(exchange(true, 1), 100), exchange(true, 3)...)},
		{name: "the server asks for new keys, twice an hour", talk: repeat(exchange(true, 3), 2)},
		{
			name: "a command ends after a while, and its user holds a key down",
			talk: append(
				[]say{{server: true, data: "$ ", after: pause}, {data: "k", after: 300 * time.Millisecond}},
				exchange(true, 30)[1:]...,
			),
		},
		{name: "a command prints for a long time", talk: repeat([]say{{server: true, data: "line", after: pause}}, 100)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, clock := newSSH()
			m, _ := play(s, clock, append(append([]say{}, opened...), tt.talk...))
			if got := m["reverse"] == true; got != tt.want {
				t.Errorf("reverse = %t, want %t", got, tt.want)
			}
		})
	}
}

func BenchmarkSSHSession(b *testing.B) {
	s, _ := newSSH()
	s.Feed(false, true, false, 0, []byte(sshClientID))
	s.Feed(true, true, false, 0, []byte(sshServerID))
	data := make([]byte, 1448)
	b.ReportAllocs()
	for b.Loop() {
		s.Feed(true, false, false, 0, data)
	}
}

// randomBytes are the same in every run.
func randomBytes(seed uint64, n int) string {
	r := rand.New(rand.NewPCG(seed, 1))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return string(b)
}
