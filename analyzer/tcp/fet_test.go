package tcp

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
)

func TestAveragePopCount(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want float32
	}{
		{name: "empty", want: 0},
		{name: "zero", data: []byte{0, 0}, want: 0},
		{name: "full", data: []byte{0xff}, want: 8},
		{name: "mixed", data: []byte{0x00, 0xff}, want: 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := averagePopCount(tt.data); got != tt.want {
				t.Fatalf("averagePopCount(%v) = %v, want %v", tt.data, got, tt.want)
			}
		})
	}
}

func TestContiguousPrintable(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		want int
	}{
		{name: "empty"},
		{name: "middle", data: []byte{0, 'a', 'b', 0, 'c'}, want: 2},
		{name: "end", data: []byte{'a', 0, 'b', 'c', 'd'}, want: 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := contiguousPrintable(tt.data); got != tt.want {
				t.Fatalf("contiguousPrintable(%v) = %d, want %d", tt.data, got, tt.want)
			}
		})
	}
}

// clientHello is the beginning of a real one, with random bytes for the rest.
func clientHello(n int) string {
	b := []byte("\x16\x03\x01\x00\x00\x01\x00\x00\x00\x03\x03" + randomBytes(5, 32) + "\x20" + randomBytes(6, n-44))
	binary.BigEndian.PutUint16(b[3:], uint16(n-5))
	binary.BigEndian.PutUint16(b[7:], uint16(n-9))
	return string(b)
}

// telegramInit opens a connection to Telegram as its clients do.
func telegramInit() string {
	b := []byte(randomBytes(7, 64))
	block, _ := aes.NewCipher(b[8:40])
	plain, key := append([]byte{}, b...), make([]byte, 64)
	copy(plain[56:], "\xee\xee\xee\xee")
	cipher.NewCTR(block, b[40:56]).XORKeyStream(key, plain)
	return string(b[:56]) + string(key[56:]) + randomBytes(8, 200)
}

func TestFETAnalyzer(t *testing.T) {
	r := func(seed uint64, n int) string { return randomBytes(seed, n) }
	tests := []struct {
		name string
		talk []say
		want map[string]any // properties, nil for one that is not there
	}{
		{
			name: "a proxy carrying HTTPS",
			talk: []say{{data: r(1, 600)}, {server: true, data: r(2, 1400)}, {server: true, data: r(3, 1200)}, {data: r(4, 150)}, {server: true, data: r(9, 400)}},
			want: map[string]any{"yes": true, "random": true, "nested": true},
		},
		{
			name: "a proxy carrying short messages",
			talk: []say{{data: r(1, 120)}, {server: true, data: r(2, 90)}, {data: r(4, 150)}, {server: true, data: r(9, 400)}},
			want: map[string]any{"yes": true, "random": true, "nested": false},
		},
		{
			name: "the answer has a length in front",
			talk: []say{{data: r(1, 600)}, {server: true, data: "\x01\x00" + r(2, 256)}},
			want: map[string]any{"yes": true, "random": false, "nested": nil},
		},
		{
			name: "the answer is text",
			talk: []say{{data: r(1, 600)}, {server: true, data: "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\nbad request, bad request"}},
			want: map[string]any{"yes": true, "random": false},
		},
		{
			name: "Telegram",
			talk: []say{{data: telegramInit()}, {server: true, data: r(2, 200)}},
			want: map[string]any{"yes": true, "telegram": true, "random": nil},
		},
		{
			name: "a TLS record that is none",
			talk: []say{{data: "\x16\x03\x01\x00\xa8\x01\x01" + r(1, 500)}, {server: true, data: r(2, 300)}},
			want: map[string]any{"yes": false, "random": false, "prefix": "tls"},
		},
		{
			name: "application data to begin with, on both sides",
			talk: []say{{data: "\x17\x03\x03\x40\x00" + r(1, 500)}, {server: true, data: "\x17\x03\x03\x40\x00" + r(2, 300)}},
			want: map[string]any{"prefix": "tls"},
		},
		{
			name: "HTTP that is none",
			talk: []say{{data: "POST " + r(1, 500)}, {server: true, data: r(2, 300)}},
			want: map[string]any{"prefix": "http"},
		},
		{
			name: "SSH that is none",
			talk: []say{{data: "SSH-2.0-" + r(1, 500)}, {server: true, data: r(2, 300)}},
			want: map[string]any{"prefix": "ssh"},
		},
		{
			name: "TLS",
			talk: []say{{data: clientHello(517)}, {server: true, data: "\x16\x03\x03\x00\x5a\x02\x00\x00\x56\x03\x03" + r(2, 80)}},
			want: map[string]any{"yes": false, "prefix": nil},
		},
		{
			name: "a ClientHello that random bytes answer",
			talk: []say{{data: clientHello(517)}, {server: true, data: r(2, 300)}},
			want: map[string]any{"yes": false, "random": false, "prefix": "tls"},
		},
		{
			name: "a ClientHello that an alert answers",
			talk: []say{{data: clientHello(517)}, {server: true, data: "\x15\x03\x03\x00\x02\x02\x28"}},
			want: map[string]any{"prefix": nil},
		},
		{
			name: "a ClientHello sent to a server that speaks plain HTTP",
			talk: []say{{data: clientHello(517)}, {server: true, data: "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\nbad request, bad request"}},
			want: map[string]any{"prefix": nil},
		},
		{
			name: "a ClientHello that a resumed session's short flight answers",
			talk: []say{{data: clientHello(517)}, {server: true, data: "\x16\x03\x03\x00\x7a\x02\x00\x00\x76\x03\x03" + r(2, 117) + "\x14\x03\x03\x00\x01\x01\x17\x03\x03\x00\x45" + r(3, 69)}},
			want: map[string]any{"prefix": nil},
		},
		{
			name: "application data to begin with, as the simulated proxy sends it",
			talk: []say{{data: "\x17\x03\x03\x08\x00" + r(1, 1443)}, {data: r(4, 605)}, {server: true, data: r(2, 2048)}},
			want: map[string]any{"yes": false, "prefix": "tls"},
		},
		{
			name: "HTTP with a body of random bytes",
			talk: []say{{data: "POST /u HTTP/1.1\r\nHost: a\r\n\r\n" + r(1, 500)}, {server: true, data: r(2, 300)}},
			want: map[string]any{"yes": false, "prefix": nil},
		},
		{
			name: "the server speaks first",
			talk: []say{{server: true, data: r(1, 300)}, {data: r(2, 300)}},
			want: map[string]any{"yes": nil, "random": nil},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := play((&FETAnalyzer{}).NewTCP(analyzer.TCPInfo{}, nil), new(time.Time), tt.talk)
			for k, want := range tt.want {
				if got[k] != want {
					t.Errorf("%s = %v, want %v (all: %v)", k, got[k], want, got)
				}
			}
		})
	}
}

// Random bytes are taken for what they are, nearly always. What is missed is
// made up for by the other streams to the same server.
func TestRandomIsRecognised(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for _, size := range []int{48, 50, 80, 200, 517, 1448, 20000} {
		missed, rounds := 0, 4000
		for range rounds {
			b := make([]byte, size)
			for i := range b {
				b[i] = byte(r.Uint32())
			}
			if !isFullyRandom(b) {
				missed++
			}
		}
		if share := float64(missed) / float64(rounds); share > 0.015 {
			t.Errorf("%d bytes: %.2f%% missed", size, 100*share)
		} else {
			t.Logf("%d bytes: %.2f%% missed", size, 100*share)
		}
	}
}

// The judgement holds however TCP cuts the data, and when segments were merged
// before the program saw them.
func TestFETSegments(t *testing.T) {
	bursts := []say{{data: randomBytes(1, 900)}, {server: true, data: randomBytes(2, 5000)}, {data: randomBytes(3, 200)}, {server: true, data: "x"}}
	for _, size := range []int{100, 536, 1448, 65000} {
		var talk []say
		for _, b := range bursts {
			for d := b.data; d != ""; {
				n := min(size, len(d))
				talk = append(talk, say{server: b.server, data: d[:n]})
				d = d[n:]
			}
		}
		got, _ := play((&FETAnalyzer{}).NewTCP(analyzer.TCPInfo{}, nil), new(time.Time), talk)
		if got["random"] != true || got["nested"] != true {
			t.Errorf("segments of %d bytes: %v", size, got)
		}
	}
}

func BenchmarkFETFirst(b *testing.B) {
	hello, answer := []byte(randomBytes(1, 600)), []byte(randomBytes(2, 1448))
	a := &FETAnalyzer{}
	b.ReportAllocs()
	for b.Loop() {
		s := a.NewTCP(analyzer.TCPInfo{}, nil)
		s.Feed(false, true, false, 0, hello)
		s.Feed(true, true, false, 0, answer)
	}
}
