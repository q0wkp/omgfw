package tcp

import (
	"encoding/binary"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
)

type fuzzPiece struct {
	rev   bool
	pause time.Duration
	data  []byte
}

// fuzzPieces reads a stream from bytes: each piece of data is a byte whose
// lowest bit says which side sent it and whose others how long the pause before
// it was, its length in two bytes, and its contents.
func fuzzPieces(data []byte) (pieces []fuzzPiece) {
	for len(data) >= 3 {
		n := min(int(binary.BigEndian.Uint16(data[1:])), len(data)-3)
		pieces = append(pieces, fuzzPiece{data[0]&1 == 1, time.Duration(data[0]>>1) * 50 * time.Millisecond, data[3 : 3+n : 3+n]})
		data = data[3+n:]
	}
	return pieces
}

func fuzzTalk(talk ...say) (data []byte) {
	for _, t := range talk {
		head := byte(min(t.after/(50*time.Millisecond), 127)) << 1
		if t.server {
			head |= 1
		}
		data = append(data, head)
		data = binary.BigEndian.AppendUint16(data, uint16(len(t.data)))
		data = append(data, t.data...)
	}
	return data
}

// FuzzTCPAnalyzers gives a stream to every analyzer of TCP. Each has to live
// through it, as it came and with each piece cut in two, and leave the data as
// it is.
func FuzzTCPAnalyzers(f *testing.F) {
	f.Add([]byte{})
	f.Add(fuzzTalk(say{data: sshClientID}, say{server: true, data: sshServerID}, say{data: sshKex}, say{server: true, data: sshKex},
		say{server: true, data: "x", after: 3 * time.Second}, say{data: "y"}, say{server: true, data: "x"}, say{data: "y"}))
	f.Add(fuzzTalk(say{server: true, data: "Welcome\r\n"}, say{data: "SSH-"}, say{data: "2.0-"}, say{data: "x y\n"}))
	f.Add(fuzzTalk(say{data: clientHello(300)}, say{server: true, data: "\x16\x03\x03\x00\x10" + randomBytes(3, 16)}))
	f.Add(fuzzTalk(say{data: randomBytes(1, 200)}, say{server: true, data: randomBytes(2, 200)}, say{data: randomBytes(4, 90)}))
	f.Add(fuzzTalk(say{data: telegramInit()}, say{server: true, data: randomBytes(2, 90)}))
	f.Add(fuzzTalk(say{data: "\x16\x03\x01\x02\x00" + randomBytes(1, 200)}, say{server: true, data: randomBytes(2, 200)}))
	f.Add(fuzzTalk(say{data: "\x05\x01\x00"}, say{server: true, data: "\x05\x00"}, say{data: "\x05\x01\x00\x03\x01a\x00\x50"}))
	f.Add(fuzzTalk(say{data: "GET / HTTP/1.1\r\nHost: a.example\r\n\r\n"}, say{server: true, data: "HTTP/1.1 200 OK\r\n\r\n"}))
	names, _ := filepath.Glob("testdata/tlsproxy/*")
	for i, name := range names {
		if i%8 != 0 {
			continue // a seed of each kind is enough
		}
		var talk []say
		for _, s := range readRecording(f, name)[:1] {
			revs, data := s.segments(1400)
			for i := range min(len(data), 12) {
				talk = append(talk, say{server: revs[i], data: string(data[i])})
			}
		}
		f.Add(fuzzTalk(talk...))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		pieces := fuzzPieces(data)
		clock := time.Unix(1_800_000_000, 0)
		now := func() time.Time { return clock }
		for _, a := range []analyzer.TCPAnalyzer{
			&FETAnalyzer{}, &HTTPAnalyzer{}, &SocksAnalyzer{}, &SSHAnalyzer{Now: now}, &StreamAnalyzer{}, &TLSAnalyzer{},
			&TLSProxyAnalyzer{now: now}, &TrojanAnalyzer{},
		} {
			for _, cut := range []bool{false, true} {
				st := a.NewTCP(analyzer.TCPInfo{SrcIP: net.IPv4(10, 77, 0, 50), DstIP: net.IPv4(198, 51, 100, 10)}, nil)
				feed(t, a.Name(), st, &clock, pieces, cut)
				st.Close(false)
			}
		}
	})
}

func feed(t *testing.T, name string, st analyzer.TCPStream, clock *time.Time, pieces []fuzzPiece, cut bool) {
	begun := [2]bool{}
	for i, p := range pieces {
		*clock = clock.Add(p.pause)
		side := 0
		if p.rev {
			side = 1
		}
		parts := [][]byte{p.data}
		if n := len(p.data) / 2; cut && n > 0 {
			parts = [][]byte{p.data[:n:n], p.data[n:]}
		}
		for _, part := range parts {
			before := string(part)
			_, done := st.Feed(p.rev, !begun[side], false, 0, part)
			begun[side] = true
			if string(part) != before {
				t.Fatalf("%s changed piece %d", name, i)
			}
			if done {
				return
			}
		}
	}
}
