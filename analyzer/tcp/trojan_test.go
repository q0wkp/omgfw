package tcp

import "testing"

func TestTrojanStreamLeavesNonTLS(t *testing.T) {
	tests := []struct {
		name     string
		rev      bool
		data     []byte
		wantDone bool
	}{
		{name: "client TLS record", data: []byte{0x16, 0x03, 0x01, 0x02, 0x00, 0x01}},
		{name: "client plain text", data: []byte("GET / HTTP/1.1\r\n"), wantDone: true},
		{name: "client short data", data: []byte{0x16, 0x03}, wantDone: true},
		{name: "server speaks first", rev: true, data: []byte{0x16, 0x03, 0x03, 0x00, 0x31, 0x02}, wantDone: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := newTrojanStream(nil)
			u, done := s.Feed(tt.rev, false, false, 0, tt.data)
			if u != nil || done != tt.wantDone {
				t.Fatalf("update = %v, done = %t; want no update, done = %t", u, done, tt.wantDone)
			}
		})
	}
}
