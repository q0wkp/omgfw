package tcp

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/q0wkp/omgfw/analyzer"
)

// TestRecordedPrograms feeds what the two ends of a program's session sent
// first. The file was made in a closed network from the programs' releases:
// name, c for the client or s for the server, and the payload.
func TestRecordedPrograms(t *testing.T) {
	tests := []struct {
		program  string
		analyzer analyzer.TCPAnalyzer
		want     analyzer.PropMap
	}{
		{"shadowsocks-aes256", &FETAnalyzer{}, analyzer.PropMap{"random": true, "nested": true}},
		{"vmess", &FETAnalyzer{}, analyzer.PropMap{"random": true, "nested": true}},
		{"obfs4-iat0", &FETAnalyzer{}, analyzer.PropMap{"random": true}},
		{"mtproto-proxy", &FETAnalyzer{}, analyzer.PropMap{"random": true, "telegram": nil}},
		{"telegram-direct", &FETAnalyzer{}, analyzer.PropMap{"random": nil, "telegram": true}},
		{"frp-plain", &FETAnalyzer{}, analyzer.PropMap{"random": nil, "prefix": nil}},
		{"ssh-interactive", &SSHAnalyzer{}, analyzer.PropMap{"hidden": nil}},
		{"ssh-other-banner", &SSHAnalyzer{}, analyzer.PropMap{"hidden": true}},
	}
	text, err := os.ReadFile("testdata/recorded.tsv")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.program, func(t *testing.T) {
			s := tt.analyzer.NewTCP(analyzer.TCPInfo{}, nil)
			got, found := analyzer.PropMap{}, false
			for _, line := range strings.Split(strings.TrimSpace(string(text)), "\n") {
				f := strings.Split(line, "\t")
				if f[0] != tt.program {
					continue
				}
				found = true
				data, err := hex.DecodeString(f[2])
				if err != nil {
					t.Fatal(err)
				}
				u, done := s.Feed(f[1] == "s", false, false, 0, data)
				if u != nil {
					for k, v := range u.M {
						got[k] = v
					}
				}
				if done {
					break
				}
			}
			if !found {
				t.Fatal("not in the recording")
			}
			for k, v := range tt.want {
				if got[k] != v {
					t.Errorf("%s is %v, want %v; all: %v", k, got[k], v, got)
				}
			}
		})
	}
}
