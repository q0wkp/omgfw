package udp

import (
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/q0wkp/omgfw/analyzer"
)

// recorded reads what the two ends of a program's session sent first. The files
// were made in a closed network from the programs' releases: name, c for the
// client or s for the server, and the payload.
func recorded(t *testing.T, file string) map[string][]packet {
	t.Helper()
	text, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	sessions := map[string][]packet{}
	for _, line := range strings.Split(strings.TrimSpace(string(text)), "\n") {
		f := strings.Split(line, "\t")
		data, err := hex.DecodeString(f[2])
		if err != nil {
			t.Fatal(err)
		}
		sessions[f[0]] = append(sessions[f[0]], packet{f[1] == "s", data})
	}
	return sessions
}

func TestRecordedPrograms(t *testing.T) {
	type udp = analyzer.UDPAnalyzer
	type tcp = analyzer.TCPAnalyzer
	tests := []struct {
		program  string
		analyzer analyzer.Analyzer
		key      string
		want     any
	}{
		{"amneziawg-1.0", &AmneziaWGAnalyzer{}, "confirmed", true},
		{"openvpn-udp-none", &OpenVPNAnalyzer{}, "handshake", "none"},
		{"openvpn-udp-tls-auth", &OpenVPNAnalyzer{}, "handshake", "tls-auth"},
		{"openvpn-udp-tls-crypt", &OpenVPNAnalyzer{}, "handshake", "tls-crypt"},
		{"openvpn-udp-tls-crypt-v2", &OpenVPNAnalyzer{}, "handshake", "tls-crypt-v2"},
		{"openvpn-udp-none-scrambled", &OpenVPNAnalyzer{}, "handshake", "xor"},
		{"openvpn-tcp-tls-crypt", &OpenVPNAnalyzer{}, "handshake", "tls-crypt"},
		{"shadowsocks-aes256-udp", &FETAnalyzer{}, "yes", true},
		{"nebula", &TunnelAnalyzer{}, "proto", "nebula"},
		{"ike", &TunnelAnalyzer{}, "proto", "ike"},
		{"frp-plain", &TunnelAnalyzer{}, "proto", "frp"},
		{"bore", &TunnelAnalyzer{}, "proto", "bore"},
		{"rathole-plain", &TunnelAnalyzer{}, "proto", "rathole"},
		{"rathole-noise", &TunnelAnalyzer{}, "proto", "rathole"},
		{"gost-relay", &TunnelAnalyzer{}, "proto", "gost"},
		{"gost-socks5", &TunnelAnalyzer{}, "proto", "socks"},
	}
	sessions := recorded(t, "testdata/recorded.tsv")
	overTCP := map[string]bool{"openvpn-tcp-tls-crypt": true, "frp-plain": true, "bore": true, "rathole-plain": true,
		"rathole-noise": true, "gost-relay": true, "gost-socks5": true}
	for _, tt := range tests {
		t.Run(tt.program, func(t *testing.T) {
			packets := sessions[tt.program]
			if len(packets) == 0 {
				t.Fatal("not in the recording")
			}
			var m analyzer.PropMap
			if overTCP[tt.program] {
				m, _ = feedTCP(tt.analyzer.(tcp).NewTCP(analyzer.TCPInfo{}, nil), packets)
			} else {
				m, _ = feedUDP(tt.analyzer.(udp).NewUDP(analyzer.UDPInfo{}, nil), packets)
			}
			if m[tt.key] != tt.want {
				t.Errorf("got %v, want %s %v", m, tt.key, tt.want)
			}
			if confirmed, ok := m["confirmed"]; ok && confirmed != true {
				t.Errorf("the answer was not recognised: %v", m)
			}
		})
	}
}
