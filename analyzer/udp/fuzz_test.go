package udp

import (
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
)

// The fuzz targets below take a stream as bytes: each packet is a byte whose
// lowest bit says which side sent it and whose others how long the pause before
// it was, its length in two bytes, and its contents.

func fuzzPackets(data []byte) (packets []packet, pauses []time.Duration) {
	for len(data) >= 3 {
		n := min(int(binary.BigEndian.Uint16(data[1:])), len(data)-3)
		packets = append(packets, packet{rev: data[0]&1 == 1, data: data[3 : 3+n : 3+n]})
		pauses = append(pauses, time.Duration(data[0]>>1)*100*time.Millisecond)
		data = data[3+n:]
	}
	return packets, pauses
}

func fuzzBytes(packets ...packet) (data []byte) {
	for _, p := range packets {
		head := byte(0)
		if p.rev {
			head = 1
		}
		data = append(data, head)
		data = binary.BigEndian.AppendUint16(data, uint16(len(p.data)))
		data = append(data, p.data...)
	}
	return data
}

// addSeeds adds a stream of each protocol the analyzers know.
func addSeeds(f *testing.F) {
	f.Helper()
	f.Add([]byte{})
	f.Add(fuzzBytes(tunnelPackets(disguise{h: [4]uint32{1, 2, 3, 4}}, 0)...))
	f.Add(fuzzBytes(tunnelPackets(disguise{s1: 20, s2: 30, s4: 4, h: [4]uint32{5e8, 6e8, 7e8, 8e8}}, 3)...))
	for _, mode := range []string{openvpnPlain, openvpnAuth, openvpnCrypt, openvpnCryptV2} {
		f.Add(fuzzBytes(openvpnResets(mode, 20)...))
		f.Add(fuzzBytes(inRecords(openvpnResets(mode, 20), 7)...))
	}
	f.Add(fuzzBytes(scrambled(0x5a, 12)...))
	names, _ := filepath.Glob("testdata/quic-*.bin")
	for _, name := range names {
		if data, err := os.ReadFile(name); err == nil {
			f.Add(fuzzBytes(packet{data: data}, packet{rev: true, data: data}, packet{data: data}))
		}
	}
	// What a server and its client say with connection IDs of any length
	for _, n := range []int{0, 8, 20, 21, 255} {
		initial := append([]byte{0xc0, 0, 0, 0, 1, 0, byte(n)}, make([]byte, n)...)
		initial = append(initial, 0, 1, 0)
		short := append([]byte{0x40}, make([]byte, n+20)...)
		f.Add(fuzzBytes(packet{data: []byte{0xc0, 0, 0, 0, 1, 0, 0, 0, 1, 0}}, packet{rev: true, data: initial},
			packet{data: short}, packet{data: short}))
	}
}

func fuzzInfo(port uint16) analyzer.UDPInfo {
	return analyzer.UDPInfo{SrcIP: net.IPv4(10, 77, 0, 50), DstIP: net.IPv4(198, 51, 100, 10), SrcPort: 40000, DstPort: port}
}

// FuzzUDPAnalyzers gives a stream to every analyzer of UDP. Each has to live
// through it, leave the packets as they are, and take no notice of a stream it
// has said it is done with.
func FuzzUDPAnalyzers(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		packets, pauses := fuzzPackets(data)
		clock := time.Unix(1_800_000_000, 0)
		QUICProxyNow = func() time.Time { return clock }
		t.Cleanup(func() { QUICProxyNow = time.Now })
		for _, a := range []analyzer.UDPAnalyzer{
			&DNSAnalyzer{}, &OpenVPNAnalyzer{}, &WireGuardAnalyzer{}, &AmneziaWGAnalyzer{}, &FETAnalyzer{},
			&TunnelAnalyzer{}, &QUICAnalyzer{}, &QUICProxyAnalyzer{},
		} {
			// Twice, between other ports: some remember what a stream before said
			for port := range uint16(2) {
				st := a.NewUDP(fuzzInfo(4433+port), nil)
				for i, p := range packets {
					clock = clock.Add(pauses[i])
					before := string(p.data)
					_, done := st.Feed(p.rev, p.data)
					if string(p.data) != before {
						t.Fatalf("%s changed packet %d", a.Name(), i)
					}
					if done {
						break
					}
				}
				st.Close(false)
			}
		}
	})
}

// FuzzTCPAnalyzersOfUDP does the same for those that also know TCP.
func FuzzTCPAnalyzersOfUDP(f *testing.F) {
	addSeeds(f)
	f.Fuzz(func(t *testing.T, data []byte) {
		pieces, _ := fuzzPackets(data)
		for _, a := range []analyzer.TCPAnalyzer{&DNSAnalyzer{}, &OpenVPNAnalyzer{}, &TunnelAnalyzer{}} {
			st := a.NewTCP(analyzer.TCPInfo{SrcIP: net.IPv4(10, 77, 0, 50), DstIP: net.IPv4(198, 51, 100, 10)}, nil)
			var begun [2]bool
			for i, p := range pieces {
				side := 0
				if p.rev {
					side = 1
				}
				before := string(p.data)
				_, done := st.Feed(p.rev, !begun[side], false, 0, p.data)
				begun[side] = true
				if string(p.data) != before {
					t.Fatalf("%s changed piece %d", a.Name(), i)
				}
				if done {
					break
				}
			}
			st.Close(false)
		}
	})
}
