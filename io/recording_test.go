package io

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

var (
	recordedClient = net.IPv4(192, 168, 1, 2)
	recordedServer = net.IPv4(198, 51, 100, 1)
)

// recorded builds a packet between the two, below what is given for the link.
func recorded(t *testing.T, fromServer bool, l gopacket.SerializableLayer, link ...gopacket.SerializableLayer) []byte {
	t.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: recordedClient, DstIP: recordedServer, Protocol: layers.IPProtocolUDP}
	if fromServer {
		ip.SrcIP, ip.DstIP = ip.DstIP, ip.SrcIP
	}
	if _, ok := l.(*layers.TCP); ok {
		ip.Protocol = layers.IPProtocolTCP
	}
	b := gopacket.NewSerializeBuffer()
	if err := gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true}, append(link, ip, l, gopacket.Payload("data"))...); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// replay reads recordings to their end and returns whether each packet that came was a reply.
func replay(t *testing.T, verdict Verdict, files ...string) (replies []bool, err error) {
	t.Helper()
	r := NewRecordingPacketIO(files)
	end := make(chan error, 1)
	_ = r.Register(context.Background(), func(p Packet, err error) bool {
		if err != nil {
			end <- err
			return false
		}
		if p.Data()[0]>>4 != 4 {
			t.Errorf("no IP packet: %x", p.Data())
		}
		replies = append(replies, p.Reply())
		_ = r.SetVerdict(p, verdict, nil)
		return true
	})
	select {
	case err = <-end:
	case <-time.After(10 * time.Second):
		t.Fatal("the recording has no end")
	}
	return replies, err
}

func TestRecording(t *testing.T) {
	udp := func(client, server layers.UDPPort) *layers.UDP { return &layers.UDP{SrcPort: client, DstPort: server} }
	eth := &layers.Ethernet{SrcMAC: make(net.HardwareAddr, 6), DstMAC: make(net.HardwareAddr, 6), EthernetType: layers.EthernetTypeIPv4}
	tagged := &layers.Ethernet{SrcMAC: eth.SrcMAC, DstMAC: eth.DstMAC, EthernetType: layers.EthernetTypeDot1Q}
	type packet struct {
		at   time.Duration
		data []byte
	}
	for title, c := range map[string]struct {
		link    layers.LinkType
		ng      bool
		cut     int
		verdict Verdict
		packets []packet
		want    []bool
	}{
		"question and answer": {link: layers.LinkTypeEthernet, packets: []packet{
			{0, recorded(t, false, udp(5000, 443), eth)}, {1, recorded(t, true, udp(443, 5000), eth)}}, want: []bool{false, true}},
		"a tagged frame, as pcapng": {link: layers.LinkTypeEthernet, ng: true, packets: []packet{
			{0, recorded(t, false, udp(5000, 443), tagged, &layers.Dot1Q{VLANIdentifier: 7, Type: layers.EthernetTypeIPv4})}}, want: []bool{false}},
		"without a link layer": {link: layers.LinkTypeRaw, packets: []packet{{0, recorded(t, false, udp(5000, 443))}}, want: []bool{false}},
		"no IP":                {link: layers.LinkTypeEthernet, packets: []packet{{0, make([]byte, 60)}, {0, make([]byte, 3)}}},
		"cut off in a packet": {link: layers.LinkTypeEthernet, cut: 5, packets: []packet{
			{0, recorded(t, false, udp(5000, 443), eth)}, {1, recorded(t, true, udp(443, 5000), eth)}}, want: []bool{false}},
		"the server speaks again after a long silence": {link: layers.LinkTypeEthernet, packets: []packet{
			{0, recorded(t, false, udp(5000, 443), eth)}, {recordingUDPIdle + time.Second, recorded(t, true, udp(443, 5000), eth)}}, want: []bool{false, false}},
		"recorded from the server's first packet on": {link: layers.LinkTypeEthernet, packets: []packet{
			{0, recorded(t, true, &layers.TCP{SrcPort: 443, DstPort: 5000, SYN: true, ACK: true}, eth)},
			{1, recorded(t, false, &layers.TCP{SrcPort: 5000, DstPort: 443, ACK: true}, eth)}}, want: []bool{true, false}},
		"a port used again, by the other side": {link: layers.LinkTypeEthernet, packets: []packet{
			{0, recorded(t, false, &layers.TCP{SrcPort: 5000, DstPort: 443, SYN: true}, eth)},
			{1, recorded(t, true, &layers.TCP{SrcPort: 443, DstPort: 5000, SYN: true}, eth)}}, want: []bool{false, false}},
		"what the engine is done with": {link: layers.LinkTypeEthernet, verdict: VerdictAcceptStream, packets: []packet{
			{0, recorded(t, false, udp(5000, 443), eth)}, {1, recorded(t, true, udp(443, 5000), eth)},
			{2, recorded(t, false, udp(5001, 443), eth)}}, want: []bool{false, false}},
	} {
		t.Run(title, func(t *testing.T) {
			var b bytes.Buffer
			var write func(gopacket.CaptureInfo, []byte) error
			flush := func() error { return nil }
			if c.ng {
				w, err := pcapgo.NewNgWriter(&b, c.link)
				if err != nil {
					t.Fatal(err)
				}
				write, flush = w.WritePacket, w.Flush
			} else {
				w := pcapgo.NewWriter(&b)
				if err := w.WriteFileHeader(65535, c.link); err != nil {
					t.Fatal(err)
				}
				write = w.WritePacket
			}
			for _, p := range c.packets {
				at := time.Unix(1_700_000_000, 0).Add(p.at)
				if err := write(gopacket.CaptureInfo{Timestamp: at, CaptureLength: len(p.data), Length: len(p.data)}, p.data); err != nil {
					t.Fatal(err)
				}
			}
			if err := flush(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "recording")
			if err := os.WriteFile(path, b.Bytes()[:b.Len()-c.cut], 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := replay(t, c.verdict, path)
			if !errors.Is(err, io.EOF) {
				t.Errorf("ended with %v", err)
			}
			if len(got) != len(c.want) {
				t.Fatalf("replies: %v, want %v", got, c.want)
			}
			for i := range got {
				if got[i] != c.want[i] {
					t.Errorf("replies: %v, want %v", got, c.want)
					break
				}
			}
		})
	}
	if _, err := replay(t, VerdictAccept, filepath.Join(t.TempDir(), "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a recording that is not there: %v", err)
	}
	text := filepath.Join(t.TempDir(), "text")
	_ = os.WriteFile(text, []byte("not a recording at all, only text"), 0o600)
	if _, err := replay(t, VerdictAccept, text); err == nil || errors.Is(err, io.EOF) {
		t.Errorf("a file that is no recording: %v", err)
	}
}
