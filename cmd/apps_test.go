package cmd

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/q0wkp/omgfw/apps"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// recorder writes a recording of connections that a device makes.
type recorder struct {
	t    *testing.T
	w    *pcapgo.Writer
	now  time.Time
	port layers.TCPPort
}

func newRecorder(t *testing.T, name string) (*recorder, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	r := &recorder{t: t, w: pcapgo.NewWriter(f), now: time.Unix(1_700_000_000, 0), port: 40000}
	if err := r.w.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatal(err)
	}
	return r, path
}

var testDevice = net.IPv4(192, 168, 1, 2)

func (r *recorder) send(from, to net.IP, l gopacket.SerializableLayer, data []byte) {
	r.t.Helper()
	ip := &layers.IPv4{Version: 4, TTL: 64, SrcIP: from, DstIP: to, Protocol: layers.IPProtocolTCP}
	switch l := l.(type) {
	case *layers.UDP:
		ip.Protocol = layers.IPProtocolUDP
		_ = l.SetNetworkLayerForChecksum(ip)
	case *layers.TCP:
		_ = l.SetNetworkLayerForChecksum(ip)
	}
	b := gopacket.NewSerializeBuffer()
	eth := &layers.Ethernet{SrcMAC: make(net.HardwareAddr, 6), DstMAC: make(net.HardwareAddr, 6), EthernetType: layers.EthernetTypeIPv4}
	err := gopacket.SerializeLayers(b, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, l, gopacket.Payload(data))
	if err != nil {
		r.t.Fatal(err)
	}
	r.now = r.now.Add(10 * time.Millisecond)
	if err := r.w.WritePacket(gopacket.CaptureInfo{Timestamp: r.now, CaptureLength: len(b.Bytes()), Length: len(b.Bytes())}, b.Bytes()); err != nil {
		r.t.Fatal(err)
	}
}

// tcp records a connection with the first data of each side.
func (r *recorder) tcp(server net.IP, port uint16, up, down []byte) {
	r.t.Helper()
	r.port++
	c, s := r.port, layers.TCPPort(port)
	n := uint32(len(up))
	r.send(testDevice, server, &layers.TCP{SrcPort: c, DstPort: s, Seq: 100, SYN: true, Window: 9000}, nil)
	r.send(server, testDevice, &layers.TCP{SrcPort: s, DstPort: c, Seq: 500, Ack: 101, SYN: true, ACK: true, Window: 9000}, nil)
	r.send(testDevice, server, &layers.TCP{SrcPort: c, DstPort: s, Seq: 101, Ack: 501, ACK: true, PSH: true, Window: 9000}, up)
	r.send(server, testDevice, &layers.TCP{SrcPort: s, DstPort: c, Seq: 501, Ack: 101 + n, ACK: true, PSH: true, Window: 9000}, down)
}

func (r *recorder) udp(server net.IP, port uint16, up []byte) {
	r.t.Helper()
	r.port++
	r.send(testDevice, server, &layers.UDP{SrcPort: layers.UDPPort(r.port), DstPort: layers.UDPPort(port)}, up)
}

func (r *recorder) answer(name string, server net.IP) {
	r.t.Helper()
	m := layers.DNS{ID: 7, QR: true, QDCount: 1, ANCount: 1,
		Questions: []layers.DNSQuestion{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
		Answers:   []layers.DNSResourceRecord{{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 60, IP: server}}}
	b := gopacket.NewSerializeBuffer()
	if err := m.SerializeTo(b, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		r.t.Fatal(err)
	}
	r.port++
	resolver := net.IPv4(192, 168, 1, 1)
	r.send(testDevice, resolver, &layers.UDP{SrcPort: layers.UDPPort(r.port), DstPort: 53}, make([]byte, 20))
	r.send(resolver, testDevice, &layers.UDP{SrcPort: 53, DstPort: layers.UDPPort(r.port)}, b.Bytes())
}

func helloOf(t *testing.T, name string) []byte {
	t.Helper()
	client, server := net.Pipe()
	defer server.Close()
	go func() { _ = tls.Client(client, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake() }()
	b := make([]byte, 16<<10)
	n, err := server.Read(b)
	if err != nil {
		t.Fatal(err)
	}
	return b[:n]
}

func testAppTables(t *testing.T) *apps.Tables {
	t.Helper()
	dir := t.TempDir()
	for name, text := range map[string]string{
		"apps.tsv":  "id\tname\tkind\nt1\tOne VPN\tvpn\n",
		"names.tsv": "id\tapp\tmatch\tname\nx1\tt1\tsuffix\tone-api.example\nx2\tt1\tsuffix\tone-other.example\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tables, err := apps.Load([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	return tables
}

func TestFindApps(t *testing.T) {
	r, path := newRecorder(t, "found.pcap")
	r.tcp(net.IPv4(198, 51, 100, 1), 443, helloOf(t, "www.example.org"), nil)
	r.tcp(net.IPv4(198, 51, 100, 2), 443, helloOf(t, "a.one-api.example"), []byte{1})
	r.answer("node.one-other.example", net.IPv4(198, 51, 100, 3))
	r.udp(net.IPv4(198, 51, 100, 3), 4500, []byte{1, 2, 3, 4})
	var out bytes.Buffer
	if err := findApps(context.Background(), &out, []string{path}, testAppTables(t), nil, false); err != nil {
		t.Fatal(err)
	}
	want := "device\tapp\tname\tkind\tconnections\tsure\tfirst_seen\tsigns\n" +
		"192.168.1.2\tt1\tOne VPN\tvpn\t2\t0\t2023-11-14T22:13:20Z\tdns:node.one-other.example name:a.one-api.example\n"
	if out.String() != want {
		t.Errorf("got\n%swant\n%s", out.String(), want)
	}
	out.Reset()
	if err := findApps(context.Background(), &out, []string{path}, testAppTables(t), nil, true); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out.String(), "\n"); n != 3 {
		t.Errorf("every connection: %d lines\n%s", n, out.String())
	}
	if err := findApps(context.Background(), &out, []string{path + ".missing"}, testAppTables(t), nil, false); err == nil {
		t.Error("a recording that is not there passed")
	}
}

// TestCollectApp has a device that runs an application of which nothing is known, and the same device without it.
func TestCollectApp(t *testing.T) {
	system := func(r *recorder) {
		r.tcp(net.IPv4(198, 51, 100, 1), 443, helloOf(t, "time.example.org"), nil)
		r.udp(net.IPv4(198, 51, 100, 99), 9000, []byte("common heartbeat"))
	}
	without, background := newRecorder(t, "without.pcap")
	system(without)
	with, path := newRecorder(t, "with.pcap")
	system(with)
	for i, name := range []string{"a.new-app.example", "b.new-app.example", "c.new-app.example", "new.example.org"} {
		with.tcp(net.IPv4(198, 51, 100, byte(10+i)), 443, helloOf(t, name), nil)
	}
	for i := range 4 {
		data := binary.BigEndian.AppendUint32(nil, uint32(i)*0x9e3779b9+0x01020304)
		data = append(data, 0xde, 0xad, 0xbe, 0xef, 0x10, byte(37*i))
		with.udp(net.IPv4(198, 51, 100, byte(20+i)), 7777, data)
	}
	with.udp(net.IPv4(198, 51, 100, 30), 5555, []byte("once only"))
	// A look-up at a resolver outside is no connection of the application's
	with.udp(net.IPv4(1, 1, 1, 1), 53, []byte("\x00\x07\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x07example\x00\x00\x01\x00\x01"))
	var out bytes.Buffer
	if err := collectApp(context.Background(), &out, []string{path}, []string{background}, testAppTables(t), "n1"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# 11 connections, 2 of them like the background's, 1 without a row\n",
		"\tn1\tsuffix\tnew-app.example\town\t3\t\n",
		"\tn1\texact\tnew.example.org\tpart\t1\t\n",
		"\tn1\tudp port=7777 up.len=10 up@4=deadbeef10\tpart\t4\t\n",
		"# left: udp 198.51.100.30:5555 without a name length 9 begins 6f6e6365206f6e6c79\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no line %q in\n%s", want, out.String())
		}
	}
	if s := out.String(); strings.Contains(s, "time.example.org") || strings.Contains(s, "9000") || strings.Contains(s, "ja3=") {
		t.Errorf("what the background has, too, is proposed:\n%s", s)
	}
	// The rows are in the form the tables take
	dir := t.TempDir()
	_, names, _ := strings.Cut(out.String(), "# names.tsv\n")
	names, patterns, _ := strings.Cut(names, "# patterns.tsv\n")
	for name, text := range map[string]string{"apps.tsv": "id\tname\tkind\nn1\tNew\tvpn\n", "names.tsv": names, "patterns.tsv": patterns} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tables, err := apps.Load([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := findApps(context.Background(), &out, []string{path}, tables, nil, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "\tn1\tNew\tvpn\t8\t") {
		t.Errorf("with the rows, the recording shows\n%s", out.String())
	}
}

// TestRulesNameApps checks that rules can use what is known of applications, and that a mistake in a table is told.
func TestRulesNameApps(t *testing.T) {
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules.yaml")
	text := "- name: vpn\n  log: true\n  expr: app?.kind == \"vpn\" && app?.sure\n- name: odd\n  log: true\n  expr: opening?.up?.len == 14\n"
	if err := os.WriteFile(rules, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := checkRules(rules, cliConfig{}); n != 2 || err != nil {
		t.Errorf("checkRules = %d, %v", n, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "names.tsv"), []byte("id\tapp\tmatch\tname\nx\tnobody\texact\ta.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := checkRules(rules, cliConfig{Apps: cliConfigApps{Tables: []string{dir}}}); err == nil || !strings.Contains(err.Error(), "nobody") {
		t.Errorf("a table with a mistake: %v", err)
	}
}

func TestListNames(t *testing.T) {
	var out bytes.Buffer
	if err := listNames(&out, testAppTables(t)); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(out.String(), "\n")
	if lines[0] != "match\tname\tsign\tapp\tapp_name\tkind" || len(lines) < 10_000 {
		t.Errorf("%d lines, the first %q", len(lines), lines[0])
	}
	if !slices.Contains(lines, "suffix\tone-api.example\town\tt1\tOne VPN\tvpn") {
		t.Error("a name of a table given is not there")
	}
}
