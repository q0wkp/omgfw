package engine

import (
	"net"
	"reflect"
	"testing"

	"github.com/q0wkp/omgfw/analyzer"
	anTCP "github.com/q0wkp/omgfw/analyzer/tcp"
	anUDP "github.com/q0wkp/omgfw/analyzer/udp"
	"github.com/q0wkp/omgfw/io"
	"github.com/q0wkp/omgfw/modifier"
	modUDP "github.com/q0wkp/omgfw/modifier/udp"
	"github.com/q0wkp/omgfw/ruleset"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// The addresses below are from the ranges reserved for documentation.
var (
	testClientIP = net.IPv4(192, 0, 2, 10).To4()
	testServerIP = net.IPv4(198, 51, 100, 20).To4()
)

type ruleMatchRecord struct {
	Rule         string
	Action, Held ruleset.Action
	Proto        ruleset.Protocol
	Dst          string
	Analyzers    []string // the analyzers that had properties when the match was logged
}

// recordLogger keeps the rule matches and stream actions the engine logs.
type recordLogger struct {
	matches    []ruleMatchRecord
	actions    []ruleset.Action
	udpStreams int // UDP streams started
}

func (l *recordLogger) WorkerStart(int)                              {}
func (l *recordLogger) WorkerStop(int)                               {}
func (l *recordLogger) TCPStreamNew(int, ruleset.StreamInfo)         {}
func (l *recordLogger) TCPStreamPropUpdate(ruleset.StreamInfo, bool) {}
func (l *recordLogger) UDPStreamNew(int, ruleset.StreamInfo)         { l.udpStreams++ }
func (l *recordLogger) UDPStreamPropUpdate(ruleset.StreamInfo, bool) {}
func (l *recordLogger) ModifyError(ruleset.StreamInfo, error)        {}
func (l *recordLogger) AnalyzerDebugf(int64, string, string, ...any) {}
func (l *recordLogger) AnalyzerInfof(int64, string, string, ...any)  {}
func (l *recordLogger) AnalyzerErrorf(int64, string, string, ...any) {}
func (l *recordLogger) MatchError(ruleset.StreamInfo, string, error) {}
func (l *recordLogger) TCPStreamAction(_ ruleset.StreamInfo, a ruleset.Action, noMatch bool) {
	if !noMatch {
		l.actions = append(l.actions, a)
	}
}

func (l *recordLogger) UDPStreamAction(_ ruleset.StreamInfo, a ruleset.Action, noMatch bool) {
	if !noMatch {
		l.actions = append(l.actions, a)
	}
}

func (l *recordLogger) RuleMatch(info ruleset.StreamInfo, match ruleset.RuleMatch, action, held ruleset.Action) {
	r := ruleMatchRecord{Rule: match.Rule, Action: action, Held: held, Proto: info.Protocol, Dst: info.DstString()}
	for _, name := range []string{"dns", "ssh"} {
		if len(match.Props[name]) > 0 {
			r.Analyzers = append(r.Analyzers, name)
		}
	}
	l.matches = append(l.matches, r)
}

func newTestWorker(t *testing.T, monitor bool, rules []ruleset.ExprRule) (*worker, *recordLogger) {
	t.Helper()
	logger := &recordLogger{}
	rs, err := ruleset.CompileExprRules(rules,
		[]analyzer.Analyzer{&anTCP.SSHAnalyzer{}, &anUDP.DNSAnalyzer{}},
		[]modifier.Modifier{&modUDP.DNSModifier{}},
		&ruleset.BuiltinConfig{Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	w, err := newWorker(workerConfig{Logger: logger, Ruleset: rs, Monitor: monitor})
	if err != nil {
		t.Fatal(err)
	}
	return w, logger
}

func serializeIPv4(t *testing.T, proto layers.IPProtocol, transport gopacket.SerializableLayer, payload []byte, rev bool) gopacket.Packet {
	t.Helper()
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: proto, SrcIP: testClientIP, DstIP: testServerIP}
	if rev {
		ip.SrcIP, ip.DstIP = testServerIP, testClientIP
	}
	switch tr := transport.(type) {
	case *layers.TCP:
		_ = tr.SetNetworkLayerForChecksum(ip)
	case *layers.UDP:
		_ = tr.SetNetworkLayerForChecksum(ip)
	}
	buf := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		ip, transport, gopacket.Payload(payload))
	if err != nil {
		t.Fatal(err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeIPv4, gopacket.DecodeOptions{Lazy: true, NoCopy: true})
}

// tcpClientPacket is a packet of a connection from the client's port 40000 to the server's port 2222.
func tcpClientPacket(t *testing.T, seq uint32, syn bool, payload []byte) gopacket.Packet {
	t.Helper()
	tcp := &layers.TCP{SrcPort: 40000, DstPort: 2222, Seq: seq, SYN: syn, ACK: !syn, Window: 65535}
	return serializeIPv4(t, layers.IPProtocolTCP, tcp, payload, false)
}

// dnsPacket is a query for example.com from the client's port 40000 to the
// server's port 53, or with response the answer to it.
func dnsPacket(t *testing.T, response bool) gopacket.Packet {
	t.Helper()
	dns := &layers.DNS{
		ID: 7, RD: true, QR: response,
		Questions: []layers.DNSQuestion{{Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN}},
	}
	if response {
		dns.Answers = []layers.DNSResourceRecord{{
			Name: []byte("example.com"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, TTL: 60,
			IP: net.IPv4(203, 0, 113, 5),
		}}
	}
	buf := gopacket.NewSerializeBuffer()
	if err := dns.SerializeTo(buf, gopacket.SerializeOptions{FixLengths: true}); err != nil {
		t.Fatal(err)
	}
	udp := &layers.UDP{SrcPort: 40000, DstPort: 53}
	if response {
		udp.SrcPort, udp.DstPort = 53, 40000
	}
	return serializeIPv4(t, layers.IPProtocolUDP, udp, buf.Bytes(), response)
}

func TestSettleAction(t *testing.T) {
	const (
		maybe  = ruleset.ActionMaybe
		allow  = ruleset.ActionAllow
		block  = ruleset.ActionBlock
		drop   = ruleset.ActionDrop
		modify = ruleset.ActionModify
		tcp    = ruleset.ProtocolTCP
		udp    = ruleset.ProtocolUDP
	)
	tests := []struct {
		proto                 ruleset.Protocol
		asked                 ruleset.Action
		monitor               bool
		wantApplied, wantHeld ruleset.Action
	}{
		{tcp, maybe, false, maybe, maybe},
		{tcp, allow, false, allow, maybe},
		{tcp, block, false, block, maybe},
		{tcp, drop, false, block, maybe},
		{tcp, modify, false, maybe, maybe},
		{udp, allow, false, allow, maybe},
		{udp, block, false, block, maybe},
		{udp, drop, false, drop, maybe},
		{udp, modify, false, modify, maybe},
		{tcp, maybe, true, maybe, maybe},
		{tcp, allow, true, allow, maybe},
		{tcp, block, true, maybe, block},
		{tcp, drop, true, maybe, block},
		{tcp, modify, true, maybe, maybe},
		{udp, allow, true, allow, maybe},
		{udp, block, true, maybe, block},
		{udp, drop, true, maybe, drop},
		{udp, modify, true, maybe, modify},
	}
	for _, tt := range tests {
		applied, held := settleAction(tt.proto, tt.asked, tt.monitor)
		if applied != tt.wantApplied || held != tt.wantHeld {
			t.Errorf("settleAction(%v, %v, monitor=%t) = %v, %v; want %v, %v",
				tt.proto, tt.asked, tt.monitor, applied, held, tt.wantApplied, tt.wantHeld)
		}
		if tt.monitor && (applied == block || applied == drop || applied == modify) {
			t.Errorf("monitor mode applies %v", applied)
		}
	}
}

func TestTCPRuleMatch(t *testing.T) {
	rules := []ruleset.ExprRule{
		{Name: "note ssh", Log: true, Expr: `ssh != nil`},
		{Name: "block ssh", Action: "block", Expr: `ssh != nil && ssh.client.software startsWith "OpenSSH"`},
	}
	banner := []byte("SSH-2.0-OpenSSH_9.9\r\n")
	more := []byte("more data of the same connection")
	tests := []struct {
		name        string
		monitor     bool
		wantVerdict io.Verdict
		wantMatches []ruleMatchRecord
		wantActions []ruleset.Action
	}{
		{
			name: "enforced", wantVerdict: io.VerdictDropStream, wantActions: []ruleset.Action{ruleset.ActionBlock},
			wantMatches: []ruleMatchRecord{
				{Rule: "note ssh", Proto: ruleset.ProtocolTCP, Dst: "198.51.100.20:2222", Analyzers: []string{"ssh"}},
				{Rule: "block ssh", Action: ruleset.ActionBlock, Proto: ruleset.ProtocolTCP, Dst: "198.51.100.20:2222", Analyzers: []string{"ssh"}},
			},
		},
		{
			// The analyzer the rule used goes on
			name: "monitor mode", monitor: true, wantVerdict: io.VerdictAccept,
			wantMatches: []ruleMatchRecord{
				{Rule: "note ssh", Proto: ruleset.ProtocolTCP, Dst: "198.51.100.20:2222", Analyzers: []string{"ssh"}},
				{Rule: "block ssh", Held: ruleset.ActionBlock, Proto: ruleset.ProtocolTCP, Dst: "198.51.100.20:2222", Analyzers: []string{"ssh"}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, logger := newTestWorker(t, tt.monitor, rules)
			if v, _ := w.handle(tcpClientPacket(t, 1000, true, nil), false); v != io.VerdictAccept {
				t.Fatalf("verdict on the SYN = %v, want accept", v)
			}
			if len(logger.matches) != 0 {
				t.Fatalf("matches before any data: %+v", logger.matches)
			}
			if v, _ := w.handle(tcpClientPacket(t, 1001, false, banner), false); v != tt.wantVerdict {
				t.Fatalf("verdict on the banner = %v, want %v", v, tt.wantVerdict)
			}
			// The verdict stands for the rest of the stream, and nothing more is logged
			seq := uint32(1001 + len(banner))
			if v, _ := w.handle(tcpClientPacket(t, seq, false, more), false); v != tt.wantVerdict {
				t.Fatalf("verdict after the match = %v, want %v", v, tt.wantVerdict)
			}
			if !reflect.DeepEqual(logger.matches, tt.wantMatches) {
				t.Errorf("matches = %+v, want %+v", logger.matches, tt.wantMatches)
			}
			if !reflect.DeepEqual(logger.actions, tt.wantActions) {
				t.Errorf("stream actions = %v, want %v", logger.actions, tt.wantActions)
			}
		})
	}
}

func TestUDPRuleMatch(t *testing.T) {
	const dst = "198.51.100.20:53"
	udp := ruleset.ProtocolUDP
	dns := []string{"dns"}
	modifyRule := ruleset.ExprRule{
		Name: "rewrite answer", Action: "modify", Expr: `dns != nil && dns.qr`,
		Modifier: ruleset.ModifierEntry{Name: "dns", Args: map[string]any{"a": "192.0.2.99"}},
	}
	tests := []struct {
		name    string
		monitor bool
		rules   []ruleset.ExprRule
		// The verdicts on three queries of one stream, then on an answer
		wantQueries [3]io.Verdict
		wantAnswer  io.Verdict
		wantMatches []ruleMatchRecord
	}{
		{
			name:        "a rule that only logs is logged once per stream",
			rules:       []ruleset.ExprRule{{Name: "note dns", Log: true, Expr: `dns != nil`}},
			wantQueries: [3]io.Verdict{io.VerdictAccept, io.VerdictAccept, io.VerdictAccept},
			wantAnswer:  io.VerdictAccept,
			wantMatches: []ruleMatchRecord{{Rule: "note dns", Proto: udp, Dst: dst, Analyzers: dns}},
		},
		{
			name:        "block",
			rules:       []ruleset.ExprRule{{Name: "block dns", Action: "block", Expr: `dns != nil`}},
			wantQueries: [3]io.Verdict{io.VerdictDropStream, io.VerdictDropStream, io.VerdictDropStream},
			wantAnswer:  io.VerdictDropStream,
			wantMatches: []ruleMatchRecord{{Rule: "block dns", Action: ruleset.ActionBlock, Proto: udp, Dst: dst, Analyzers: dns}},
		},
		{
			// The analyzer the rule used goes on
			name: "block in monitor mode", monitor: true,
			rules:       []ruleset.ExprRule{{Name: "block dns", Action: "block", Expr: `dns != nil`}},
			wantQueries: [3]io.Verdict{io.VerdictAccept, io.VerdictAccept, io.VerdictAccept},
			wantAnswer:  io.VerdictAccept,
			wantMatches: []ruleMatchRecord{{Rule: "block dns", Held: ruleset.ActionBlock, Proto: udp, Dst: dst, Analyzers: dns}},
		},
		{
			name:        "drop",
			rules:       []ruleset.ExprRule{{Name: "drop queries", Action: "drop", Expr: `dns != nil && !dns.qr`}},
			wantQueries: [3]io.Verdict{io.VerdictDrop, io.VerdictDrop, io.VerdictDrop},
			wantAnswer:  io.VerdictAccept,
			wantMatches: []ruleMatchRecord{{Rule: "drop queries", Action: ruleset.ActionDrop, Proto: udp, Dst: dst, Analyzers: dns}},
		},
		{
			name: "drop in monitor mode", monitor: true,
			rules:       []ruleset.ExprRule{{Name: "drop queries", Action: "drop", Expr: `dns != nil && !dns.qr`}},
			wantQueries: [3]io.Verdict{io.VerdictAccept, io.VerdictAccept, io.VerdictAccept},
			wantAnswer:  io.VerdictAccept,
			wantMatches: []ruleMatchRecord{{Rule: "drop queries", Held: ruleset.ActionDrop, Proto: udp, Dst: dst, Analyzers: dns}},
		},
		{
			name:        "modify",
			rules:       []ruleset.ExprRule{modifyRule},
			wantQueries: [3]io.Verdict{io.VerdictAccept, io.VerdictAccept, io.VerdictAccept},
			wantAnswer:  io.VerdictAcceptModify,
			wantMatches: []ruleMatchRecord{{Rule: "rewrite answer", Action: ruleset.ActionModify, Proto: udp, Dst: dst, Analyzers: dns}},
		},
		{
			name: "modify in monitor mode", monitor: true,
			rules:       []ruleset.ExprRule{modifyRule},
			wantQueries: [3]io.Verdict{io.VerdictAccept, io.VerdictAccept, io.VerdictAccept},
			wantAnswer:  io.VerdictAccept,
			wantMatches: []ruleMatchRecord{{Rule: "rewrite answer", Held: ruleset.ActionModify, Proto: udp, Dst: dst, Analyzers: dns}},
		},
		{
			name: "allow still allows in monitor mode", monitor: true,
			rules: []ruleset.ExprRule{
				{Name: "allow dns", Action: "allow", Expr: `dns != nil`},
				{Name: "block the rest", Action: "block", Expr: `true`},
			},
			wantQueries: [3]io.Verdict{io.VerdictAcceptStream, io.VerdictAcceptStream, io.VerdictAcceptStream},
			wantAnswer:  io.VerdictAcceptStream,
			wantMatches: []ruleMatchRecord{{Rule: "allow dns", Action: ruleset.ActionAllow, Proto: udp, Dst: dst, Analyzers: dns}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, logger := newTestWorker(t, tt.monitor, tt.rules)
			for i, want := range tt.wantQueries {
				v, b := w.handle(dnsPacket(t, false), false)
				if v != want {
					t.Fatalf("verdict on query %d = %v, want %v", i+1, v, want)
				}
				if b != nil {
					t.Fatalf("query %d was replaced", i+1)
				}
			}
			v, b := w.handle(dnsPacket(t, true), false)
			if v != tt.wantAnswer {
				t.Fatalf("verdict on the answer = %v, want %v", v, tt.wantAnswer)
			}
			if (b != nil) != (tt.wantAnswer == io.VerdictAcceptModify) {
				t.Fatalf("answer replaced = %t with verdict %v", b != nil, v)
			}
			if !reflect.DeepEqual(logger.matches, tt.wantMatches) {
				t.Errorf("matches = %+v, want %+v", logger.matches, tt.wantMatches)
			}
		})
	}
}
