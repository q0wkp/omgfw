package cmd

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/q0wkp/omgfw/analyzer"
	"github.com/q0wkp/omgfw/ruleset"

	"github.com/spf13/viper"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// captureJSONLog makes the logger write what --log-format json writes into a buffer.
func captureJSONLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	old := logger
	logger = zap.New(zapcore.NewCore(zapcore.NewJSONEncoder(logFormatMap["json"]), zapcore.AddSync(buf), zapcore.InfoLevel))
	t.Cleanup(func() { logger = old })
	return buf
}

func TestRuleMatchLogLine(t *testing.T) {
	// The addresses are from the ranges reserved for documentation.
	tcpInfo := ruleset.StreamInfo{
		ID: 42, Protocol: ruleset.ProtocolTCP,
		SrcIP: net.IPv4(192, 0, 2, 10), DstIP: net.IPv4(198, 51, 100, 20), SrcPort: 40000, DstPort: 443,
		Props: analyzer.CombinedPropMap{"tls": {"req": analyzer.PropMap{"sni": "tunnel.example.com"}}},
	}
	udpInfo := ruleset.StreamInfo{
		ID: 43, Protocol: ruleset.ProtocolUDP,
		SrcIP: net.ParseIP("2001:db8::10"), DstIP: net.ParseIP("2001:db8::53"), SrcPort: 40001, DstPort: 53,
		Props: analyzer.CombinedPropMap{"dns": {"questions": []analyzer.PropMap{{"name": "tunnel.example.com"}}}},
	}
	tests := []struct {
		name         string
		info         ruleset.StreamInfo
		action, held ruleset.Action
		want         map[string]any
	}{
		{
			name: "blocked", info: tcpInfo, action: ruleset.ActionBlock,
			want: map[string]any{
				"level": "info", "msg": "rule match", "rule": "a rule", "action": "block", "proto": "tcp",
				"id": float64(42), "src": "192.0.2.10:40000", "dst": "198.51.100.20:443",
				"props": map[string]any{"tls": map[string]any{"req": map[string]any{"sni": "tunnel.example.com"}}},
			},
		},
		{
			name: "block held back by monitor mode", info: tcpInfo, held: ruleset.ActionBlock,
			want: map[string]any{
				"level": "info", "msg": "rule match", "rule": "a rule", "action": "log", "wouldAction": "block",
				"proto": "tcp", "id": float64(42), "src": "192.0.2.10:40000", "dst": "198.51.100.20:443",
				"props": map[string]any{"tls": map[string]any{"req": map[string]any{"sni": "tunnel.example.com"}}},
			},
		},
		{
			name: "logged only", info: udpInfo,
			want: map[string]any{
				"level": "info", "msg": "rule match", "rule": "a rule", "action": "log", "proto": "udp",
				"id": float64(43), "src": "[2001:db8::10]:40001", "dst": "[2001:db8::53]:53",
				"props": map[string]any{"dns": map[string]any{"questions": []any{map[string]any{"name": "tunnel.example.com"}}}},
			},
		},
		{
			name: "drop held back by monitor mode", info: udpInfo, held: ruleset.ActionDrop,
			want: map[string]any{
				"level": "info", "msg": "rule match", "rule": "a rule", "action": "log", "wouldAction": "drop",
				"proto": "udp", "id": float64(43), "src": "[2001:db8::10]:40001", "dst": "[2001:db8::53]:53",
				"props": map[string]any{"dns": map[string]any{"questions": []any{map[string]any{"name": "tunnel.example.com"}}}},
			},
		},
		{
			name: "allowed", info: udpInfo, action: ruleset.ActionAllow,
			want: map[string]any{
				"level": "info", "msg": "rule match", "rule": "a rule", "action": "allow", "proto": "udp",
				"id": float64(43), "src": "[2001:db8::10]:40001", "dst": "[2001:db8::53]:53",
				"props": map[string]any{"dns": map[string]any{"questions": []any{map[string]any{"name": "tunnel.example.com"}}}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buf := captureJSONLog(t)
			// The line carries the match's properties, not everything known of the stream
			info := tt.info
			info.Props = analyzer.CombinedPropMap{"fet": {"yes": true}}
			(&engineLogger{}).RuleMatch(info, ruleset.RuleMatch{Rule: "a rule", Props: tt.info.Props}, tt.action, tt.held)
			out := buf.String()
			if strings.Count(out, "\n") != 1 || !strings.HasSuffix(out, "\n") {
				t.Fatalf("not one line: %q", out)
			}
			var got map[string]any
			if err := json.Unmarshal([]byte(out), &got); err != nil {
				t.Fatalf("not JSON: %v: %s", err, out)
			}
			if ms, ok := got["time"].(float64); !ok || ms <= 0 {
				t.Errorf("time = %v, want milliseconds since the epoch", got["time"])
			}
			delete(got, "time")
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("line = %v\nwant   %v", got, tt.want)
			}
		})
	}
}

func TestConfigSwitches(t *testing.T) {
	tests := []struct {
		name           string
		yaml           string
		wantInterfaces []string
		wantFailClosed bool
		wantMonitor    bool
	}{
		{name: "defaults", yaml: "io:\n  queueSize: 1024\n"},
		{
			name:           "all set",
			yaml:           "monitor: true\nio:\n  interfaces: [zone0, zone1]\n  failClosed: true\n",
			wantInterfaces: []string{"zone0", "zone1"}, wantFailClosed: true, wantMonitor: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := viper.New()
			v.SetConfigType("yaml")
			if err := v.ReadConfig(strings.NewReader(tt.yaml)); err != nil {
				t.Fatal(err)
			}
			var config cliConfig
			if err := v.Unmarshal(&config); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(config.IO.Interfaces, tt.wantInterfaces) ||
				config.IO.FailClosed != tt.wantFailClosed || config.Monitor != tt.wantMonitor {
				t.Fatalf("interfaces=%q failClosed=%t monitor=%t", config.IO.Interfaces, config.IO.FailClosed, config.Monitor)
			}
		})
	}
}

func TestCheckRules(t *testing.T) {
	tests := []struct {
		name    string
		rules   string
		want    int
		wantErr string
	}{
		{
			name: "valid",
			rules: `- name: note dns
  log: true
  expr: dns != nil
- name: block a name
  action: block
  expr: string(tls?.req?.sni) endsWith ".example.com" || cidr(ip.dst, "192.0.2.0/24")
`,
			want: 2,
		},
		{name: "not YAML", rules: "- name: [", wantErr: "failed to load rules"},
		{name: "invalid expression", rules: "- name: broken\n  action: block\n  expr: tls ==\n", wantErr: `rule "broken" has invalid expression`},
		{name: "invalid action", rules: "- name: odd\n  action: reject\n  expr: \"true\"\n", wantErr: `rule "odd" has invalid action`},
		{name: "invalid address range", rules: "- name: range\n  log: true\n  expr: cidr(ip.dst, \"192.0.2.0/33\")\n", wantErr: `rule "range"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "rules.yaml")
			if err := os.WriteFile(file, []byte(tt.rules), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := checkRules(file, cliConfig{})
			if tt.wantErr == "" {
				if err != nil || got != tt.want {
					t.Fatalf("checkRules = %d, %v; want %d rules", got, err, tt.want)
				}
			} else if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want one with %q", err, tt.wantErr)
			}
		})
	}
	if _, err := checkRules(filepath.Join(t.TempDir(), "missing.yaml"), cliConfig{}); err == nil {
		t.Fatal("a missing rule file was accepted")
	}
}
