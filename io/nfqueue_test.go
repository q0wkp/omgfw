package io

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

func TestGenerateNftRules(t *testing.T) {
	const (
		protect  = "meta mark $ACCEPT_CTMARK ct mark set $ACCEPT_CTMARK"
		accept   = "ct mark $ACCEPT_CTMARK counter accept"
		reset    = "ip protocol tcp ct mark $DROP_CTMARK counter reject with tcp reset"
		drop     = "ct mark $DROP_CTMARK counter drop"
		queue    = "counter queue num $QUEUE_NUM bypass"
		queueAll = "counter queue num $QUEUE_NUM"
	)
	tests := []struct {
		name       string
		config     nftRulesConfig
		wantDefine string              // the INTERFACES define, "" for none
		wantRules  map[string][]string // chain -> rules
	}{
		{
			name:      "forward",
			wantRules: map[string][]string{"FORWARD": {protect, accept, drop, queue}},
		},
		{
			name:      "forward with reset",
			config:    nftRulesConfig{RST: true},
			wantRules: map[string][]string{"FORWARD": {protect, accept, reset, drop, queue}},
		},
		{
			name:       "forward scoped to interfaces",
			config:     nftRulesConfig{Interfaces: []string{"zone0", "zone1"}},
			wantDefine: `define INTERFACES={ "zone0", "zone1" }`,
			wantRules: map[string][]string{"FORWARD": {
				"iifname != $INTERFACES oifname != $INTERFACES accept", protect, accept, drop, queue,
			}},
		},
		{
			name:      "forward fail closed",
			config:    nftRulesConfig{FailClosed: true},
			wantRules: map[string][]string{"FORWARD": {protect, accept, drop, queueAll}},
		},
		{
			name:       "forward scoped and fail closed",
			config:     nftRulesConfig{Interfaces: []string{"zone0"}, FailClosed: true, RST: true},
			wantDefine: `define INTERFACES={ "zone0" }`,
			wantRules: map[string][]string{"FORWARD": {
				"iifname != $INTERFACES oifname != $INTERFACES accept", protect, accept, reset, drop, queueAll,
			}},
		},
		{
			name:   "local",
			config: nftRulesConfig{Local: true},
			wantRules: map[string][]string{
				"INPUT":  {protect, accept, drop, queue},
				"OUTPUT": {protect, accept, drop, queue},
			},
		},
		{
			name:       "local scoped and fail closed",
			config:     nftRulesConfig{Local: true, Interfaces: []string{"br-lan.10"}, FailClosed: true},
			wantDefine: `define INTERFACES={ "br-lan.10" }`,
			wantRules: map[string][]string{
				"INPUT":  {"iifname != $INTERFACES accept", protect, accept, drop, queueAll},
				"OUTPUT": {"oifname != $INTERFACES accept", protect, accept, drop, queueAll},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			table, err := generateNftRules(tt.config)
			if err != nil {
				t.Fatal(err)
			}
			gotRules := make(map[string][]string)
			for _, c := range table.Chains {
				gotRules[c.Chain] = c.Rules
			}
			if !reflect.DeepEqual(gotRules, tt.wantRules) {
				t.Errorf("rules = %q, want %q", gotRules, tt.wantRules)
			}
			gotDefine := ""
			for _, d := range table.Defines {
				if strings.HasPrefix(d, "define INTERFACES") {
					gotDefine = d
				}
			}
			if gotDefine != tt.wantDefine {
				t.Errorf("define = %q, want %q", gotDefine, tt.wantDefine)
			}
		})
	}
}

func TestChainsRunAfterTheFilterChains(t *testing.T) {
	for _, local := range []bool{false, true} {
		table, err := generateNftRules(nftRulesConfig{Local: local})
		if err != nil {
			t.Fatal(err)
		}
		for _, chain := range table.Chains {
			if !strings.Contains(chain.Header, " priority filter + 10; ") {
				t.Errorf("local %v, chain %s: header %q", local, chain.Chain, chain.Header)
			}
		}
	}
}

func TestGenerateNftRulesErrors(t *testing.T) {
	tests := []struct {
		name   string
		config nftRulesConfig
	}{
		{name: "reset in local mode", config: nftRulesConfig{Local: true, RST: true}},
		{name: "empty interface name", config: nftRulesConfig{Interfaces: []string{""}}},
		{name: "interface name too long", config: nftRulesConfig{Interfaces: []string{"abcdefghijklmnop"}}},
		{name: "interface name with a space", config: nftRulesConfig{Interfaces: []string{"zone 0"}}},
		{name: "interface name with a quote", config: nftRulesConfig{Interfaces: []string{`zone0"`}}},
		{name: "interface name with a wildcard", config: nftRulesConfig{Interfaces: []string{"zone*"}}},
		{name: "interface name with a statement", config: nftRulesConfig{Interfaces: []string{"zone0", "a;drop"}}},
		{name: "dot", config: nftRulesConfig{Interfaces: []string{".."}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if table, err := generateNftRules(tt.config); err == nil {
				t.Fatalf("no error, rules:\n%s", table)
			}
		})
	}
}

// recordNft replaces the nft command for one test and returns what it was run with.
func recordNft(t *testing.T) *[][]string {
	t.Helper()
	var calls [][]string
	old := nftRun
	nftRun = func(input string, args ...string) error {
		calls = append(calls, append([]string{input}, args...))
		return nil
	}
	t.Cleanup(func() { nftRun = old })
	return &calls
}

func TestSetupNftReplacesTheTableInOneRun(t *testing.T) {
	calls := recordNft(t)
	n := &nfqueuePacketIO{rules: nftRulesConfig{Interfaces: []string{"zone0"}, FailClosed: true}}
	if err := n.setupNft(false); err != nil {
		t.Fatal(err)
	}
	if len(*calls) != 1 {
		t.Fatalf("nft ran %d times, want 1: %q", len(*calls), *calls)
	}
	input, args := (*calls)[0][0], (*calls)[0][1:]
	if !reflect.DeepEqual(args, []string{"-f", "-"}) {
		t.Errorf("args = %q", args)
	}
	if !strings.HasPrefix(input, "table inet omgfw\ndelete table inet omgfw\n") {
		t.Errorf("the old table is not replaced first:\n%s", input)
	}
	for _, want := range []string{
		`define INTERFACES={ "zone0" }`,
		"table inet omgfw {",
		"chain FORWARD {",
		"iifname != $INTERFACES oifname != $INTERFACES accept\n",
		"counter queue num $QUEUE_NUM\n",
	} {
		if !strings.Contains(input, want) {
			t.Errorf("%q is missing in:\n%s", want, input)
		}
	}
}

func TestRemoveRules(t *testing.T) {
	tests := []struct {
		name       string
		set        bool
		failClosed bool
		want       [][]string
	}{
		{name: "rules removed", set: true, want: [][]string{{"", "delete", "table", "inet", "omgfw"}}},
		{name: "rules kept when failing closed", set: true, failClosed: true},
		{name: "rules never set"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			calls := recordNft(t)
			n := &nfqueuePacketIO{rules: nftRulesConfig{FailClosed: tt.failClosed}, rSet: tt.set}
			n.removeRules()
			if !reflect.DeepEqual(*calls, tt.want) {
				t.Errorf("nft runs = %q, want %q", *calls, tt.want)
			}
		})
	}
}

func TestPacketIDs(t *testing.T) {
	var ids packetIDs
	for _, id := range []uint32{1, 2, 3, 7, 8, 10} {
		ids.see(id)
	}
	if got := ids.missing.Load(); got != 4 {
		t.Errorf("%d packets are missing, want 4 (4, 5, 6 and 9)", got)
	}
	// The numbers begin again at the end of their range
	ids = packetIDs{last: 0xfffffffe}
	for _, id := range []uint32{0xffffffff, 0, 2} {
		ids.see(id)
	}
	if got := ids.missing.Load(); got != 1 {
		t.Errorf("%d packets are missing around the end of the range, want 1", got)
	}
}

func TestParseNFQueueStatus(t *testing.T) {
	const status = "    7   1234     0 2 65535     1     2      300  1\n" +
		"  100   4321    12 2 65531    44    55    90210  1\n"
	if got, err := parseNFQueueStatus(status); err != nil || got != 44 {
		t.Errorf("got %d, %v, want 44", got, err)
	}
	if _, err := parseNFQueueStatus("    7   1234     0 2 65535     1     2      300  1\n"); err == nil {
		t.Error("no error for a queue that is not listed")
	}
}

func TestIsReply(t *testing.T) {
	// The kernel's enum ip_conntrack_info: established, related, new, their two
	// replies, and untracked
	for info, want := range map[uint32]bool{0: false, 1: false, 2: false, 3: true, 4: true, 7: false} {
		if got := isReply(info); got != want {
			t.Errorf("isReply(%d) is %t", info, got)
		}
	}
}

// handedOver keeps the file that TestInheritedFile gets: the descriptor in it is another's, which would be closed when
// the file is collected.
var handedOver *os.File

// The status file comes with the program's start when what starts it hands it over under its name.
func TestInheritedFile(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	handed := map[string]string{"LISTEN_PID": "77", "LISTEN_FDS": "2", "LISTEN_FDNAMES": "other:nfqueue-status"}
	f := inheritedFile(nfqueueStatusName, env(handed), 77)
	handedOver = f
	if f == nil || f.Fd() != 4 {
		t.Fatalf("got %v, want descriptor 4", f)
	}
	for name, m := range map[string]map[string]string{
		"nothing handed over":       {},
		"meant for another process": {"LISTEN_PID": "78", "LISTEN_FDS": "2", "LISTEN_FDNAMES": "other:nfqueue-status"},
		"another name":              {"LISTEN_PID": "77", "LISTEN_FDS": "1", "LISTEN_FDNAMES": "other"},
		"a name past the count":     {"LISTEN_PID": "77", "LISTEN_FDS": "1", "LISTEN_FDNAMES": "other:nfqueue-status"},
	} {
		if f := inheritedFile(nfqueueStatusName, env(m), 77); f != nil {
			t.Errorf("%s: got a file", name)
		}
	}
}

// A file of /proc that stays open gives its present contents at every read from the beginning, as the
// queue's counters have to be read.
func TestReadStatusAgain(t *testing.T) {
	f, err := os.Open("/proc/net/dev")
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	first, err := readStatus(f)
	if err != nil || !strings.Contains(first, "lo:") {
		t.Fatalf("first read: %q, %v", first, err)
	}
	second, err := readStatus(f)
	if err != nil || !strings.Contains(second, "lo:") {
		t.Fatalf("second read: %q, %v", second, err)
	}
}
