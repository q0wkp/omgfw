package ruleset

import (
	"net"
	"reflect"
	"testing"

	"github.com/q0wkp/omgfw/analyzer"
)

type errorLogger struct {
	errors []string
}

func (l *errorLogger) MatchError(_ StreamInfo, name string, _ error) {
	l.errors = append(l.errors, name)
}

func TestExprRulesetMatch(t *testing.T) {
	rules := []ExprRule{
		{Name: "log dns", Log: true, Expr: `port.dst == 53`},
		{Name: "log udp", Log: true, Expr: `proto == "udp"`},
		{Name: "allow example", Action: "allow", Expr: `port.dst == 53 && sni == "example.com"`},
		{Name: "block dns", Action: "block", Log: true, Expr: `port.dst == 53`},
		{Name: "never reached", Action: "drop", Expr: `true`},
	}
	logger := &errorLogger{}
	rs, err := CompileExprRules(rules, nil, nil, &BuiltinConfig{Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name        string
		proto       Protocol
		port        uint16
		wantAction  Action
		wantMatches []RuleMatch
	}{
		{
			name: "rules that only log come before the rule that decides", proto: ProtocolUDP, port: 53,
			wantAction: ActionBlock,
			wantMatches: []RuleMatch{
				{Rule: "log dns", Action: ActionMaybe, Props: analyzer.CombinedPropMap{}},
				{Rule: "log udp", Action: ActionMaybe, Props: analyzer.CombinedPropMap{}},
				{Rule: "block dns", Action: ActionBlock, Props: analyzer.CombinedPropMap{}},
			},
		},
		{
			name: "a rule with an action is reported without its log flag", proto: ProtocolTCP, port: 443,
			wantAction:  ActionDrop,
			wantMatches: []RuleMatch{{Rule: "never reached", Action: ActionDrop, Props: analyzer.CombinedPropMap{}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := rs.Match(StreamInfo{
				Protocol: tt.proto,
				SrcIP:    net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(198, 51, 100, 1),
				SrcPort: 40000, DstPort: tt.port,
				Props: analyzer.CombinedPropMap{},
			})
			if got.Action != tt.wantAction || !reflect.DeepEqual(got.Matches, tt.wantMatches) {
				t.Fatalf("action = %v, matches = %+v; want %v, %+v", got.Action, got.Matches, tt.wantAction, tt.wantMatches)
			}
		})
	}
	if len(logger.errors) != 0 {
		t.Fatalf("match errors in rules %q", logger.errors)
	}
}

// namedAnalyzer is an analyzer a rule can name; these tests set the properties themselves.
type namedAnalyzer string

func (a namedAnalyzer) Name() string { return string(a) }
func (a namedAnalyzer) Limit() int   { return 0 }

func TestRuleMatchProps(t *testing.T) {
	rules := []ExprRule{
		{Name: "one analyzer", Log: true, Expr: `alpha != nil && alpha.kind == "x"`},
		{Name: "addresses only", Log: true, Expr: `port.dst == 443`},
		{Name: "an analyzer that saw nothing", Log: true, Expr: `gamma == nil`},
		{Name: "two analyzers", Action: "block", Expr: `beta?.n == 7 || alpha?.kind == "x"`},
	}
	ans := []analyzer.Analyzer{namedAnalyzer("alpha"), namedAnalyzer("beta"), namedAnalyzer("gamma")}
	rs, err := CompileExprRules(rules, ans, nil, &BuiltinConfig{Logger: &errorLogger{}})
	if err != nil {
		t.Fatal(err)
	}
	alpha, beta := analyzer.PropMap{"kind": "x"}, analyzer.PropMap{"n": 7}
	got := rs.Match(StreamInfo{
		Protocol: ProtocolTCP, SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(198, 51, 100, 1), SrcPort: 40000, DstPort: 443,
		Props: analyzer.CombinedPropMap{"alpha": alpha, "beta": beta, "gamma": nil},
	})
	want := []RuleMatch{
		{Rule: "one analyzer", Props: analyzer.CombinedPropMap{"alpha": alpha}},
		{Rule: "addresses only", Props: analyzer.CombinedPropMap{}},
		{Rule: "an analyzer that saw nothing", Props: analyzer.CombinedPropMap{}},
		{Rule: "two analyzers", Action: ActionBlock, Props: analyzer.CombinedPropMap{"alpha": alpha, "beta": beta}},
	}
	if !reflect.DeepEqual(got.Matches, want) {
		t.Fatalf("matches = %+v\nwant      %+v", got.Matches, want)
	}
}

func TestExprRulesetNoMatch(t *testing.T) {
	rs, err := CompileExprRules([]ExprRule{{Name: "block dns", Action: "block", Expr: `port.dst == 53`}},
		nil, nil, &BuiltinConfig{Logger: &errorLogger{}})
	if err != nil {
		t.Fatal(err)
	}
	got := rs.Match(StreamInfo{SrcIP: net.IPv4(192, 0, 2, 1), DstIP: net.IPv4(198, 51, 100, 1), DstPort: 443})
	if got.Action != ActionMaybe || len(got.Matches) != 0 {
		t.Fatalf("action = %v, matches = %+v; want maybe and none", got.Action, got.Matches)
	}
}

func TestCompileExprRulesNeedsActionOrLog(t *testing.T) {
	_, err := CompileExprRules([]ExprRule{{Name: "nothing", Expr: `true`}}, nil, nil, &BuiltinConfig{Logger: &errorLogger{}})
	if err == nil {
		t.Fatal("a rule with neither an action nor log was accepted")
	}
}
