package ruleset

import (
	"context"
	"net"
	"strconv"

	"github.com/q0wkp/omgfw/analyzer"
	"github.com/q0wkp/omgfw/modifier"
)

type Action int

const (
	// ActionMaybe indicates that the ruleset hasn't seen anything worth blocking based on
	// current information, but that may change if volatile fields change in the future.
	ActionMaybe Action = iota
	// ActionAllow indicates that the stream should be allowed regardless of future changes.
	ActionAllow
	// ActionBlock indicates that the stream should be blocked.
	ActionBlock
	// ActionDrop indicates that the current packet should be dropped,
	// but the stream should be allowed to continue.
	// Only valid for UDP streams. Equivalent to ActionBlock for TCP streams.
	ActionDrop
	// ActionModify indicates that the current packet should be modified,
	// and the stream should be allowed to continue.
	// Only valid for UDP streams. Equivalent to ActionMaybe for TCP streams.
	ActionModify
)

func (a Action) String() string {
	switch a {
	case ActionMaybe:
		return "maybe"
	case ActionAllow:
		return "allow"
	case ActionBlock:
		return "block"
	case ActionDrop:
		return "drop"
	case ActionModify:
		return "modify"
	default:
		return "unknown"
	}
}

type Protocol int

func (p Protocol) String() string {
	switch p {
	case ProtocolTCP:
		return "tcp"
	case ProtocolUDP:
		return "udp"
	default:
		return "unknown"
	}
}

const (
	ProtocolTCP Protocol = iota
	ProtocolUDP
)

type StreamInfo struct {
	ID               int64
	Protocol         Protocol
	SrcIP, DstIP     net.IP
	SrcPort, DstPort uint16
	Props            analyzer.CombinedPropMap
}

func (i StreamInfo) SrcString() string {
	return net.JoinHostPort(i.SrcIP.String(), strconv.Itoa(int(i.SrcPort)))
}

func (i StreamInfo) DstString() string {
	return net.JoinHostPort(i.DstIP.String(), strconv.Itoa(int(i.DstPort)))
}

// RuleMatch names one rule that matched a stream.
type RuleMatch struct {
	// Rule is the rule's name.
	Rule string
	// Action is the action the rule asks for, ActionMaybe for a rule that only logs.
	Action Action
	// Props holds what the rule matched on: the properties, as they were when
	// it matched, of the analyzers its expression names. It is empty for a rule
	// that names none (one on addresses and ports alone), never nil.
	Props analyzer.CombinedPropMap
}

type MatchResult struct {
	Action      Action
	ModInstance modifier.Instance
	// Matches lists, in rule order, the rules that matched in this evaluation:
	// the rules that only log, and last the rule that decided Action, if one did.
	// The caller logs them; a ruleset does not log matches itself.
	Matches []RuleMatch
}

type Ruleset interface {
	// Analyzers returns the list of analyzers to use for a stream.
	// It must be safe for concurrent use by multiple workers.
	Analyzers(StreamInfo) []analyzer.Analyzer
	// Match matches a stream against the ruleset and returns the result.
	// It must be safe for concurrent use by multiple workers.
	Match(StreamInfo) MatchResult
}

// Logger is the logging interface for the ruleset.
type Logger interface {
	MatchError(info StreamInfo, name string, err error)
}

type BuiltinConfig struct {
	Logger               Logger
	GeoSiteFilename      string
	GeoIpFilename        string
	ProtectedDialContext func(ctx context.Context, network, address string) (net.Conn, error)
}
