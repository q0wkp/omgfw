package engine

import (
	"github.com/q0wkp/omgfw/analyzer"
	"github.com/q0wkp/omgfw/ruleset"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

var _ analyzer.Logger = (*analyzerLogger)(nil)

type analyzerLogger struct {
	StreamID int64
	Name     string
	Logger   Logger
}

func (l *analyzerLogger) Debugf(format string, args ...any) {
	l.Logger.AnalyzerDebugf(l.StreamID, l.Name, format, args...)
}

func (l *analyzerLogger) Infof(format string, args ...any) {
	l.Logger.AnalyzerInfof(l.StreamID, l.Name, format, args...)
}

func (l *analyzerLogger) Errorf(format string, args ...any) {
	l.Logger.AnalyzerErrorf(l.StreamID, l.Name, format, args...)
}

func processPropUpdate(cpm analyzer.CombinedPropMap, name string, update *analyzer.PropUpdate) (updated bool) {
	if update == nil || update.Type == analyzer.PropUpdateNone {
		return false
	}
	switch update.Type {
	case analyzer.PropUpdateMerge:
		m := cpm[name]
		if m == nil {
			m = make(analyzer.PropMap, len(update.M))
			cpm[name] = m
		}
		for k, v := range update.M {
			m[k] = v
		}
		return true
	case analyzer.PropUpdateReplace:
		cpm[name] = update.M
		return true
	case analyzer.PropUpdateDelete:
		delete(cpm, name)
		return true
	default:
		// Invalid update type, ignore for now
		return false
	}
}

// streamKey identifies a stream by its two endpoints, whichever of them sent
// the packet.
//
// The connection tracking ID cannot do this for UDP. Packets sent back to back
// at the start of a stream (the two packets of a long QUIC ClientHello, a pair
// of DNS queries) are each queued before the kernel has confirmed the connection
// of the first, and each then carries an ID of its own: keyed by ID, they would
// be separate streams and no analyzer would see them together.
type streamKey struct {
	ipA, ipB, portA, portB gopacket.Endpoint
}

func newStreamKey(ipFlow, portFlow gopacket.Flow) streamKey {
	ipA, ipB := ipFlow.Endpoints()
	portA, portB := portFlow.Endpoints()
	if ipB.LessThan(ipA) || (ipA == ipB && portB.LessThan(portA)) {
		ipA, ipB, portA, portB = ipB, ipA, portB, portA
	}
	return streamKey{ipA: ipA, ipB: ipB, portA: portA, portB: portB}
}

// workerHash returns the number that picks the worker of a packet. For UDP it
// is taken from the addresses and ports, the same in both directions: the
// connection tracking ID does not identify a UDP stream's first packets (see
// streamKey). Everything else is spread by that ID.
func workerHash(ctID uint32, p gopacket.Packet) uint32 {
	netLayer := p.NetworkLayer()
	if udp, ok := p.TransportLayer().(*layers.UDP); ok && netLayer != nil {
		h := netLayer.NetworkFlow().FastHash() ^ udp.TransportFlow().FastHash()
		return uint32(h ^ h>>32)
	}
	return ctID
}

// settleAction turns the action a rule asks for into the one the engine applies
// to a stream of the given protocol. held is the action monitor mode kept from
// being applied, ActionMaybe when it kept none.
func settleAction(proto ruleset.Protocol, asked ruleset.Action, monitor bool) (applied, held ruleset.Action) {
	if proto == ruleset.ProtocolTCP {
		switch asked {
		case ruleset.ActionDrop:
			// A TCP stream can only be blocked as a whole
			asked = ruleset.ActionBlock
		case ruleset.ActionModify:
			// Not supported for TCP
			asked = ruleset.ActionMaybe
		}
	}
	if monitor {
		switch asked {
		case ruleset.ActionBlock, ruleset.ActionDrop, ruleset.ActionModify:
			return ruleset.ActionMaybe, asked
		}
	}
	return asked, ruleset.ActionMaybe
}

// matchReporter logs the rules that match a stream, each rule once per stream,
// however often the ruleset is evaluated on it.
type matchReporter struct {
	reported map[string]struct{}
}

// report logs the matches of one ruleset evaluation that were not logged before.
// applied and held are what settleAction returned for the rule that decided the
// evaluation's action; the other matches are rules that only log.
func (r *matchReporter) report(logger Logger, info ruleset.StreamInfo, matches []ruleset.RuleMatch, applied, held ruleset.Action) {
	for _, m := range matches {
		if _, ok := r.reported[m.Rule]; ok {
			continue
		}
		if r.reported == nil {
			r.reported = make(map[string]struct{})
		}
		r.reported[m.Rule] = struct{}{}
		if m.Action == ruleset.ActionMaybe {
			logger.RuleMatch(info, m, ruleset.ActionMaybe, ruleset.ActionMaybe)
		} else {
			logger.RuleMatch(info, m, applied, held)
		}
	}
}
