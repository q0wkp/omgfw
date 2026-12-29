package engine

import (
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
	"github.com/q0wkp/omgfw/io"
	"github.com/q0wkp/omgfw/modifier"
	"github.com/q0wkp/omgfw/ruleset"

	"github.com/bwmarrin/snowflake"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// udpVerdict is a subset of io.Verdict for UDP streams.
// For UDP, we support all verdicts.
type udpVerdict io.Verdict

const (
	udpVerdictAccept       = udpVerdict(io.VerdictAccept)
	udpVerdictAcceptModify = udpVerdict(io.VerdictAcceptModify)
	udpVerdictAcceptStream = udpVerdict(io.VerdictAcceptStream)
	udpVerdictDrop         = udpVerdict(io.VerdictDrop)
	udpVerdictDropStream   = udpVerdict(io.VerdictDropStream)
)

var errInvalidModifier = errors.New("invalid modifier")

type udpContext struct {
	Verdict udpVerdict
	Packet  []byte
}

type udpStreamFactory struct {
	WorkerID int
	Logger   Logger
	Node     *snowflake.Node
	Monitor  bool

	RulesetMutex sync.RWMutex
	Ruleset      ruleset.Ruleset
}

// New returns the stream between two endpoints, the client's first.
func (f *udpStreamFactory) New(ipFlow, udpFlow gopacket.Flow) *udpStream {
	id := f.Node.Generate()
	ipSrc, ipDst := net.IP(ipFlow.Src().Raw()), net.IP(ipFlow.Dst().Raw())
	srcPort, dstPort := binary.BigEndian.Uint16(udpFlow.Src().Raw()), binary.BigEndian.Uint16(udpFlow.Dst().Raw())
	info := ruleset.StreamInfo{
		ID:       id.Int64(),
		Protocol: ruleset.ProtocolUDP,
		SrcIP:    ipSrc,
		DstIP:    ipDst,
		SrcPort:  srcPort,
		DstPort:  dstPort,
		Props:    make(analyzer.CombinedPropMap),
	}
	f.Logger.UDPStreamNew(f.WorkerID, info)
	f.RulesetMutex.RLock()
	rs := f.Ruleset
	f.RulesetMutex.RUnlock()
	ans := analyzersToUDPAnalyzers(rs.Analyzers(info))
	// Create entries for each analyzer
	entries := make([]*udpStreamEntry, 0, len(ans))
	for _, a := range ans {
		entries = append(entries, &udpStreamEntry{
			Name: a.Name(),
			Stream: a.NewUDP(analyzer.UDPInfo{
				SrcIP:   ipSrc,
				DstIP:   ipDst,
				SrcPort: srcPort,
				DstPort: dstPort,
			}, &analyzerLogger{
				StreamID: id.Int64(),
				Name:     a.Name(),
				Logger:   f.Logger,
			}),
			HasLimit: a.Limit() > 0,
			Quota:    a.Limit(),
		})
	}
	return &udpStream{
		info:          info,
		virgin:        true,
		logger:        f.Logger,
		monitor:       f.Monitor,
		ruleset:       rs,
		activeEntries: entries,
	}
}

func (f *udpStreamFactory) UpdateRuleset(r ruleset.Ruleset) error {
	f.RulesetMutex.Lock()
	defer f.RulesetMutex.Unlock()
	f.Ruleset = r
	return nil
}

// udpStreamIdleTimeout is how long a UDP stream is kept without a packet. It
// is the longest the kernel keeps a UDP connection tracking entry by default
// (nf_conntrack_udp_timeout_stream), so a stream ends about when the verdict
// the kernel remembers for it does, and packets that come later are a new
// stream, matched against the rules again.
const udpStreamIdleTimeout = 2 * time.Minute

// udpOverStreams is how many streams with a final verdict are remembered, for
// what was queued before the kernel had it.
const udpOverStreams = 1024

type udpStreamManager struct {
	factory *udpStreamFactory
	streams *streamTable[*udpStreamValue]
	now     func() time.Time
}

type udpStreamValue struct {
	Stream   *udpStream
	IPFlow   gopacket.Flow // from the client to the server
	UDPFlow  gopacket.Flow
	LastSeen time.Time
}

func newUDPStreamManager(factory *udpStreamFactory, maxStreams int, missed *missedStreams) *udpStreamManager {
	m := &udpStreamManager{factory: factory, now: time.Now}
	left := func(v *udpStreamValue) bool { return m.now().Sub(v.LastSeen) > udpStreamIdleTimeout }
	m.streams = newStreamTable(maxStreams, udpOverStreams, left, func(e *tableEntry[*udpStreamValue]) {
		if e.stage != stageOver && !left(e.value) {
			missed.pushedOut(e.value.Stream.info.SrcIP)
		}
		e.value.Stream.Close()
	})
	return m
}

// MatchWithContext takes a packet. reply tells that the kernel takes its sender
// for the side that did not begin.
func (m *udpStreamManager) MatchWithContext(ipFlow gopacket.Flow, udp *layers.UDP, uc *udpContext, reply bool) {
	now := m.now()
	udpFlow := udp.TransportFlow()
	key := newStreamKey(ipFlow, udpFlow)
	e := m.streams.get(key)
	if e != nil && now.Sub(e.value.LastSeen) > udpStreamIdleTimeout {
		// Idle for too long: what comes now is a new stream
		m.streams.remove(e)
		e.value.Stream.Close()
		e = nil
	}
	if e == nil {
		client, ports := ipFlow, udpFlow
		if reply {
			client, ports = ipFlow.Reverse(), udpFlow.Reverse()
		}
		value := &udpStreamValue{Stream: m.factory.New(client, ports), IPFlow: client, UDPFlow: ports}
		e = m.streams.add(key, client.Src(), stageJudged, value)
	}
	value := e.value
	rev := value.IPFlow != ipFlow || value.UDPFlow != udpFlow
	value.LastSeen = now
	if value.Stream.Accept(udp, rev, uc) {
		value.Stream.Feed(udp, rev, uc)
	}
	if len(value.Stream.activeEntries) == 0 {
		m.streams.move(e, stageOver)
	}
}

type udpStream struct {
	info          ruleset.StreamInfo
	virgin        bool // true if no packets have been processed
	logger        Logger
	monitor       bool
	ruleset       ruleset.Ruleset
	activeEntries []*udpStreamEntry
	lastVerdict   udpVerdict
	matches       matchReporter
}

type udpStreamEntry struct {
	Name     string
	Stream   analyzer.UDPStream
	HasLimit bool
	Quota    int
}

func (s *udpStream) Accept(udp *layers.UDP, rev bool, uc *udpContext) bool {
	if len(s.activeEntries) > 0 || s.virgin {
		// Make sure every stream matches against the ruleset at least once,
		// even if there are no activeEntries, as the ruleset may have built-in
		// properties that need to be matched.
		return true
	} else {
		uc.Verdict = s.lastVerdict
		return false
	}
}

func (s *udpStream) Feed(udp *layers.UDP, rev bool, uc *udpContext) {
	updated := false
	for i := len(s.activeEntries) - 1; i >= 0; i-- {
		// Important: reverse order so we can remove entries
		entry := s.activeEntries[i]
		update, closeUpdate, done := s.feedEntry(entry, rev, udp.Payload)
		up1 := processPropUpdate(s.info.Props, entry.Name, update)
		up2 := processPropUpdate(s.info.Props, entry.Name, closeUpdate)
		updated = updated || up1 || up2
		if done {
			s.activeEntries = append(s.activeEntries[:i], s.activeEntries[i+1:]...)
		}
	}
	if updated || s.virgin {
		s.virgin = false
		s.logger.UDPStreamPropUpdate(s.info, false)
		// Match properties against ruleset
		result := s.ruleset.Match(s.info)
		action, held := settleAction(ruleset.ProtocolUDP, result.Action, s.monitor)
		if action == ruleset.ActionModify {
			// Call the modifier instance
			udpMI, ok := result.ModInstance.(modifier.UDPModifierInstance)
			if !ok {
				// Not for UDP, fallback to maybe
				s.logger.ModifyError(s.info, errInvalidModifier)
				action = ruleset.ActionMaybe
			} else {
				var err error
				uc.Packet, err = udpMI.Process(udp.Payload)
				if err != nil {
					// Modifier error, fallback to maybe
					s.logger.ModifyError(s.info, err)
					action = ruleset.ActionMaybe
				}
			}
		}
		s.matches.report(s.logger, s.info, result.Matches, action, held)
		if held == ruleset.ActionBlock {
			// Monitor mode: the stream would have been blocked here. Let it
			// pass, with only the analyzers the rule used still at work: a rule
			// before it may have more to say about the same protocol. A held drop
			// or modify leaves the packet as it is and all of them at work.
			used := result.Matches[len(result.Matches)-1].Props
			s.keepEntries(func(e *udpStreamEntry) bool { return len(used[e.Name]) > 0 })
			if len(s.activeEntries) == 0 {
				action = ruleset.ActionAllow
			}
		}
		if action != ruleset.ActionMaybe {
			verdict, final := actionToUDPVerdict(action)
			s.lastVerdict = verdict
			uc.Verdict = verdict
			s.logger.UDPStreamAction(s.info, action, false)
			if final {
				s.closeActiveEntries()
			}
		}
	}
	if len(s.activeEntries) == 0 && uc.Verdict == udpVerdictAccept {
		// All entries are done but no verdict issued, accept stream
		s.lastVerdict = udpVerdictAcceptStream
		uc.Verdict = udpVerdictAcceptStream
		s.logger.UDPStreamAction(s.info, ruleset.ActionAllow, true)
	}
}

func (s *udpStream) Close() {
	s.closeActiveEntries()
}

// keepEntries closes the analyzers that keep is false for.
func (s *udpStream) keepEntries(keep func(*udpStreamEntry) bool) {
	updated := false
	kept := s.activeEntries[:0]
	for _, entry := range s.activeEntries {
		if keep(entry) {
			kept = append(kept, entry)
			continue
		}
		update := entry.Stream.Close(false)
		up := processPropUpdate(s.info.Props, entry.Name, update)
		updated = updated || up
	}
	clear(s.activeEntries[len(kept):])
	s.activeEntries = kept
	if updated {
		s.logger.UDPStreamPropUpdate(s.info, true)
	}
}

func (s *udpStream) closeActiveEntries() {
	s.keepEntries(func(*udpStreamEntry) bool { return false })
}

func (s *udpStream) feedEntry(entry *udpStreamEntry, rev bool, data []byte) (update *analyzer.PropUpdate, closeUpdate *analyzer.PropUpdate, done bool) {
	update, done = entry.Stream.Feed(rev, data)
	if entry.HasLimit {
		entry.Quota -= len(data)
		if entry.Quota <= 0 {
			// Quota exhausted, signal close
			closeUpdate = entry.Stream.Close(true)
			done = true
		}
	}
	return
}

func analyzersToUDPAnalyzers(ans []analyzer.Analyzer) []analyzer.UDPAnalyzer {
	udpAns := make([]analyzer.UDPAnalyzer, 0, len(ans))
	for _, a := range ans {
		if udpM, ok := a.(analyzer.UDPAnalyzer); ok {
			udpAns = append(udpAns, udpM)
		}
	}
	return udpAns
}

func actionToUDPVerdict(a ruleset.Action) (v udpVerdict, final bool) {
	switch a {
	case ruleset.ActionMaybe:
		return udpVerdictAccept, false
	case ruleset.ActionAllow:
		return udpVerdictAcceptStream, true
	case ruleset.ActionBlock:
		return udpVerdictDropStream, true
	case ruleset.ActionDrop:
		return udpVerdictDrop, false
	case ruleset.ActionModify:
		return udpVerdictAcceptModify, false
	default:
		// Should never happen
		return udpVerdictAccept, false
	}
}
