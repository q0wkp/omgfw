package engine

import (
	"bytes"
	"container/list"
	"encoding/binary"
	"net"
	"sync"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
	"github.com/q0wkp/omgfw/io"
	"github.com/q0wkp/omgfw/ruleset"

	"github.com/bwmarrin/snowflake"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	lru "github.com/hashicorp/golang-lru/v2"
)

// tcpVerdict is a subset of io.Verdict for TCP streams.
// We don't allow modifying or dropping a single packet
// for TCP streams for now, as it doesn't make much sense.
type tcpVerdict io.Verdict

const (
	tcpVerdictAccept       = tcpVerdict(io.VerdictAccept)
	tcpVerdictAcceptStream = tcpVerdict(io.VerdictAcceptStream)
	tcpVerdictDropStream   = tcpVerdict(io.VerdictDropStream)
)

const (
	// tcpDecidedStreams is how many streams with a verdict are remembered. The
	// kernel sends no more packets of such a stream once it has the verdict, so
	// only what was queued before that comes here, and the queue is far shorter.
	tcpDecidedStreams = 1024
	// tcpOverStreams is how many streams are kept that have ended without a
	// verdict, tcpGoneStreams how many of those only by their ports. An end may
	// be a segment made not to reach the other side, and then both sides go on.
	tcpOverStreams = 256
	tcpGoneStreams = 4096
	// tcpSilent is how long a stream is silent before it counts as left behind,
	// as those of a device that was switched off are, and nobody is told when it
	// gives way to a new one.
	tcpSilent = 10 * time.Minute
)

// tcpStreamManager keeps the streams that are being inspected. A stream leaves
// it with its verdict: the packets after that never come here, the ones that end
// it included, so nothing else would tell that it is over.
type tcpStreamManager struct {
	factory      *tcpStreamFactory
	streams      *streamTable[*tcpStream]
	decided      *lru.Cache[streamKey, tcpDecision]
	gone         *lru.Cache[streamKey, struct{}]
	waiting      list.List // the streams with segments that wait to be put in order, the longest wait first
	pages        int       // that wait, of all streams
	pagesTotal   int
	pagesPerConn int
	missed       *missedStreams
	now          func() time.Time
}

type tcpDecision struct {
	verdict tcpVerdict
	atSYN   bool   // it was decided before any data, by a SYN
	isn     uint32 // with this number
}

func newTCPStreamManager(factory *tcpStreamFactory, maxStreams, pagesTotal, pagesPerConn int,
	missed *missedStreams,
) (*tcpStreamManager, error) {
	m := &tcpStreamManager{
		factory: factory, pagesTotal: pagesTotal, pagesPerConn: pagesPerConn, missed: missed, now: time.Now,
	}
	left := func(s *tcpStream) bool { return m.now().Sub(s.seen) >= tcpSilent }
	m.streams = newStreamTable(maxStreams, tcpOverStreams, left, func(e *tableEntry[*tcpStream]) {
		s := e.value
		switch {
		case e.stage == stageOver:
			m.gone.Add(e.key, struct{}{})
		case e.stage == stageJudged && !left(s):
			m.missed.pushedOut(s.info.SrcIP)
		}
		m.close(s)
	})
	var err error
	if m.gone, err = lru.New[streamKey, struct{}](tcpGoneStreams); err != nil {
		return nil, err
	}
	m.decided, err = lru.New[streamKey, tcpDecision](tcpDecidedStreams)
	return m, err
}

// close lets go of what a stream holds that is no longer in the table.
func (m *tcpStreamManager) close(s *tcpStream) {
	m.pages -= s.queued()
	m.wait(s, false)
	s.closeActiveEntries()
}

// wait puts a stream among those with segments that wait, or takes it out.
func (m *tcpStreamManager) wait(s *tcpStream, waits bool) {
	if waits && s.waits == nil {
		s.waits = m.waiting.PushBack(s)
	} else if !waits && s.waits != nil {
		m.waiting.Remove(s.waits)
		s.waits = nil
	}
}

// Match takes a packet. reply tells that the kernel takes its sender for the
// side that did not open the connection.
func (m *tcpStreamManager) Match(ipFlow gopacket.Flow, tcp *layers.TCP, reply bool) tcpVerdict {
	tcpFlow := tcp.TransportFlow()
	key := newStreamKey(ipFlow, tcpFlow)
	opens := tcp.SYN && !tcp.ACK
	if d, ok := m.decided.Get(key); ok {
		if !opens || (d.atSYN && d.isn == tcp.Seq) {
			return d.verdict
		}
		// Another connection between the same ports, which small devices open
		// with the same number too
		m.decided.Remove(key)
	}
	e := m.streams.get(key)
	if e != nil && e.value.answersAnew(tcp) {
		// What the server answers is the first packet of another connection
		old := e.value
		m.streams.remove(e)
		m.close(old)
		e = m.open(key, old.ipFlow, old.tcpFlow, false, old.again)
		if verdict := m.feed(e, false, old.again); verdict != tcpVerdictAccept {
			return verdict
		}
	}
	if e == nil {
		if reply || (tcp.SYN && tcp.ACK) {
			e = m.open(key, ipFlow.Reverse(), tcpFlow.Reverse(), true, tcp)
		} else {
			e = m.open(key, ipFlow, tcpFlow, false, tcp)
		}
	}
	rev := ipFlow != e.value.ipFlow || tcpFlow != e.value.tcpFlow
	if opens && !rev && e.value.seen != (time.Time{}) {
		// The same SYN again, or another connection between the same ports. If
		// the server takes it for one, its answer says so: a SYN in the middle of
		// a connection changes nothing for it, and must not end the inspection.
		e.value.again = &layers.TCP{SYN: true, Seq: tcp.Seq}
		e.value.again.Payload = bytes.Clone(tcp.Payload)
		return tcpVerdictAccept
	}
	return m.feed(e, rev, tcp)
}

// open begins the inspection of a stream, whose client the flows begin with, at
// its first packet here, which the server sent when rev is true.
func (m *tcpStreamManager) open(key streamKey, ipFlow, tcpFlow gopacket.Flow, rev bool,
	tcp *layers.TCP,
) *tableEntry[*tcpStream] {
	s := m.factory.New(ipFlow, tcpFlow)
	s.syn, s.isn = tcp.SYN && !tcp.ACK, tcp.Seq
	if !s.syn {
		m.missed.unseen.Add(1)
	}
	if s.syn {
		m.gone.Remove(key)
	} else if len(tcp.Payload) > 0 && m.gone.Remove(key) {
		s.over = &tcpOver{rev: rev, end: tcp.Seq + uint32(len(tcp.Payload))}
	}
	return m.streams.add(key, ipFlow.Src(), stageOpened, s)
}

// feed hands a packet to its stream, and keeps the tables in line with it.
func (m *tcpStreamManager) feed(e *tableEntry[*tcpStream], rev bool, tcp *layers.TCP) tcpVerdict {
	s := e.value
	s.seen = m.now()
	queued := s.queued()
	verdict := s.Feed(rev, tcp, m.pagesPerConn)
	if verdict != tcpVerdictAccept {
		// What waited is still counted as before the packet
		m.pages += s.queued() - queued
		m.streams.remove(e)
		m.close(s)
		atSYN := s.syn && !s.halves[0].read && !s.halves[1].read
		m.decided.Add(e.key, tcpDecision{verdict: verdict, atSYN: atSYN, isn: s.isn})
		return verdict
	}
	m.pages += s.queued() - queued
	m.wait(s, s.queued() > 0)
	for m.pages > m.pagesTotal {
		// A hole that is this old is hardly one that the network made
		oldest := m.waiting.Front().Value.(*tcpStream)
		m.pages -= oldest.queued()
		m.wait(oldest, false)
		oldest.drop()
	}
	switch {
	case s.halves[0].reset || s.halves[1].reset || (s.halves[0].ended && s.halves[1].ended):
		m.streams.move(e, stageOver)
	case s.analyzed:
		m.streams.move(e, stageJudged)
	}
	return verdict
}

type tcpStreamFactory struct {
	WorkerID int
	Logger   Logger
	Node     *snowflake.Node
	Monitor  bool

	RulesetMutex sync.RWMutex
	Ruleset      ruleset.Ruleset
}

// New returns the stream between two endpoints, the client's first.
func (f *tcpStreamFactory) New(ipFlow, tcpFlow gopacket.Flow) *tcpStream {
	id := f.Node.Generate()
	ipSrc, ipDst := net.IP(ipFlow.Src().Raw()), net.IP(ipFlow.Dst().Raw())
	info := ruleset.StreamInfo{
		ID:       id.Int64(),
		Protocol: ruleset.ProtocolTCP,
		SrcIP:    ipSrc,
		DstIP:    ipDst,
		SrcPort:  binary.BigEndian.Uint16(tcpFlow.Src().Raw()),
		DstPort:  binary.BigEndian.Uint16(tcpFlow.Dst().Raw()),
		Props:    make(analyzer.CombinedPropMap),
	}
	f.Logger.TCPStreamNew(f.WorkerID, info)
	f.RulesetMutex.RLock()
	rs := f.Ruleset
	f.RulesetMutex.RUnlock()
	return &tcpStream{
		ipFlow:  ipFlow,
		tcpFlow: tcpFlow,
		info:    info,
		virgin:  true,
		logger:  f.Logger,
		monitor: f.Monitor,
		ruleset: rs,
	}
}

func (f *tcpStreamFactory) UpdateRuleset(r ruleset.Ruleset) error {
	f.RulesetMutex.Lock()
	defer f.RulesetMutex.Unlock()
	f.Ruleset = r
	return nil
}

// tcpOver is data that came after the end of a connection. A device that slept
// sends such data to a server that closed the connection long ago, and nobody
// answers. Once the other side acknowledges it, the end was none.
type tcpOver struct {
	rev bool   // the server sent it
	end uint32 // the number after its last byte
}

type tcpStream struct {
	ipFlow, tcpFlow gopacket.Flow // from the client to the server
	syn             bool          // the client's SYN was seen,
	isn             uint32        // with this number
	halves          [2]tcpHalf    // from the client, from the server
	again           *layers.TCP   // a SYN that came later, until the server says whether it opens another connection
	seen            time.Time     // when the last packet came
	waits           *list.Element // in the manager's list of streams with segments that wait
	lost            bool          // data of it was let go that nobody read, which is still to be noted
	over            *tcpOver      // the first data after its end, until the other side acknowledges it

	info          ruleset.StreamInfo
	virgin        bool // true if no packets have been processed
	analyzed      bool // the analyzers were started
	logger        Logger
	monitor       bool
	ruleset       ruleset.Ruleset
	activeEntries []*tcpStreamEntry
	matches       matchReporter
}

// answersAnew tells whether a packet is the server's answer to a later SYN of
// the client, with which another connection between the same ports begins. A
// server that has the connection still acknowledges that instead, and one that
// has seen the first SYN twice answers with the same number as before.
func (s *tcpStream) answersAnew(tcp *layers.TCP) bool {
	if s.again == nil || !tcp.SYN || !tcp.ACK || tcp.TransportFlow() == s.tcpFlow {
		return false
	}
	first, server := s.again.Seq+1, &s.halves[1]
	return tcp.Ack-first <= uint32(len(s.again.Payload)) &&
		!(s.syn && s.isn+1 == first && (!server.known || tcp.Seq+1 == server.first))
}

// queued is how many pages of the stream wait to be put in order.
func (s *tcpStream) queued() int {
	return s.halves[0].queued + s.halves[1].queued
}

// drop lets go of what waits to be put in order.
func (s *tcpStream) drop() {
	for i := range s.halves {
		s.halves[i].queue, s.halves[i].queued = nil, 0
	}
	s.lost = true
}

type tcpStreamEntry struct {
	Name     string
	Stream   analyzer.TCPStream
	HasLimit bool
	Quota    int
}

// Feed takes a packet of the stream. pages is how much of its direction may wait
// to be put in order.
func (s *tcpStream) Feed(rev bool, tcp *layers.TCP, pages int) tcpVerdict {
	half, other := &s.halves[0], &s.halves[1]
	if rev {
		half, other = other, half
	}
	if s.over != nil && rev != s.over.rev && tcp.ACK && !tcp.RST && int32(tcp.Ack-s.over.end) >= 0 {
		s.over, s.lost = nil, true
	}
	if tcp.ACK {
		other.acknowledge(tcp.Ack, len(tcp.Payload) == 0 && !tcp.SYN && !tcp.FIN && !tcp.RST)
	}
	verdict := tcpVerdictAccept
	if s.virgin {
		// Make sure every stream matches against the ruleset at least once,
		// even if there are no activeEntries, as the ruleset may have built-in
		// properties that need to be matched.
		s.virgin = false
		if verdict = s.match(); verdict != tcpVerdictAccept {
			return verdict
		}
	}
	if s.over != nil {
		return tcpVerdictAccept
	}
	if s.lost {
		s.lost = false
		if verdict = s.noteEvents(tcpEvents{gap: true}); verdict != tcpVerdictAccept {
			return verdict
		}
	}
	half.add(tcp, pages, tcpReader{
		deliver: func(start, end bool, skip int, data []byte) bool {
			if len(data) == 0 && !s.analyzed {
				// A connection that is opened and never used costs no analyzers
				return true
			}
			verdict = s.deliver(rev, start, end, skip, data)
			return verdict == tcpVerdictAccept
		},
		note: func(ev tcpEvents) bool {
			verdict = s.noteEvents(ev)
			return verdict == tcpVerdictAccept
		},
	})
	return verdict
}

// noteEvents sets the properties of the analyzer "tcp".
func (s *tcpStream) noteEvents(ev tcpEvents) tcpVerdict {
	const name = "tcp"
	m := s.info.Props[name]
	if (!ev.gap || m["gap"] == true) && (!ev.rewritten || m["rewritten"] == true) {
		return tcpVerdictAccept
	}
	update := &analyzer.PropUpdate{Type: analyzer.PropUpdateMerge, M: analyzer.PropMap{}}
	if ev.gap {
		update.M["gap"] = true
	}
	if ev.rewritten {
		update.M["rewritten"] = true
	}
	processPropUpdate(s.info.Props, name, update)
	return s.match()
}

// deliver hands data that is in order to the analyzers.
func (s *tcpStream) deliver(rev, start, end bool, skip int, data []byte) tcpVerdict {
	if !s.analyzed {
		s.analyzed = true
		s.startAnalyzers()
	}
	updated := false
	for i := len(s.activeEntries) - 1; i >= 0; i-- {
		// Important: reverse order so we can remove entries
		entry := s.activeEntries[i]
		update, closeUpdate, done := s.feedEntry(entry, rev, start, end, skip, data)
		up1 := processPropUpdate(s.info.Props, entry.Name, update)
		up2 := processPropUpdate(s.info.Props, entry.Name, closeUpdate)
		updated = updated || up1 || up2
		if done {
			s.activeEntries = append(s.activeEntries[:i], s.activeEntries[i+1:]...)
		}
	}
	verdict := tcpVerdictAccept
	if updated {
		verdict = s.match()
	}
	if len(s.activeEntries) == 0 && verdict == tcpVerdictAccept {
		// All entries are done but no verdict issued, accept stream
		verdict = tcpVerdictAcceptStream
		s.logger.TCPStreamAction(s.info, ruleset.ActionAllow, true)
	}
	return verdict
}

// match evaluates the ruleset on the stream's properties.
func (s *tcpStream) match() tcpVerdict {
	s.logger.TCPStreamPropUpdate(s.info, false)
	result := s.ruleset.Match(s.info)
	action, held := settleAction(ruleset.ProtocolTCP, result.Action, s.monitor)
	s.matches.report(s.logger, s.info, result.Matches, action, held)
	if held == ruleset.ActionBlock {
		// Monitor mode: the stream would have been blocked here. Let it pass,
		// with only the analyzers the rule used still at work: a rule before it
		// may have more to say about the same protocol.
		used := result.Matches[len(result.Matches)-1].Props
		s.keepEntries(func(e *tcpStreamEntry) bool { return len(used[e.Name]) > 0 })
		if len(s.activeEntries) == 0 {
			action = ruleset.ActionAllow
		}
	}
	if action == ruleset.ActionMaybe {
		return tcpVerdictAccept
	}
	s.logger.TCPStreamAction(s.info, action, false)
	// Verdict issued, no need to process any more packets
	s.closeActiveEntries()
	return actionToTCPVerdict(action)
}

func (s *tcpStream) startAnalyzers() {
	ans := analyzersToTCPAnalyzers(s.ruleset.Analyzers(s.info))
	s.activeEntries = make([]*tcpStreamEntry, 0, len(ans))
	for _, a := range ans {
		s.activeEntries = append(s.activeEntries, &tcpStreamEntry{
			Name: a.Name(),
			Stream: a.NewTCP(analyzer.TCPInfo{
				SrcIP:   s.info.SrcIP,
				DstIP:   s.info.DstIP,
				SrcPort: s.info.SrcPort,
				DstPort: s.info.DstPort,
			}, &analyzerLogger{
				StreamID: s.info.ID,
				Name:     a.Name(),
				Logger:   s.logger,
			}),
			HasLimit: a.Limit() > 0,
			Quota:    a.Limit(),
		})
	}
}

// keepEntries closes the analyzers that keep is false for.
func (s *tcpStream) keepEntries(keep func(*tcpStreamEntry) bool) {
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
		s.logger.TCPStreamPropUpdate(s.info, true)
	}
}

func (s *tcpStream) closeActiveEntries() {
	s.keepEntries(func(*tcpStreamEntry) bool { return false })
}

func (s *tcpStream) feedEntry(entry *tcpStreamEntry, rev, start, end bool, skip int, data []byte) (update *analyzer.PropUpdate, closeUpdate *analyzer.PropUpdate, done bool) {
	if !entry.HasLimit {
		update, done = entry.Stream.Feed(rev, start, end, skip, data)
	} else {
		qData := data[:min(len(data), entry.Quota)]
		update, done = entry.Stream.Feed(rev, start, end, skip, qData)
		entry.Quota -= len(qData)
		if entry.Quota <= 0 {
			// Quota exhausted, signal close
			closeUpdate = entry.Stream.Close(true)
			done = true
		}
	}
	return
}

func analyzersToTCPAnalyzers(ans []analyzer.Analyzer) []analyzer.TCPAnalyzer {
	tcpAns := make([]analyzer.TCPAnalyzer, 0, len(ans))
	for _, a := range ans {
		if tcpM, ok := a.(analyzer.TCPAnalyzer); ok {
			tcpAns = append(tcpAns, tcpM)
		}
	}
	return tcpAns
}

func actionToTCPVerdict(a ruleset.Action) tcpVerdict {
	switch a {
	case ruleset.ActionMaybe, ruleset.ActionAllow, ruleset.ActionModify:
		return tcpVerdictAcceptStream
	case ruleset.ActionBlock, ruleset.ActionDrop:
		return tcpVerdictDropStream
	default:
		// Should never happen
		return tcpVerdictAcceptStream
	}
}
