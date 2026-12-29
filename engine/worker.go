package engine

import (
	"context"
	"net"
	"sync/atomic"
	"time"

	"github.com/q0wkp/omgfw/io"
	"github.com/q0wkp/omgfw/ruleset"

	"github.com/bwmarrin/snowflake"
	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

const (
	defaultChanSize                         = 64
	defaultTCPMaxBufferedPagesTotal         = 4096
	defaultTCPMaxBufferedPagesPerConnection = 64
	defaultTCPMaxStreams                    = 4096
	defaultUDPMaxStreams                    = 4096
)

type workerPacket struct {
	Packet     gopacket.Packet
	Reply      bool // the kernel takes the sender for the side that did not open the connection
	SetVerdict func(io.Verdict, []byte) error
}

type worker struct {
	id         int
	packetChan chan *workerPacket
	logger     Logger

	tcpStreamFactory *tcpStreamFactory
	tcpStreamManager *tcpStreamManager

	udpStreamFactory *udpStreamFactory
	udpStreamManager *udpStreamManager

	modSerializeBuffer gopacket.SerializeBuffer
}

type workerConfig struct {
	ID                         int
	ChanSize                   int
	Logger                     Logger
	Ruleset                    ruleset.Ruleset
	Monitor                    bool
	TCPMaxBufferedPagesTotal   int
	TCPMaxBufferedPagesPerConn int
	TCPMaxStreams              int
	UDPMaxStreams              int
	Missed                     *missedStreams
	Now                        func() time.Time
}

// missedStreams counts, for all workers, the streams that the analyzers could
// not judge.
type missedStreams struct {
	unseen atomic.Uint64 // their beginning was not seen
	pushed atomic.Uint64 // they gave way to newer ones
	from   atomic.Value  // a string: the address that opened the last of those
}

func (m *missedStreams) pushedOut(client net.IP) {
	m.from.Store(client.String())
	m.pushed.Add(1)
}

func (c *workerConfig) fillDefaults() {
	if c.ChanSize <= 0 {
		c.ChanSize = defaultChanSize
	}
	if c.TCPMaxBufferedPagesTotal <= 0 {
		c.TCPMaxBufferedPagesTotal = defaultTCPMaxBufferedPagesTotal
	}
	if c.TCPMaxBufferedPagesPerConn <= 0 {
		c.TCPMaxBufferedPagesPerConn = defaultTCPMaxBufferedPagesPerConnection
	}
	if c.TCPMaxStreams <= 0 {
		c.TCPMaxStreams = defaultTCPMaxStreams
	}
	if c.Missed == nil {
		c.Missed = new(missedStreams)
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.UDPMaxStreams <= 0 {
		c.UDPMaxStreams = defaultUDPMaxStreams
	}
}

func newWorker(config workerConfig) (*worker, error) {
	config.fillDefaults()
	sfNode, err := snowflake.NewNode(int64(config.ID))
	if err != nil {
		return nil, err
	}
	tcpSF := &tcpStreamFactory{
		WorkerID: config.ID,
		Logger:   config.Logger,
		Node:     sfNode,
		Monitor:  config.Monitor,
		Ruleset:  config.Ruleset,
	}
	tcpSM, err := newTCPStreamManager(tcpSF, config.TCPMaxStreams,
		config.TCPMaxBufferedPagesTotal, config.TCPMaxBufferedPagesPerConn, config.Missed)
	if err != nil {
		return nil, err
	}
	tcpSM.now = config.Now
	udpSF := &udpStreamFactory{
		WorkerID: config.ID,
		Logger:   config.Logger,
		Node:     sfNode,
		Monitor:  config.Monitor,
		Ruleset:  config.Ruleset,
	}
	udpSM := newUDPStreamManager(udpSF, config.UDPMaxStreams, config.Missed)
	udpSM.now = config.Now
	return &worker{
		id:                 config.ID,
		packetChan:         make(chan *workerPacket, config.ChanSize),
		logger:             config.Logger,
		tcpStreamFactory:   tcpSF,
		tcpStreamManager:   tcpSM,
		udpStreamFactory:   udpSF,
		udpStreamManager:   udpSM,
		modSerializeBuffer: gopacket.NewSerializeBuffer(),
	}, nil
}

func (w *worker) Feed(p *workerPacket) {
	w.packetChan <- p
}

func (w *worker) Run(ctx context.Context) {
	w.logger.WorkerStart(w.id)
	defer w.logger.WorkerStop(w.id)
	for {
		select {
		case <-ctx.Done():
			return
		case wPkt := <-w.packetChan:
			if wPkt == nil {
				// Closed
				return
			}
			v, b := w.handle(wPkt.Packet, wPkt.Reply)
			_ = wPkt.SetVerdict(v, b)
		}
	}
}

func (w *worker) UpdateRuleset(r ruleset.Ruleset) error {
	if err := w.tcpStreamFactory.UpdateRuleset(r); err != nil {
		return err
	}
	return w.udpStreamFactory.UpdateRuleset(r)
}

func (w *worker) handle(p gopacket.Packet, reply bool) (io.Verdict, []byte) {
	netLayer, trLayer := p.NetworkLayer(), p.TransportLayer()
	if netLayer == nil || trLayer == nil {
		// Invalid packet
		return io.VerdictAccept, nil
	}
	ipFlow := netLayer.NetworkFlow()
	switch tr := trLayer.(type) {
	case *layers.TCP:
		return io.Verdict(w.tcpStreamManager.Match(ipFlow, tr, reply)), nil
	case *layers.UDP:
		v, modPayload := w.handleUDP(ipFlow, tr, reply)
		if v == io.VerdictAcceptModify && modPayload != nil {
			tr.Payload = modPayload
			_ = tr.SetNetworkLayerForChecksum(netLayer)
			_ = w.modSerializeBuffer.Clear()
			err := gopacket.SerializePacket(w.modSerializeBuffer,
				gopacket.SerializeOptions{
					FixLengths:       true,
					ComputeChecksums: true,
				}, p)
			if err != nil {
				// Just accept without modification for now
				return io.VerdictAccept, nil
			}
			return v, w.modSerializeBuffer.Bytes()
		}
		return v, nil
	default:
		// Unsupported protocol
		return io.VerdictAccept, nil
	}
}

func (w *worker) handleUDP(ipFlow gopacket.Flow, udp *layers.UDP, reply bool) (io.Verdict, []byte) {
	ctx := &udpContext{
		Verdict: udpVerdictAccept,
	}
	w.udpStreamManager.MatchWithContext(ipFlow, udp, ctx, reply)
	return io.Verdict(ctx.Verdict), ctx.Packet
}
