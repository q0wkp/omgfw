package engine

import (
	"context"
	"encoding/binary"
	"net/netip"
	"runtime"
	"sync"

	"github.com/q0wkp/omgfw/io"
	"github.com/q0wkp/omgfw/ruleset"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

var _ Engine = (*engine)(nil)

type engine struct {
	logger  Logger
	io      io.PacketIO
	workers []*worker
	missed  *missedStreams
	senders senders
}

func NewEngine(config Config) (Engine, error) {
	workerCount := config.Workers
	if workerCount <= 0 {
		workerCount = runtime.NumCPU()
	}
	var err error
	workers := make([]*worker, workerCount)
	missed := new(missedStreams)
	for i := range workers {
		workers[i], err = newWorker(workerConfig{
			ID:                         i,
			ChanSize:                   config.WorkerQueueSize,
			Logger:                     config.Logger,
			Ruleset:                    config.Ruleset,
			Monitor:                    config.Monitor,
			TCPMaxBufferedPagesTotal:   config.WorkerTCPMaxBufferedPagesTotal,
			TCPMaxBufferedPagesPerConn: config.WorkerTCPMaxBufferedPagesPerConn,
			TCPMaxStreams:              config.WorkerTCPMaxStreams,
			Missed:                     missed,
			Now:                        config.Now,
			UDPMaxStreams:              config.WorkerUDPMaxStreams,
		})
		if err != nil {
			return nil, err
		}
	}
	return &engine{
		logger:  config.Logger,
		io:      config.IO,
		workers: workers,
		missed:  missed,
	}, nil
}

func (e *engine) UnseenStarts() uint64 {
	return e.missed.unseen.Load()
}

func (e *engine) PushedOut() (n uint64, from string) {
	from, _ = e.missed.from.Load().(string)
	return e.missed.pushed.Load(), from
}

func (e *engine) Busiest() (from string, packets, total uint64) {
	return e.senders.take()
}

func (e *engine) UpdateRuleset(r ruleset.Ruleset) error {
	for _, w := range e.workers {
		if err := w.UpdateRuleset(r); err != nil {
			return err
		}
	}
	return nil
}

func (e *engine) Run(ctx context.Context) error {
	ioCtx, ioCancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	defer func() {
		ioCancel()
		workers.Wait()
	}()

	// Start workers
	for _, w := range e.workers {
		workers.Go(func() { w.Run(ioCtx) })
	}

	// Register IO callback
	errChan := make(chan error, 1)
	err := e.io.Register(ioCtx, func(p io.Packet, err error) bool {
		if err != nil {
			errChan <- err
			return false
		}
		return e.dispatch(p)
	})
	if err != nil {
		return err
	}

	// Block until IO errors or context is cancelled
	select {
	case err := <-errChan:
		return err
	case <-ctx.Done():
		return nil
	}
}

// dispatch dispatches a packet to a worker.
func (e *engine) dispatch(p io.Packet) bool {
	data := p.Data()
	ipVersion := data[0] >> 4
	var layerType gopacket.LayerType
	if ipVersion == 4 {
		layerType = layers.LayerTypeIPv4
	} else if ipVersion == 6 {
		layerType = layers.LayerTypeIPv6
	} else {
		// Unsupported network layer
		_ = e.io.SetVerdict(p, io.VerdictAcceptStream, nil)
		return true
	}
	// Load balance by stream, so that all of a stream's packets go to one worker
	packet := decodePacket(data, layerType)
	if n := packet.NetworkLayer(); n != nil {
		// The end that opened the stream: a reply goes to it
		from := n.NetworkFlow().Src()
		if p.Reply() {
			from = n.NetworkFlow().Dst()
		}
		if a, ok := netip.AddrFromSlice(from.Raw()); ok {
			e.senders.add(a.Unmap())
		}
	}
	index := workerHash(p.StreamID(), packet) % uint32(len(e.workers))
	e.workers[index].Feed(&workerPacket{
		Packet: packet,
		Reply:  p.Reply(),
		SetVerdict: func(v io.Verdict, b []byte) error {
			return e.io.SetVerdict(p, v, b)
		},
	})
	return true
}

// decodePacket decodes a packet whose data nobody changes. gopacket gives up on
// an IPv4 option of two bytes, its type and its length alone, which Linux takes
// and forwards. Such a packet is decoded again without its options, so that a
// device cannot hide its packets with one.
func decodePacket(data []byte, layerType gopacket.LayerType) gopacket.Packet {
	options := gopacket.DecodeOptions{Lazy: true, NoCopy: true}
	packet := gopacket.NewPacket(data, layerType, options)
	const minHeader = 20
	headerLen := int(data[0]&0x0f) * 4
	if layerType != layers.LayerTypeIPv4 || headerLen <= minHeader || headerLen > len(data) || packet.TransportLayer() != nil {
		return packet
	}
	plain := make([]byte, 0, len(data)-headerLen+minHeader)
	plain = append(append(plain, data[:minHeader]...), data[headerLen:]...)
	plain[0] = 4<<4 | minHeader/4
	binary.BigEndian.PutUint16(plain[2:], uint16(len(plain)))
	return gopacket.NewPacket(plain, layerType, options)
}
