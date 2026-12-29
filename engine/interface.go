package engine

import (
	"context"
	"time"

	"github.com/q0wkp/omgfw/io"
	"github.com/q0wkp/omgfw/ruleset"
)

// Engine is the main engine for omgfw.
type Engine interface {
	// UpdateRuleset updates the ruleset.
	UpdateRuleset(ruleset.Ruleset) error
	// Run runs the engine, until an error occurs or the context is cancelled.
	Run(context.Context) error
	// UnseenStarts is how many TCP streams there have been whose beginning was
	// not seen: they were opened while no engine ran, or before its rules were
	// in place. The analyzers cannot judge them.
	UnseenStarts() uint64
	// PushedOut is how many streams gave way to newer ones before they were
	// judged, because the tables were full, and the address that opened the last
	// of them. The address that opened the most gives way, so it is the one that
	// fills the tables.
	PushedOut() (n uint64, from string)
	// Busiest is the address that opened the streams of the most packets since
	// the last call, with its packets and all packets of that time. When packets
	// were lost because the program did not keep up, it is the one that sent the
	// flood.
	Busiest() (from string, packets, total uint64)
}

// Config is the configuration for the engine.
type Config struct {
	Logger  Logger
	IO      io.PacketIO
	Ruleset ruleset.Ruleset

	// Monitor makes the engine block, drop and modify nothing: the action a rule
	// would have taken is only logged (Logger.RuleMatch), and the traffic passes.
	Monitor bool

	Workers                          int // Number of workers. Zero or negative means auto (number of CPU cores).
	WorkerQueueSize                  int
	WorkerTCPMaxBufferedPagesTotal   int
	WorkerTCPMaxBufferedPagesPerConn int
	WorkerTCPMaxStreams              int
	WorkerUDPMaxStreams              int

	// Now is the clock, time.Now when it is nil. A recording is replayed with its
	// own.
	Now func() time.Time
}

// Logger is the combined logging interface for the engine, workers and analyzers.
type Logger interface {
	WorkerStart(id int)
	WorkerStop(id int)

	TCPStreamNew(workerID int, info ruleset.StreamInfo)
	TCPStreamPropUpdate(info ruleset.StreamInfo, close bool)
	TCPStreamAction(info ruleset.StreamInfo, action ruleset.Action, noMatch bool)

	UDPStreamNew(workerID int, info ruleset.StreamInfo)
	UDPStreamPropUpdate(info ruleset.StreamInfo, close bool)
	UDPStreamAction(info ruleset.StreamInfo, action ruleset.Action, noMatch bool)

	// RuleMatch is called once per stream for each rule that matched it.
	// action is what the rule's match did to the stream: ActionMaybe when it
	// did nothing but log. held is the action monitor mode kept the rule from
	// taking, ActionMaybe when it kept none.
	RuleMatch(info ruleset.StreamInfo, match ruleset.RuleMatch, action, held ruleset.Action)

	ModifyError(info ruleset.StreamInfo, err error)

	AnalyzerDebugf(streamID int64, name string, format string, args ...any)
	AnalyzerInfof(streamID int64, name string, format string, args ...any)
	AnalyzerErrorf(streamID int64, name string, format string, args ...any)
}
