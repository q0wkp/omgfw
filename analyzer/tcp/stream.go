package tcp

import "github.com/q0wkp/omgfw/analyzer"

var _ analyzer.TCPAnalyzer = (*StreamAnalyzer)(nil)

// StreamAnalyzer gives the rules the name "tcp" for what the engine finds while
// it puts a stream's segments in order. The engine sets the properties itself:
//
//	gap        the stream went on for a long time without its first byte. A
//	           sender sends what was lost again before it goes that far ahead,
//	           so this one held it back until inspection had given up waiting.
//	rewritten  the same bytes were sent twice with different contents. The
//	           receiver takes one of the two, and only the sender knows which:
//	           the other was made to be read here alone (a TTL that ends before
//	           the server is the usual way).
type StreamAnalyzer struct{}

func (a *StreamAnalyzer) Name() string {
	return "tcp"
}

func (a *StreamAnalyzer) Limit() int {
	return 0
}

func (a *StreamAnalyzer) NewTCP(info analyzer.TCPInfo, logger analyzer.Logger) analyzer.TCPStream {
	return streamStream{}
}

type streamStream struct{}

// Feed never keeps a stream under inspection.
func (streamStream) Feed(rev, start, end bool, skip int, data []byte) (u *analyzer.PropUpdate, done bool) {
	return nil, true
}

func (streamStream) Close(limited bool) *analyzer.PropUpdate {
	return nil
}
