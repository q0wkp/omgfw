// Package capture reads recordings (pcap, pcapng) for applications: which ones a recording shows, and what sets the
// connections of one application apart from a background, as rows for the tables of package apps.
package capture

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/q0wkp/omgfw/analyzer"
	"github.com/q0wkp/omgfw/analyzer/app"
	"github.com/q0wkp/omgfw/analyzer/tcp"
	"github.com/q0wkp/omgfw/analyzer/udp"
	"github.com/q0wkp/omgfw/apps"
	"github.com/q0wkp/omgfw/engine"
	omgfwIO "github.com/q0wkp/omgfw/io"
	"github.com/q0wkp/omgfw/ruleset"

	"github.com/google/gopacket/layers"
)

// watching is a ruleset that has its analyzers look at everything and decides nothing.
type watching []analyzer.Analyzer

func (w watching) Analyzers(ruleset.StreamInfo) []analyzer.Analyzer { return w }

func (w watching) Match(ruleset.StreamInfo) ruleset.MatchResult {
	return ruleset.MatchResult{Action: ruleset.ActionMaybe}
}

// onUpdate is an engine's logger that passes on what is found of a connection each time there is more.
type onUpdate func(ruleset.StreamInfo)

func (f onUpdate) TCPStreamPropUpdate(info ruleset.StreamInfo, close bool)                  { f(info) }
func (f onUpdate) UDPStreamPropUpdate(info ruleset.StreamInfo, close bool)                  { f(info) }
func (f onUpdate) WorkerStart(int)                                                          {}
func (f onUpdate) WorkerStop(int)                                                           {}
func (f onUpdate) TCPStreamNew(int, ruleset.StreamInfo)                                     {}
func (f onUpdate) TCPStreamAction(ruleset.StreamInfo, ruleset.Action, bool)                 {}
func (f onUpdate) UDPStreamNew(int, ruleset.StreamInfo)                                     {}
func (f onUpdate) UDPStreamAction(ruleset.StreamInfo, ruleset.Action, bool)                 {}
func (f onUpdate) ModifyError(ruleset.StreamInfo, error)                                    {}
func (f onUpdate) AnalyzerDebugf(int64, string, string, ...any)                             {}
func (f onUpdate) AnalyzerInfof(int64, string, string, ...any)                              {}
func (f onUpdate) AnalyzerErrorf(int64, string, string, ...any)                             {}
func (f onUpdate) RuleMatch(_ ruleset.StreamInfo, _ ruleset.RuleMatch, _, _ ruleset.Action) {}

// read passes the recordings through an engine with the analyzers.
func read(ctx context.Context, files []string, analyzers func(now func() time.Time) []analyzer.Analyzer,
	update func(ruleset.StreamInfo, time.Time)) error {
	source := omgfwIO.NewRecordingPacketIO(files)
	en, err := engine.NewEngine(engine.Config{
		Logger:  onUpdate(func(info ruleset.StreamInfo) { update(info, source.Now()) }),
		IO:      source,
		Ruleset: watching(analyzers(source.Now)),
		Monitor: true,
		Workers: 1, // one packet is judged before the next is read
		Now:     source.Now,
	})
	if err != nil {
		return err
	}
	if err := en.Run(ctx); !errors.Is(err, io.EOF) {
		return err
	}
	return ctx.Err()
}

// Found is one connection that an application was recognised by.
type Found struct {
	Time           time.Time
	Transport      string
	Device, Server netip.AddrPort
	ID, Name, Kind string
	Sure           bool
	Signs          []string
}

// Find calls found for each connection an application is recognised by, again when more of it is known.
func Find(ctx context.Context, files []string, tables *apps.Tables, current *apps.Current, found func(id int64, f Found)) error {
	return read(ctx, files, func(now func() time.Time) []analyzer.Analyzer {
		a := app.New(tables, current)
		a.Now = now
		return []analyzer.Analyzer{a}
	}, func(info ruleset.StreamInfo, now time.Time) {
		p := info.Props["app"]
		if len(p) == 0 {
			return
		}
		f := Found{Time: now, Transport: info.Protocol.String(), Device: addrPort(info.SrcIP, info.SrcPort),
			Server: addrPort(info.DstIP, info.DstPort)}
		f.ID, _ = p["id"].(string)
		f.Name, _ = p["name"].(string)
		f.Kind, _ = p["kind"].(string)
		f.Sure, _ = p["sure"].(bool)
		f.Signs, _ = p["signs"].([]string)
		found(info.ID, f)
	})
}

func addrPort(ip net.IP, port uint16) netip.AddrPort {
	a, _ := netip.AddrFromSlice(ip)
	return netip.AddrPortFrom(a.Unmap(), port)
}

// Conn is what the beginning of a connection showed.
type Conn struct {
	Transport string
	Server    netip.AddrPort
	Name      string // the server's, that the connection carried
	Looked    string // the name that was looked up to get the address
	JA3       string
	Agent     string
	Known     bool   // a protocol that is no application's own: NTP and the like, TLS, HTTP, QUIC
	Up        []byte // the first bytes of the client's first data
	UpLen     int
	Down      []byte

	lookup bool // a DNS query
}

// Conns reads the connections of recordings. It leaves out those with a server on the local network, those that
// carried nothing, and look-ups, whose names stand with the connections they were for.
func Conns(ctx context.Context, files []string) ([]*Conn, error) {
	conns := make(map[int64]*Conn)
	var order []int64
	looked := make(map[netip.Addr]string)
	err := read(ctx, files, func(func() time.Time) []analyzer.Analyzer {
		return []analyzer.Analyzer{&app.OpeningAnalyzer{}, &tcp.TLSAnalyzer{}, &tcp.HTTPAnalyzer{}, &udp.QUICAnalyzer{},
			&udp.DNSAnalyzer{}}
	}, func(info ruleset.StreamInfo, _ time.Time) {
		learnAnswers(info.Props["dns"], looked)
		server := addrPort(info.DstIP, info.DstPort)
		if a := server.Addr(); !a.IsGlobalUnicast() || a.IsPrivate() {
			return
		}
		c := conns[info.ID]
		if c == nil {
			c = &Conn{Transport: info.Protocol.String(), Server: server, Looked: looked[server.Addr()], Known: commonPort(server.Port())}
			conns[info.ID] = c
			order = append(order, info.ID)
		}
		c.take(info.Props)
	})
	if err != nil {
		return nil, err
	}
	list := make([]*Conn, 0, len(order))
	for _, id := range order {
		if c := conns[id]; c.UpLen > 0 && !c.lookup {
			list = append(list, c)
		}
	}
	return list, nil
}

func (c *Conn) take(props analyzer.CombinedPropMap) {
	c.Up, c.UpLen = firstOf(props, "up", c.Up, c.UpLen)
	c.Down, _ = firstOf(props, "down", c.Down, 0)
	text := func(an, key string) string {
		s, _ := props.Get(an, key).(string)
		return s
	}
	for _, an := range []string{"tls", "quic"} {
		if props.Get(an, "req") != nil {
			c.Known = true
			c.Name = text(an, "req.sni")
			c.JA3 = text(an, "req.ja3")
		}
	}
	if len(props["dns"]) > 0 {
		c.lookup = true
	}
	if props.Get("http", "req.method") != nil {
		c.Known = true
		headers, _ := props.Get("http", "req.headers").(analyzer.PropMap)
		c.Name, _ = headers["host"].(string)
		if h, _, err := net.SplitHostPort(c.Name); err == nil {
			c.Name = h
		}
		c.Agent, _ = headers["user-agent"].(string)
	}
}

func firstOf(props analyzer.CombinedPropMap, side string, data []byte, n int) ([]byte, int) {
	text, ok := props.Get("opening", side+".hex").(string)
	if !ok || data != nil {
		return data, n
	}
	data, _ = hex.DecodeString(text)
	n, _ = props.Get("opening", side+".len").(int)
	return data, n
}

// commonPort tells whether a server's port is that of a protocol every system speaks.
func commonPort(port uint16) bool {
	switch port {
	case 53, 67, 123, 137, 853, 1900, 3478, 5353:
		return true
	}
	return false
}

func learnAnswers(dns analyzer.PropMap, looked map[netip.Addr]string) {
	questions, _ := dns["questions"].([]analyzer.PropMap)
	answers, _ := dns["answers"].([]analyzer.PropMap)
	if len(questions) != 1 {
		return
	}
	name, _ := questions[0]["name"].(string)
	for _, r := range answers {
		key := "a"
		if r["type"] == layers.DNSTypeAAAA {
			key = "aaaa"
		}
		if s, ok := r[key].(string); ok {
			if a, err := netip.ParseAddr(s); err == nil {
				looked[a.Unmap()] = name
			}
		}
	}
}
