package cmd

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/q0wkp/omgfw/ruleset"
)

// counted is an engine and a packet IO that say what the test tells them to.
type counted struct {
	queue, socket, unseen, pushed uint64
	pushedBy                      string
	queueErr                      error
	busiest                       string
	busiestPackets, packets       uint64
}

func (c *counted) UpdateRuleset(ruleset.Ruleset) error        { return nil }
func (c *counted) Run(context.Context) error                  { return nil }
func (c *counted) UnseenStarts() uint64                       { return c.unseen }
func (c *counted) PushedOut() (uint64, string)                { return c.pushed, c.pushedBy }
func (c *counted) Dropped() (socket, queue uint64, err error) { return c.socket, c.queue, c.queueErr }
func (c *counted) Busiest() (string, uint64, uint64) {
	from, n, total := c.busiest, c.busiestPackets, c.packets
	c.busiest, c.busiestPackets, c.packets = "", 0, 0
	return from, n, total
}

func fieldsOf(fields []zap.Field) map[string]any {
	enc := zapcore.NewMapObjectEncoder()
	for _, f := range fields {
		f.AddTo(enc)
	}
	return enc.Fields
}

func TestUninspectedReport(t *testing.T) {
	logger = zap.NewNop()
	c := &counted{}
	r := uninspectedReport{en: c, drops: c}
	now := time.Unix(1_800_000_000, 0)
	tick := func() map[string]any {
		now = now.Add(uninspectedCheck)
		if f := r.look(now); f != nil {
			return fieldsOf(f)
		}
		return nil
	}

	// Ordinary traffic: nothing is said, and its packets are not held against a later flood.
	c.busiest, c.busiestPackets, c.packets = "10.77.0.4", 300, 400
	if got := tick(); got != nil {
		t.Fatalf("a line without a loss: %v", got)
	}

	// A flood overruns the queue: told at the next look, with the address that sent the most.
	c.queue, c.socket = 8, 2
	c.busiest, c.busiestPackets, c.packets = "10.77.0.9", 1900, 2000
	got := tick()
	if got == nil || got["droppedQueueFull"] != uint64(8) || got["droppedSocketFull"] != uint64(2) ||
		got["busiest"] != "10.77.0.9" || got["busiestPackets"] != uint64(1900) || got["packets"] != uint64(2000) {
		t.Fatalf("the flood: %v", got)
	}

	// It goes on: no second line within the minute, then one with all that was lost meanwhile.
	for range int(uninspectedInterval/uninspectedCheck) - 1 {
		c.queue += 10
		c.busiest, c.busiestPackets, c.packets = "10.77.0.9", c.busiestPackets+500, c.packets+510
		if got := tick(); got != nil {
			t.Fatalf("a second line within the minute: %v", got)
		}
	}
	c.queue += 10
	got = tick()
	if got == nil || got["droppedQueueFull"] != uint64(120) || got["busiest"] != "10.77.0.9" {
		t.Fatalf("the flood going on: %v", got)
	}

	// Quiet again.
	for range 30 {
		if got := tick(); got != nil {
			t.Fatalf("a line after the flood: %v", got)
		}
	}

	// The kernel's counter cannot be read: the packets the socket lost are still told.
	c.queueErr = errors.New("permission denied")
	c.queue, c.socket = 0, c.socket+5
	got = tick()
	if got == nil || got["droppedQueueFull"] != uint64(0) || got["droppedSocketFull"] != uint64(5) {
		t.Fatalf("without the kernel's counter: %v", got)
	}

	// Streams pushed out name who pushed them.
	c.pushed, c.pushedBy = 40, "10.77.0.9"
	now = now.Add(uninspectedInterval)
	got = tick()
	if got == nil || got["streamsPushedOut"] != uint64(40) || got["pushedOutBy"] != "10.77.0.9" {
		t.Fatalf("streams pushed out: %v", got)
	}
}
