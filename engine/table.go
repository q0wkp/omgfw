package engine

import (
	"container/heap"
	"container/list"

	"github.com/google/gopacket"
)

// streamStage says how much would be lost with a stream that is forgotten.
type streamStage int

const (
	stageOpened streamStage = iota // nothing was sent yet
	stageJudged                    // the analyzers are at work on it
	stageOver                      // it has ended, or has its verdict
	streamStages
)

// streamTable keeps the streams of a worker.
//
// A table that is full gives a new stream the room of one that is left behind,
// silent for so long that nobody misses it, whoever opened it. When there is
// none, the address that opened the most has to make room, so a device that
// opens thousands of connections pushes out its own and no other device's. Of
// those the ones that sent nothing go first, then the one that was silent for
// longest. Streams that are over do not count: a few of them are kept besides,
// since what seems an end may be none.
type streamTable[V any] struct {
	max     int // streams that are not over
	maxOver int
	left    func(v V) bool         // whether a stream is left behind
	out     func(e *tableEntry[V]) // called with an entry that gives way
	entries map[streamKey]*tableEntry[V]
	clients map[gopacket.Endpoint]*tableClient[V]
	most    clientHeap[V]
	last    list.List // the streams that are not over, the one with the latest packet first
	over    list.List
}

type tableEntry[V any] struct {
	value  V
	key    streamKey
	client *tableClient[V]
	stage  streamStage
	place  *list.Element // in the list of its stage
	since  *list.Element // in last, nil when it is over
}

// tableClient holds the streams of the address that opened them, the ones that
// are over left out.
type tableClient[V any] struct {
	addr    gopacket.Endpoint
	streams [stageOver]list.List
	at      int // in the heap
}

func (c *tableClient[V]) count() int {
	return c.streams[stageOpened].Len() + c.streams[stageJudged].Len()
}

func newStreamTable[V any](maxStreams, maxOver int, left func(V) bool, out func(*tableEntry[V])) *streamTable[V] {
	return &streamTable[V]{
		max:     maxStreams,
		maxOver: maxOver,
		left:    left,
		out:     out,
		entries: make(map[streamKey]*tableEntry[V]),
		clients: make(map[gopacket.Endpoint]*tableClient[V]),
	}
}

// get returns the entry of a stream that has a packet, nil when there is none.
func (t *streamTable[V]) get(key streamKey) *tableEntry[V] {
	e := t.entries[key]
	if e != nil {
		t.list(e).MoveToFront(e.place)
		if e.since != nil {
			t.last.MoveToFront(e.since)
		}
	}
	return e
}

// add puts a stream in that is not in the table.
func (t *streamTable[V]) add(key streamKey, client gopacket.Endpoint, stage streamStage, v V) *tableEntry[V] {
	for stage != stageOver && len(t.entries)-t.over.Len() >= t.max {
		if e := t.last.Back().Value.(*tableEntry[V]); t.left(e.value) {
			t.push(e)
			continue
		}
		c := t.most[0]
		oldest := c.streams[stageOpened].Back()
		if oldest == nil {
			oldest = c.streams[stageJudged].Back()
		}
		t.push(oldest.Value.(*tableEntry[V]))
	}
	c := t.clients[client]
	if c == nil {
		c = &tableClient[V]{addr: client}
		t.clients[client] = c
		heap.Push(&t.most, c)
	}
	e := &tableEntry[V]{value: v, key: key, client: c, stage: stage}
	t.entries[key] = e
	if stage != stageOver {
		e.since = t.last.PushFront(e)
	}
	t.enter(e)
	return e
}

// move brings a stream to a later stage.
func (t *streamTable[V]) move(e *tableEntry[V], stage streamStage) {
	if e.stage >= stage {
		return
	}
	t.leave(e)
	e.stage = stage
	if stage == stageOver {
		t.last.Remove(e.since)
		e.since = nil
	}
	t.enter(e)
}

func (t *streamTable[V]) remove(e *tableEntry[V]) {
	delete(t.entries, e.key)
	t.leave(e)
	if e.since != nil {
		t.last.Remove(e.since)
	}
	if c := e.client; c.count() == 0 && t.clients[c.addr] == c {
		t.forget(c)
	}
}

func (t *streamTable[V]) push(e *tableEntry[V]) {
	t.remove(e)
	t.out(e)
}

func (t *streamTable[V]) list(e *tableEntry[V]) *list.List {
	if e.stage == stageOver {
		return &t.over
	}
	return &e.client.streams[e.stage]
}

func (t *streamTable[V]) enter(e *tableEntry[V]) {
	e.place = t.list(e).PushFront(e)
	if e.stage != stageOver {
		heap.Fix(&t.most, e.client.at)
		return
	}
	if c := e.client; c.count() == 0 {
		t.forget(c)
	}
	if t.over.Len() > t.maxOver {
		t.push(t.over.Back().Value.(*tableEntry[V]))
	}
}

func (t *streamTable[V]) leave(e *tableEntry[V]) {
	t.list(e).Remove(e.place)
	if e.stage != stageOver {
		heap.Fix(&t.most, e.client.at)
	}
}

func (t *streamTable[V]) forget(c *tableClient[V]) {
	if t.clients[c.addr] == c {
		delete(t.clients, c.addr)
		heap.Remove(&t.most, c.at)
	}
}

// clientHeap has the address with the most streams first.
type clientHeap[V any] []*tableClient[V]

func (h clientHeap[V]) Len() int           { return len(h) }
func (h clientHeap[V]) Less(i, j int) bool { return h[i].count() > h[j].count() }
func (h clientHeap[V]) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].at, h[j].at = i, j
}

func (h *clientHeap[V]) Push(c any) {
	client := c.(*tableClient[V])
	client.at = len(*h)
	*h = append(*h, client)
}

func (h *clientHeap[V]) Pop() any {
	old := *h
	c := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	return c
}
