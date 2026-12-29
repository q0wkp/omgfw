package apps

import (
	"net/netip"
	"sync"
	"time"
)

const (
	// Window is how long a sign of an application counts for the next connections of the same device. The
	// connections of one start of an application follow each other within seconds, and a phone's slowly.
	Window = 10 * time.Minute
	// maxDevices and maxSigns bound what is kept. A home has some fifty devices. When there is no room, the
	// device that was silent the longest gives way, and of a device's signs the oldest.
	maxDevices = 1024
	maxSigns   = 32
)

// Verdict is what the signs of a connection, and those its device showed shortly before, say together.
type Verdict struct {
	App *App
	// Sure tells that the application was recognised by a form of its own, or by two signs of different kinds.
	// Names alone are not sure, however many: a browser that opens the maker's page asks for them too, and for
	// those of the network that serves its pictures.
	Sure  bool
	Signs []Sign
}

// Tracker keeps, for each device, the signs of applications it has shown lately.
type Tracker struct {
	mu      sync.Mutex
	devices map[netip.Addr]*device
}

type device struct {
	seen  time.Time
	signs []timedSign
}

type timedSign struct {
	Sign
	at time.Time
}

func NewTracker() *Tracker {
	return &Tracker{devices: make(map[netip.Addr]*device)}
}

// Add takes the signs of one connection of a device and returns the application they speak for. It returns none
// when all there is are signs that others may show too.
func (t *Tracker) Add(from netip.Addr, signs []Sign, now time.Time) (Verdict, bool) {
	if len(signs) == 0 {
		return Verdict{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	d := t.devices[from]
	if d == nil {
		if len(t.devices) >= maxDevices {
			t.dropOldest()
		}
		d = &device{}
		t.devices[from] = d
	}
	d.seen = now
	d.add(signs, now)
	var best Verdict
	for _, s := range signs {
		v, ok := d.judge(s.App, now)
		if ok && (best.App == nil || v.Sure && !best.Sure) {
			best = v
		}
	}
	return best, best.App != nil
}

func (t *Tracker) dropOldest() {
	var oldest netip.Addr
	var seen time.Time
	for a, d := range t.devices {
		if seen.IsZero() || d.seen.Before(seen) {
			oldest, seen = a, d.seen
		}
	}
	delete(t.devices, oldest)
}

func (d *device) add(signs []Sign, now time.Time) {
	kept := d.signs[:0]
	for _, old := range d.signs {
		again := now.Sub(old.at) > Window
		for _, s := range signs {
			again = again || s.ID == old.ID && s.App == old.App
		}
		if !again {
			kept = append(kept, old)
		}
	}
	for _, s := range signs {
		kept = append(kept, timedSign{s, now})
	}
	if over := len(kept) - maxSigns; over > 0 {
		kept = append(kept[:0], kept[over:]...)
	}
	d.signs = kept
}

func (d *device) judge(app *App, now time.Time) (Verdict, bool) {
	v := Verdict{App: app}
	var named, shown bool
	sources := make(map[Source]bool, 4)
	for _, s := range d.signs {
		if s.App != app {
			continue
		}
		v.Signs = append(v.Signs, s.Sign)
		source := s.Source
		if source == SourceDNS {
			source = SourceName // the same name, read at another place
		}
		sources[source] = true
		named = named || source == SourceName || source == SourceAddress && s.Own
		shown = shown || s.Own && (source == SourceForm || source == SourceAgent)
	}
	v.Sure = shown || len(sources) >= 2
	return v, v.Sure || named
}
