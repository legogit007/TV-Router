package tvroute

// Stall watch: notices when a country's traffic stops for seconds.
//
// The tunnel watch (tunnelwatch.go) finds a server that is gone, which takes
// minutes: a key stays good for that long. Someone watching a film sees a
// stop within seconds. This watch counts those stops and finds out which side
// they are on. It changes nothing: the tunnel stays on its port, its address
// and its config.
//
// Silence alone says nothing: a player that has enough pauses for seconds at
// a time. So it is a stall only when an app sent something that any server
// answers at once (wantsAnswer) and nothing at all came through the tunnel
// for stallAfter. The VPN server is then sent a handshake. If it answers, the
// tunnel works and the website or service is what is silent. If it doesn't,
// the way to the server is broken, at home or beyond, or the server is down.

import (
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/device"

	"github.com/legogit007/tv-router/golib/internal/wgengine"
)

// Package variables so tests can run the watch quickly.
var (
	stallEvery    = 250 * time.Millisecond
	stallAfter    = 1500 * time.Millisecond // several round trips, even to the far side of the world
	stallRecent   = 30 * time.Second        // data that came this shortly before shows that the tunnel worked
	stallAskEvery = 30 * time.Second        // a dead website that an app keeps trying must not cost a handshake each time
	stallAnswer   = time.Second             // how long the server has to answer before it counts as silent
)

// stallCounts are what the packet paths and the watch count for one tunnel.
type stallCounts struct {
	asked     atomic.Int64 // packets from apps that a server answers at once
	heard     atomic.Int64 // packets that came out of the tunnel
	all       atomic.Int64 // stalls that are over
	silent    atomic.Int64 // of those, the ones in which the VPN server was silent too
	longestMs atomic.Int64 // the longest of the silent ones
}

// wantsAnswer reports whether p is a packet that a working server answers
// within a round trip: a new TCP connection, TCP data, or a DNS query. Other
// UDP may be a mere acknowledgement, and those get no answer.
func wantsAnswer(p pkt) bool {
	if p.proto == protoUDP {
		return p.dport == 53
	}
	return isSYN(p) || len(p.b) > p.l4+int(p.b[p.l4+12]>>4)*4
}

// stallWatch follows one tunnel between samples. Used by one goroutine.
type stallWatch struct {
	asked, heard int64
	heardAt      time.Time // zero until something came through
	askedAt      time.Time // first unanswered question; zero if none
	stalled      bool
	handshake    time.Time // the server's last one when the stall began
	sentAt       time.Time // the watch's last handshake, over all stalls
	waiting      bool      // that handshake was for this stall
	answered     bool
}

// sample takes the counters and reports whether a stall began or ended. A
// stall that ended lasted until now since its first unanswered question. A
// question counted in the same sample as an answer is taken as answered; if it
// wasn't, the app soon repeats it.
func (s *stallWatch) sample(now time.Time, asked, heard int64) (began bool, lasted time.Duration) {
	if heard != s.heard {
		if s.stalled {
			lasted = now.Sub(s.askedAt)
		}
		s.asked, s.heard, s.heardAt, s.askedAt, s.stalled = asked, heard, now, time.Time{}, false
		return false, lasted
	}
	if asked != s.asked {
		s.asked = asked
		if s.askedAt.IsZero() {
			s.askedAt = now
		}
	}
	if s.stalled || s.askedAt.IsZero() || now.Sub(s.askedAt) < stallAfter ||
		s.heardAt.IsZero() || s.askedAt.Sub(s.heardAt) > stallRecent {
		return false, 0
	}
	s.stalled = true
	return true, 0
}

// ask reports whether to send the server a handshake in a stall that began
// when its last one was at handshake. minGap is how long the engine waits
// between two.
func (s *stallWatch) ask(now, handshake time.Time, minGap time.Duration) bool {
	s.handshake, s.waiting, s.answered = handshake, false, false
	if now.Sub(s.sentAt) < stallAskEvery || now.Sub(handshake) <= minGap {
		return false
	}
	s.sentAt, s.waiting = now, true
	return true
}

// silent reports whether the server left the watch's handshake unanswered.
func (s *stallWatch) silent(now time.Time) bool {
	return s.waiting && !s.answered && now.Sub(s.sentAt) >= stallAnswer
}

// watchStalls samples every country's WireGuard tunnel until stop is closed.
func (r *Router) watchStalls(stop <-chan struct{}) {
	defer r.wg.Done()
	defer func() {
		if p := recover(); p != nil {
			r.logf("stall watch stopped: %v", p)
		}
	}()
	watches := map[*tunnel]*stallWatch{}
	var tuns []*tunnel
	tick := time.NewTicker(stallEvery)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
		}
		tuns = tuns[:0]
		r.mu.Lock()
		for _, t := range r.tuns {
			// With several peers it isn't known which one was asked.
			if t.dev != nil && t.cfg != nil && len(t.cfg.Peers) == 1 {
				tuns = append(tuns, t)
			}
		}
		for t := range watches {
			if r.tuns[t.country] != t {
				delete(watches, t) // removed or replaced
			}
		}
		r.mu.Unlock()
		now := time.Now()
		for _, t := range tuns {
			s := watches[t]
			if s == nil {
				s = &stallWatch{asked: t.stalls.asked.Load(), heard: t.stalls.heard.Load()}
				watches[t] = s
			}
			r.watchStall(t, s, now)
		}
	}
}

func (r *Router) watchStall(t *tunnel, s *stallWatch, now time.Time) {
	began, lasted := s.sample(now, t.stalls.asked.Load(), t.stalls.heard.Load())
	if (s.stalled || lasted > 0) && !began && s.waiting && !s.answered {
		// One that completes later may be the engine's own, once the server is
		// back: that is the end of its silence, not an answer.
		at := lastHandshake(t.dev)
		s.answered = at.After(s.handshake) && !at.After(s.sentAt.Add(stallAnswer))
	}
	switch {
	case began:
		if s.ask(now, lastHandshake(t.dev), max(device.RekeyTimeout, t.cfg.RekeyTimeout())) {
			t.dev.AskPeer(t.cfg.Peers[0].PublicKeyHex)
		}
	case lasted > 0:
		t.stalls.all.Add(1)
		if s.silent(now) {
			t.stalls.silent.Add(1)
			t.stalls.longestMs.Store(max(t.stalls.longestMs.Load(), lasted.Milliseconds()))
			r.logf("[%s] stalled: apps waited %.1f s and the VPN server didn't answer either; working again", t.country, lasted.Seconds())
		}
	}
}

// lastHandshake is when a peer of dev last completed one; zero if none did.
func lastHandshake(dev wgengine.Device) (last time.Time) {
	dump, err := dev.IpcGet()
	if err != nil {
		return last
	}
	var sec int64
	for line := range strings.SplitSeq(dump, "\n") {
		k, v, _ := strings.Cut(line, "=")
		switch k {
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ := strconv.ParseInt(v, 10, 64)
			if at := time.Unix(sec, nsec); sec > 0 && at.After(last) {
				last = at
			}
		}
	}
	return last
}
