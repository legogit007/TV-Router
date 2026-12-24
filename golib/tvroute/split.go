package tvroute

// Session split: an experiment for apps whose ad session and video come
// from the same host. Such an app asks AWS MediaTailor for an ad
// session, and if that request fails its player falls back to the plain
// content URL. Both URLs are on one host, so the
// host name can't tell them apart, but the TLS ClientHello's ALPN list can
// when the two requests come from different HTTP stacks (one offers "h2",
// the other only "http/1.1").
//
// Off by default. Set only over adb (ImportProvider path "split") for one
// app UID, a few host names and a number of minutes; it turns itself off
// after that and on every routing restart. Memory only: a short trace of
// the matching connections (time, host, ALPN, bytes, action) is kept so the
// result can be read back over adb; nothing is written or sent.

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
)

// Split modes.
const (
	splitTrace   = "trace" // record matching connections, change nothing
	splitResetH2 = "h2"    // refuse connections that offer HTTP/2
	splitResetH1 = "noh2"  // refuse connections that don't offer HTTP/2
)

const (
	maxSplitHosts   = 8
	maxSplitEvents  = 96
	maxSplitMinutes = 240
)

type splitRule struct {
	uid   int
	mode  string
	hosts []string // normalized; a host also matches its subdomains
	t0    int64    // unix ms when set
	until int64    // unix ms when it turns itself off
}

// splitEvent is one matching TLS connection.
type splitEvent struct {
	t      int64 // ms since the rule was set
	host   string
	alpn   []string
	hello  int
	reset  bool
	tx, rx atomic.Int64 // IP bytes app → server, server → app
	last   atomic.Int64 // ms since the rule was set, last packet
}

type splitState struct {
	rule   atomic.Pointer[splitRule]
	mu     sync.Mutex
	events []*splitEvent
	resets atomic.Int64
	passes atomic.Int64
}

func (r *splitRule) matches(host string) bool {
	for _, h := range r.hosts {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}

// active returns the rule for uid, or nil (also once it has expired).
func (s *splitState) active(uid int) *splitRule {
	r := s.rule.Load()
	if r == nil || r.uid != uid {
		return nil
	}
	if time.Now().UnixMilli() >= r.until {
		s.rule.CompareAndSwap(r, nil)
		return nil
	}
	return r
}

// judge is called once per TCP flow with a parsed ClientHello. It returns
// the event to count bytes into (nil if the flow doesn't match) and
// whether to refuse the flow.
func (s *splitState) judge(uid int, h filter.Hello) (*splitEvent, bool) {
	r := s.active(uid)
	if r == nil || h.SNI == "" || !r.matches(h.SNI) {
		return nil, false
	}
	reset := false
	switch r.mode {
	case splitResetH2:
		reset = h.OffersH2()
	case splitResetH1:
		reset = h.ALPNKnown() && !h.OffersH2()
	}
	now := time.Now().UnixMilli() - r.t0
	ev := &splitEvent{t: now, host: h.SNI, alpn: append([]string(nil), h.ALPN...), hello: h.Bytes, reset: reset}
	ev.last.Store(now)
	s.mu.Lock()
	s.events = append(s.events, ev)
	if len(s.events) > maxSplitEvents {
		s.events = s.events[len(s.events)-maxSplitEvents:]
	}
	s.mu.Unlock()
	if reset {
		s.resets.Add(1)
	} else {
		s.passes.Add(1)
	}
	return ev, reset
}

func (s *splitState) count(ev *splitEvent, n int, up bool) {
	r := s.rule.Load()
	if r == nil {
		return
	}
	if up {
		ev.tx.Add(int64(n))
	} else {
		ev.rx.Add(int64(n))
	}
	ev.last.Store(time.Now().UnixMilli() - r.t0)
}

// SetSplit sets or clears the session-split experiment. spec is
// "uid=10123;mode=h2;minutes=30;hosts=a.example,b.example", or "off".
// mode is trace, h2 (refuse HTTP/2 clients) or noh2. Setting a rule clears
// the previous trace. Only routed apps with blocking on are inspected.
func (r *Router) SetSplit(spec string) (err error) {
	defer recoverTo(&err)
	s := &r.ab.split
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "off" {
		s.rule.Store(nil)
		r.logf("Session split off.")
		return nil
	}
	rule := &splitRule{uid: -1, mode: splitTrace}
	minutes := 30
	for _, kv := range strings.Split(spec, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(kv), "=")
		if !ok {
			return fmt.Errorf("split: %q is not key=value", kv)
		}
		switch k {
		case "uid":
			n, err := strconv.Atoi(v)
			if err != nil || n < 10000 {
				return fmt.Errorf("split: bad uid %q (an app uid is 10000 or more)", v)
			}
			rule.uid = n
		case "mode":
			if v != splitTrace && v != splitResetH2 && v != splitResetH1 {
				return fmt.Errorf("split: mode %q is not trace, h2 or noh2", v)
			}
			rule.mode = v
		case "minutes":
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > maxSplitMinutes {
				return fmt.Errorf("split: minutes %q not 1–%d", v, maxSplitMinutes)
			}
			minutes = n
		case "hosts":
			for _, h := range strings.Split(v, ",") {
				n, ok := filter.Normalize(h)
				if !ok || !strings.Contains(n, ".") {
					return fmt.Errorf("split: bad host %q", h)
				}
				rule.hosts = append(rule.hosts, n)
			}
		default:
			return fmt.Errorf("split: unknown key %q", k)
		}
	}
	if rule.uid < 0 || len(rule.hosts) == 0 || len(rule.hosts) > maxSplitHosts {
		return fmt.Errorf("split: need uid and 1–%d hosts", maxSplitHosts)
	}
	rule.t0 = time.Now().UnixMilli()
	rule.until = rule.t0 + int64(minutes)*60_000
	s.mu.Lock()
	s.events = nil
	s.mu.Unlock()
	s.resets.Store(0)
	s.passes.Store(0)
	s.rule.Store(rule)
	r.logf("Session split on for uid %d (%s, %d min): %s", rule.uid, rule.mode, minutes, strings.Join(rule.hosts, ", "))
	return nil
}

type splitEventJSON struct {
	T     int64    `json:"t"`
	Last  int64    `json:"last"`
	Host  string   `json:"host"`
	ALPN  []string `json:"alpn"`
	Hello int      `json:"hello"`
	Reset bool     `json:"reset"`
	Tx    int64    `json:"tx"`
	Rx    int64    `json:"rx"`
}

// SplitJSON returns the rule and its trace (times in ms since it was set).
func (r *Router) SplitJSON() (out string) {
	defer func() {
		if p := recover(); p != nil {
			out = `{"error":"internal"}`
		}
	}()
	s := &r.ab.split
	o := struct {
		On      bool             `json:"on"`
		UID     int              `json:"uid,omitempty"`
		Mode    string           `json:"mode,omitempty"`
		Hosts   []string         `json:"hosts,omitempty"`
		LeftSec int64            `json:"leftSec,omitempty"`
		Resets  int64            `json:"resets"`
		Passes  int64            `json:"passes"`
		Events  []splitEventJSON `json:"events"`
	}{Resets: s.resets.Load(), Passes: s.passes.Load(), Events: []splitEventJSON{}}
	if rule := s.rule.Load(); rule != nil {
		if left := rule.until - time.Now().UnixMilli(); left > 0 {
			o.On, o.UID, o.Mode, o.Hosts, o.LeftSec = true, rule.uid, rule.mode, rule.hosts, left/1000
		}
	}
	s.mu.Lock()
	for _, e := range s.events {
		o.Events = append(o.Events, splitEventJSON{T: e.t, Last: e.last.Load(), Host: e.host, ALPN: e.alpn, Hello: e.hello, Reset: e.reset, Tx: e.tx.Load(), Rx: e.rx.Load()})
	}
	s.mu.Unlock()
	b, _ := json.Marshal(o)
	return string(b)
}
