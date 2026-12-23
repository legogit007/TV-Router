package tvroute

// Tracker candidate finder.
//
// While it is on, the router remembers host names that routed apps look up or
// connect to and that no list knows: not blocked, not allowlisted, not on the
// "Trackers and ads" list. It never blocks anything itself. You read the table
// over adb, test the likely ones on a computer, and ship the good ones as a
// signed list update (tv-extras.txt), so a wrong guess can't break an app.
//
// Privacy (PRIVACY.md): off by default. Only unknown names are kept, per app,
// in memory, at most maxCands of them; the table is emptied when the finder
// is turned off and is gone when routing stops (a new Router each time). A
// last-seen time is kept in memory only to link hosts to an ad break that
// starts a few seconds later; it is never exported. Nothing is written to
// disk or sent anywhere by the router.
//
// Signals, each explained in the exported "why" so a person can judge it:
//   - "name": a label of the name is a tracking word (events, metrics, ...)
//   - "only-near-ads": seen only around ad breaks reported by Ad jump
//     (SetAdSignal), never in normal playback; the strongest signal
//   - "near-ads": seen around at least one ad break
//   - "no-dns": reached by TLS/QUIC host name without any lookup through our
//     DNS, as an app does once it switches to DNS over HTTPS

import (
	"encoding/json"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxCands      = 4096    // whole table; new names past this are only counted
	adLookbackMs  = 5_000   // hosts seen this long before an ad break count as near it
	maxAdWindowMs = 120_000 // longest ad break SetAdSignal accepts
)

type candKey struct {
	uid  int
	host string
}

type candEntry struct {
	hits      int   // sightings (lookups plus connections)
	outside   int   // sightings outside any ad break
	adBreaks  int   // ad breaks it was seen around
	lastBreak int64 // id of the last ad break counted, so one break counts once
	dns, tls  bool  // seen in a lookup / in a TLS or QUIC host name
	lastMs    int64 // in memory only (lookback); never exported
}

type adBreak struct{ start, until int64 } // unix ms; start is the break's id

type candTable struct {
	on      atomic.Bool
	mu      sync.Mutex
	m       map[candKey]*candEntry
	ad      map[int]adBreak // uid → its latest ad break
	dropped int64           // new names not kept because the table was full
	now     func() int64    // unix ms; replaced in tests
}

func newCandTable() *candTable {
	return &candTable{m: map[candKey]*candEntry{}, ad: map[int]adBreak{}, now: func() int64 { return time.Now().UnixMilli() }}
}

// candName normalises a host name, or returns "" for names that can't be a
// candidate (local, reverse lookups, malformed).
func candName(name string) string {
	n := strings.TrimSuffix(strings.ToLower(name), ".")
	if len(n) == 0 || len(n) > 253 || !strings.Contains(n, ".") || n == ddrName {
		return ""
	}
	for _, suf := range []string{".arpa", ".local", ".localhost", ".internal", ".home.arpa", ".lan"} {
		if strings.HasSuffix(n, suf) {
			return ""
		}
	}
	for i := range len(n) {
		ch := n[i]
		if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' && ch != '.' && ch != '_' {
			return ""
		}
	}
	return n
}

// record notes one sighting of name by uid. c is the config in force for
// that app; nothing is kept when filtering is off for it, or when any list
// already knows the name. viaTLS is a TLS ClientHello or QUIC Initial host
// name; otherwise a DNS question.
func (t *candTable) record(c *abConfig, uid int, name string, viaTLS bool) {
	if !t.on.Load() || !c.on {
		return
	}
	n := candName(name)
	if n == "" {
		return
	}
	if _, ok := c.allow.Match(n); ok {
		return
	}
	if _, ok := c.block.Match(n); ok {
		return
	}
	if _, ok := c.doh.Match(n); ok {
		return
	}
	if _, ok := c.ads.Match(n); ok {
		return // on the "Trackers and ads" list already, just not used for this app
	}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	k := candKey{uid, n}
	e := t.m[k]
	if e == nil {
		if len(t.m) >= maxCands {
			t.dropped++
			return
		}
		e = &candEntry{}
		t.m[k] = e
	}
	e.hits++
	e.lastMs = now
	if viaTLS {
		e.tls = true
	} else {
		e.dns = true
	}
	if b := t.ad[uid]; b.until != 0 && now <= b.until {
		if e.lastBreak != b.start {
			e.adBreaks++
			e.lastBreak = b.start
		}
	} else {
		e.outside++
	}
}

// adSignal marks an ad break in uid's app lasting ms from now, and counts
// hosts the app reached in the last adLookbackMs as near it (ad requests are
// made just before the ad shows). A signal during a break extends it.
func (t *candTable) adSignal(uid int, ms int64) {
	if !t.on.Load() {
		return
	}
	ms = max(0, min(ms, maxAdWindowMs))
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	b := t.ad[uid]
	if now > b.until { // a new break; its start time is its id
		b.start = now
	}
	b.until = max(b.until, now+ms)
	t.ad[uid] = b
	for k, e := range t.m {
		if k.uid != uid || e.lastMs < now-adLookbackMs || e.lastBreak == b.start {
			continue
		}
		e.adBreaks++
		e.lastBreak = b.start
		if e.outside > 0 {
			e.outside-- // that sighting was the ad's, not normal playback
		}
	}
}

func (t *candTable) clear() {
	t.mu.Lock()
	t.m = map[candKey]*candEntry{}
	t.ad = map[int]adBreak{}
	t.dropped = 0
	t.mu.Unlock()
}

// trackerWords are labels (or parts of labels split at "-" and "_") that
// name ad, analytics or telemetry endpoints. Compared whole, so "adobe" or
// "download" never match "ad".
var trackerWords = map[string]bool{
	"ad": true, "ads": true, "adserver": true, "adservice": true, "adsrv": true, "advert": true,
	"adverts": true, "advertising": true, "adtech": true, "analytics": true, "beacon": true,
	"beacons": true, "collect": true, "collector": true, "crash": true, "crashes": true,
	"event": true, "events": true, "impression": true, "impressions": true, "log": true,
	"logs": true, "logging": true, "logger": true, "measure": true, "measurement": true,
	"metric": true, "metrics": true, "pixel": true, "rum": true, "stat": true, "stats": true,
	"statistics": true, "telemetry": true, "track": true, "tracker": true, "tracking": true,
	"vast": true, "vmap": true, "pubads": true, "insights": true, "heartbeat": true,
}

// nameWords reports whether a label of host, other than the last one (the
// top-level domain, e.g. Andorra's "ad"), is a tracking word. Trailing digits
// are ignored ("log2", "events3").
func nameWords(host string) bool {
	labels := strings.Split(host, ".")
	for _, l := range labels[:len(labels)-1] {
		for w := range strings.FieldsFuncSeq(l, func(r rune) bool { return r == '-' || r == '_' }) {
			w = strings.TrimRight(w, "0123456789")
			if trackerWords[w] {
				return true
			}
		}
	}
	return false
}

// candidate is one row of CandidatesJSON.
type candidate struct {
	UID      int      `json:"uid"`
	Host     string   `json:"host"`
	Hits     int      `json:"hits"`
	Outside  int      `json:"outside"`  // sightings in normal playback
	AdBreaks int      `json:"adBreaks"` // ad breaks it was seen around
	DNS      bool     `json:"dns"`
	TLS      bool     `json:"tls"`
	Score    int      `json:"score"`
	Why      []string `json:"why"`
}

// candidateList is CandidatesJSON's shape.
type candidateList struct {
	On      bool        `json:"on"`
	Dropped int64       `json:"dropped"`
	Hosts   []candidate `json:"hosts"`
	// Connections is how the apps' connections went (connlog.go).
	Connections []connResult `json:"connections"`
}

func score(k candKey, e *candEntry) candidate {
	c := candidate{UID: k.uid, Host: k.host, Hits: e.hits, Outside: e.outside, AdBreaks: e.adBreaks, DNS: e.dns, TLS: e.tls, Why: []string{}}
	if nameWords(k.host) {
		c.Score += 2
		c.Why = append(c.Why, "name")
	}
	switch {
	case e.adBreaks > 0 && e.outside == 0:
		c.Score += 3 + min(e.adBreaks-1, 2)
		c.Why = append(c.Why, "only-near-ads")
	case e.adBreaks > 0:
		c.Score++
		c.Why = append(c.Why, "near-ads")
	}
	if e.tls && !e.dns {
		c.Score++
		c.Why = append(c.Why, "no-dns")
	}
	return c
}

func (t *candTable) snapshot() candidateList {
	s := candidateList{On: t.on.Load(), Hosts: []candidate{}}
	t.mu.Lock()
	s.Dropped = t.dropped
	for k, e := range t.m {
		s.Hosts = append(s.Hosts, score(k, e))
	}
	t.mu.Unlock()
	sort.Slice(s.Hosts, func(i, j int) bool {
		a, b := s.Hosts[i], s.Hosts[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.Hits != b.Hits {
			return a.Hits > b.Hits
		}
		if a.Host != b.Host {
			return a.Host < b.Host
		}
		return a.UID < b.UID
	})
	return s
}

// SetCandidates turns the candidate finder, and the connection recorder with
// it, on or off. Off empties both tables.
func (r *Router) SetCandidates(on bool) {
	defer func() { _ = recover() }() // gobind: a panic must not cross into Kotlin
	r.ab.cands.on.Store(on)
	r.ab.conns.on.Store(on)
	if !on {
		r.ClearCandidates()
	}
}

// ClearCandidates empties both tables and leaves the finder as it is.
func (r *Router) ClearCandidates() {
	r.ab.cands.clear()
	r.ab.conns.clear()
}

// SetAdSignal tells the finder an ad break started in uid's app and lasts
// about ms milliseconds (Ad jump reports the ad's length). Ignored while the
// finder is off.
func (r *Router) SetAdSignal(uid int, ms int64) { r.ab.cands.adSignal(uid, ms) }

// CandidatesJSON returns the table, most likely trackers first, and how the
// apps' connections went.
func (r *Router) CandidatesJSON() (out string) {
	defer func() {
		if p := recover(); p != nil {
			out = `{"error":"internal"}`
		}
	}()
	s := r.ab.cands.snapshot()
	s.Connections = r.ab.conns.results()
	b, _ := json.Marshal(s)
	return string(b)
}

// CandidateCount returns how many names the table holds (for the screen).
func (r *Router) CandidateCount() int {
	t := r.ab.cands
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.m)
}
