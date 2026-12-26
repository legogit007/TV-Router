package tvroute

// Connection recorder.
//
// An app that fails now and then leaves no trace of why. While "Find new
// trackers" (candidates.go) is on, the router also notes, per app and site,
// how many connections the server accepted, refused or left unanswered. Many
// refused or unanswered ones point to the server or the network; none at all
// while the app still fails points to the service itself.
//
// What TV Router refuses itself is never counted as the server's doing.
//
// Privacy (PRIVACY.md): the same switch and rules as the candidate finder.
// Memory only, limited in size, never sent, emptied when the finder is turned
// off and gone when routing stops.

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
)

const (
	maxConnRows    = 1024
	maxConnPending = 1024
	maxConnNames   = 1024 // looked-up addresses
	connWaitMs     = 10_000

	maxLookedAddrs = 32 // of one DNS answer, so a huge one can't push out all the others
	maxRowConns    = 8  // connections a row remembers for lastBytes
	// Server packets read per open QUIC flow: other traffic on UDP 443 may
	// never look established, and must not be read for as long as it lasts.
	maxQUICReplies = 16
)

// connResult is one row of CandidatesJSON's connections.
type connResult struct {
	UID            int    `json:"uid"`
	Site           string `json:"site"`                 // host name, or the address when no name is known
	FromLookup     int64  `json:"fromLookup,omitempty"` // connections named only by the app's latest lookup of that address
	IPv6           bool   `json:"ipv6"`
	Opened         int64  `json:"opened"`
	Refused        int64  `json:"refused"`
	Unanswered     int64  `json:"unanswered"`
	LastOpened     int64  `json:"lastOpened,omitempty"` // unix seconds
	LastRefused    int64  `json:"lastRefused,omitempty"`
	LastUnanswered int64  `json:"lastUnanswered,omitempty"`
	LastBytes      int64  `json:"lastBytes"` // payload the server sent on the latest connection
}

type connKey struct {
	uid  int
	site string
	v6   bool
}

// connKind is what a connection is counted as.
type connKind uint8

const (
	kindNone connKind = iota
	kindOpened
	kindRefused
	kindUnanswered
	connKinds
)

type connRow struct {
	n          [connKinds]int64
	last       [connKinds]int64 // unix ms
	fromLookup int64
	used       int64        // connLog.tick when last counted in
	conns      []*connWatch // the latest ones counted here, oldest first
}

// A watch's state.
const (
	connTrying int32 = iota
	connOpen
	connUnanswered
	connUnreachable // counted as refused; the app decides whether to go on, so it may yet get through
	connDone        // nothing more to learn
)

// connWatch follows one connection. state and bytes are read without a lock;
// everything else is guarded by connLog.mu.
type connWatch struct {
	state atomic.Int32
	bytes atomic.Int64 // payload from the server

	gen     int64 // connLog.gen when it started
	seq     int64 // order of starting
	began   int64 // unix ms
	key     connKey
	guess   bool     // the site is only the app's latest lookup of the address
	kind    connKind // what it is counted as, in row, since at
	row     *connRow
	at      int64
	dcid    []byte // QUIC connection ID the server's keys come from
	retried bool   // the server has sent its Retry
	replies int    // QUIC packets read while open
}

type connNameKey struct {
	uid  int
	addr netip.Addr
}

type connName struct {
	name string
	used int64
}

// connLog's lock is taken while the router's or a flow's lock is held, so
// code holding it must take neither.
type connLog struct {
	on      atomic.Bool
	mu      sync.Mutex
	rows    map[connKey]*connRow
	names   map[connNameKey]*connName // latest name an app looked up per address
	waiting []*connWatch              // trying; ones settled since are dropped when it is next read
	gen     int64                     // raised by clear, so older watches can't refill the table
	tick    int64                     // orders uses; the clock is too coarse
	now     func() int64              // unix ms; replaced in tests
}

func newConnLog() *connLog {
	return &connLog{rows: map[connKey]*connRow{}, names: map[connNameKey]*connName{}, now: func() int64 { return time.Now().UnixMilli() }}
}

func (l *connLog) nextTick() int64 {
	l.tick++
	return l.tick
}

// opensConn reports a packet that starts a connection worth watching: a TCP
// SYN, except for DNS, or a QUIC long header on UDP 443. A short header
// belongs to a connection made earlier, which the server may have forgotten.
func opensConn(p pkt) bool {
	if p.proto == protoUDP {
		data := p.b[p.l4+8:]
		return p.dport == 443 && len(data) > 0 && data[0]&0x80 != 0
	}
	return isSYN(p) && p.dport != 53
}

// start watches the connection that p opens, or returns nil if there is
// nothing to watch. c is the config in force for that app.
func (l *connLog) start(c *abConfig, uid int, p pkt) *connWatch {
	if !l.on.Load() || !c.on {
		return nil
	}
	if !opensConn(p) {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.on.Load() { // turned off, and cleared, since the check above
		return nil
	}
	w := &connWatch{gen: l.gen, seq: l.nextTick(), key: connKey{uid: uid, v6: p.v6}}
	if !l.wait(w) {
		return nil
	}
	if n := l.names[connNameKey{uid, p.dst}]; n != nil {
		n.used = l.nextTick()
		w.key.site, w.guess = n.name, true
	} else {
		w.key.site = p.dst.String()
	}
	return w
}

// wait gives w its time to be answered in; false when too many are waiting.
func (l *connLog) wait(w *connWatch) bool {
	now := l.now()
	if len(l.waiting) >= maxConnPending {
		l.expire(now)
		if len(l.waiting) >= maxConnPending {
			return false
		}
	}
	w.began = now
	w.state.Store(connTrying)
	l.waiting = append(l.waiting, w)
	return true
}

// expire counts the connections that have waited too long as unanswered.
func (l *connLog) expire(now int64) {
	l.waiting = slices.DeleteFunc(l.waiting, func(w *connWatch) bool {
		return l.overdue(w, now) || w.state.Load() != connTrying
	})
}

// overdue counts w as unanswered if it has just run out of time.
func (l *connLog) overdue(w *connWatch, now int64) bool {
	if w.state.Load() != connTrying || now-w.began < connWaitMs {
		return false
	}
	w.state.Store(connUnanswered)
	l.count(w, kindUnanswered, w.began+connWaitMs)
	return true
}

// fromServer notes a packet the server sent on w's connection.
func (l *connLog) fromServer(w *connWatch, p pkt) {
	if w == nil {
		return
	}
	var flags byte
	var data []byte
	if p.proto == protoTCP {
		var ok bool
		if _, flags, data, ok = tcpPayload(p); !ok {
			return
		}
	} else {
		data = p.b[p.l4+8:]
	}
	w.bytes.Add(int64(len(data)))
	if w.state.Load() == connDone {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if w.gen != l.gen {
		w.state.Store(connDone)
		return
	}
	if p.proto == protoTCP {
		switch {
		case flags&tcpRST != 0:
			l.refused(w)
		case flags&(tcpSYN|tcpACK) == tcpSYN|tcpACK:
			l.opened(w)
		case (len(data) > 0 || flags&tcpFIN != 0) && w.state.Load() == connOpen:
			w.state.Store(connDone)
		}
		return
	}
	r := filter.ParseQUICReply(data, w.dcid)
	switch r.Kind {
	case filter.QUICRefused:
		l.refused(w)
	case filter.QUICAnswered:
		l.opened(w)
		if w.replies++; w.replies >= maxQUICReplies {
			w.state.Store(connDone)
		}
	case filter.QUICEstablished:
		l.opened(w)
		w.state.Store(connDone)
	case filter.QUICRetry:
		// The app acts on one Retry only, so another says nothing.
		if w.retried || w.state.Load() == connOpen {
			return
		}
		w.retried, w.dcid = true, r.NextDCID
		late := w.state.Load() != connTrying
		w.began = l.now()
		if late {
			l.uncount(w)
			if !l.wait(w) {
				w.state.Store(connDone)
			}
		}
	}
}

// opened, refused, count, uncount and row need l.mu held.

func (l *connLog) opened(w *connWatch) {
	if s := w.state.Load(); s != connOpen && s != connDone {
		w.state.Store(connOpen)
		l.count(w, kindOpened, l.now())
	}
}

func (l *connLog) refused(w *connWatch) {
	if w.state.Load() != connDone {
		w.state.Store(connDone)
		l.count(w, kindRefused, l.now())
	}
}

// count counts w as k in its site's row, and no longer as anything else.
func (l *connLog) count(w *connWatch, k connKind, at int64) {
	l.uncount(w)
	r := l.row(w.key)
	r.n[k]++
	r.last[k] = max(r.last[k], at)
	if w.guess {
		r.fromLookup++
	}
	i := len(r.conns)
	for i > 0 && r.conns[i-1].seq > w.seq {
		i--
	}
	r.conns = slices.Insert(r.conns, i, w)
	if len(r.conns) > maxRowConns {
		r.conns = slices.Delete(r.conns, 0, 1)
	}
	w.row, w.kind, w.at = r, k, at
}

// uncount takes w out of the row it was counted in. That row may have been
// evicted since, and a new one made for the same site: the new one never
// held w, so it is left alone.
func (l *connLog) uncount(w *connWatch) {
	r := w.row
	if r == nil {
		return
	}
	if r.n[w.kind]--; r.n[w.kind] == 0 {
		r.last[w.kind] = 0
	}
	if w.guess {
		r.fromLookup--
	}
	if i := slices.Index(r.conns, w); i >= 0 {
		r.conns = slices.Delete(r.conns, i, i+1)
	}
	// An empty row would push out one that says something.
	if r.n == [connKinds]int64{} && l.rows[w.key] == r {
		delete(l.rows, w.key)
	}
	w.row, w.kind = nil, kindNone
}

// row returns k's row, making room for it if it is new.
func (l *connLog) row(k connKey) *connRow {
	r := l.rows[k]
	if r == nil {
		if len(l.rows) >= maxConnRows {
			evictOldest(l.rows, func(r *connRow) int64 { return r.used })
		}
		r = &connRow{}
		l.rows[k] = r
	}
	r.used = l.nextTick()
	return r
}

// evictOldest deletes the entry of m that was used longest ago.
func evictOldest[K comparable, V any](m map[K]V, used func(V) int64) {
	var oldest K
	first := true
	var at int64
	for k, v := range m {
		if u := used(v); first || u < at {
			oldest, at, first = k, u, false
		}
	}
	delete(m, oldest)
}

// named moves w to the site the app itself named.
func (l *connLog) named(w *connWatch, host string) {
	if w == nil {
		return
	}
	n := candName(host)
	if n == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if w.gen != l.gen || (w.key.site == n && !w.guess) {
		return
	}
	kind, at := w.kind, w.at
	l.uncount(w)
	w.key.site, w.guess = n, false
	if kind != kindNone {
		l.count(w, kind, at)
	}
}

// quicID remembers the connection ID of the app's first Initial. After a
// Retry the server's own choice replaces it, so later calls change nothing.
func (l *connLog) quicID(w *connWatch, dcid []byte) {
	if w == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if w.dcid == nil {
		w.dcid = dcid
	}
}

// looked remembers that uid's app was told name has these addresses, to name
// connections that fail before the app says a host name.
func (l *connLog) looked(uid int, name string, addrs []netip.Addr) {
	if !l.on.Load() || len(addrs) == 0 {
		return
	}
	n := candName(name)
	if n == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.on.Load() { // turned off, and cleared, since the check above
		return
	}
	for _, a := range addrs[:min(len(addrs), maxLookedAddrs)] {
		k := connNameKey{uid, a.Unmap()}
		if l.names[k] == nil && len(l.names) >= maxConnNames {
			evictOldest(l.names, func(n *connName) int64 { return n.used })
		}
		l.names[k] = &connName{name: n, used: l.nextTick()}
	}
}

// closed notes that the app itself hung up: a RST the server sends after that
// is no refusal. It takes no lock, as every closing packet comes here.
func (l *connLog) closed(w *connWatch) {
	if w != nil {
		w.state.CompareAndSwap(connOpen, connDone)
	}
}

// unreachable notes an ICMP "destination unreachable" about w's connection.
func (l *connLog) unreachable(w *connWatch) {
	if w == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if s := w.state.Load(); w.gen == l.gen && s != connOpen && s != connDone {
		w.state.Store(connUnreachable)
		l.count(w, kindRefused, l.now())
	}
}

// failed ends the watch on a connection known to have failed as k, before
// the app is told in a way that doesn't say why.
func (l *connLog) failed(w *connWatch, k connKind) {
	if w == nil || w.state.Load() == connDone {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if w.gen == l.gen {
		l.count(w, k, l.now())
	}
	w.state.Store(connDone)
}

// dropped ends the watch on a connection TV Router blocked or forgot:
// whatever comes of it now says nothing about the server. One that has
// already waited its full time still counts as unanswered.
func (l *connLog) dropped(w *connWatch) {
	if w == nil || w.state.Load() == connDone {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if w.gen == l.gen {
		l.overdue(w, l.now())
	}
	w.state.Store(connDone)
}

// results returns the table, most failures first.
func (l *connLog) results() []connResult {
	l.mu.Lock()
	l.expire(l.now())
	out := make([]connResult, 0, len(l.rows))
	for k, r := range l.rows {
		c := connResult{
			UID: k.uid, Site: k.site, IPv6: k.v6, FromLookup: r.fromLookup,
			Opened: r.n[kindOpened], Refused: r.n[kindRefused], Unanswered: r.n[kindUnanswered],
			LastOpened: r.last[kindOpened] / 1000, LastRefused: r.last[kindRefused] / 1000, LastUnanswered: r.last[kindUnanswered] / 1000,
		}
		if len(r.conns) > 0 {
			c.LastBytes = r.conns[len(r.conns)-1].bytes.Load()
		}
		out = append(out, c)
	}
	l.mu.Unlock()
	slices.SortFunc(out, func(a, b connResult) int {
		if fa, fb := a.Refused+a.Unanswered, b.Refused+b.Unanswered; fa != fb {
			if fa > fb {
				return -1
			}
			return 1
		}
		if d := strings.Compare(a.Site, b.Site); d != 0 {
			return d
		}
		if a.IPv6 != b.IPv6 {
			if b.IPv6 {
				return -1
			}
			return 1
		}
		return a.UID - b.UID
	})
	return out
}

func (l *connLog) clear() {
	l.mu.Lock()
	l.rows = map[connKey]*connRow{}
	l.names = map[connNameKey]*connName{}
	l.waiting = nil
	l.gen++
	l.mu.Unlock()
}
