package tvroute

// Ad and tracker blocking for routed apps.
//
// Only apps in the VPN's allowed list reach the router: apps with a country,
// and apps on the normal connection set to a blocking level, which leave
// through the direct exit (direct.go). Apps on neither are never filtered.
// Every failure path forwards the packet unchanged: filtering can never stop
// routing.
//
// Privacy: only per-app counters are kept, in memory. No host names, addresses
// or times are stored (PRIVACY.md), except by the tracker candidate finder
// (candidates.go) and the connection recorder that is on with it (connlog.go),
// off by default, and the last few names blocked per app (blockedrecent.go),
// shown so you can allow one. The one exception is a bounded set of addresses
// of known encrypted-DNS servers (bundled, plus ones learned from answers),
// used to refuse DNS bypass; it holds no app or user data.
//
// Hooks:
//   - DNS on port 53 to ANY address, UDP and TCP: blocked names are
//     answered 0.0.0.0 / :: over UDP and refused with a RST over TCP;
//     HTTPS/SVCB over UDP is answered empty so no ECH keys reach apps.
//   - DNS answers (UDP and TCP): CNAME uncloaking; answers for encrypted-DNS
//     servers teach their addresses and are never delivered.
//   - TLS ClientHello SNI on new TCP flows, reassembled by sequence number,
//     so retransmissions and small segments can't hide it.
//   - QUIC Initial SNI on UDP 443.
//   - DDR (RFC 9462, _dns.resolver.arpa) answered "no records" over UDP and
//     refused over TCP, so resolvers can't upgrade apps to encrypted DNS.
//   - Port 853 (DNS over TLS and DNS over QUIC) to any address refused;
//     every port but 53 to a known encrypted-DNS address refused.

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
)

type abConfig struct {
	on     bool
	block  *filter.List
	allow  *filter.List
	mine   *filter.List // sites blocked on the TV (SetBlockedSites)
	doh    *filter.List
	dohIPs map[netip.Addr]struct{} // bundled encrypted-DNS server addresses
	// ads is the "Trackers and ads" list (ad-decision and ad-stitching servers,
	// assets/blocklists/tv-ad-decision.txt), used only for apps at LevelAds.
	ads *filter.List
	// extra is ads in the view handed to LevelAds apps; nil otherwise.
	extra *filter.List
	// adsView is this config with extra = ads (nil without an ads list).
	adsView *abConfig
}

// Per-app blocking levels: Off / Trackers / Trackers and ads.
const (
	LevelOff      = 0 // nothing filtered for this app
	LevelTrackers = 1 // the default: block and encrypted-DNS lists
	LevelAds      = 2 // also the ad-decision list (may stop some apps playing)
)

// appLevels is swapped as a whole (atomic pointer), so lookups take no lock.
type appLevels struct {
	level map[int]int   // uid → level; apps not listed are LevelTrackers
	pause map[int]int64 // uid → unix ms until which the app is unfiltered
}

// finish fills in the LevelAds view. Call before storing a config.
func finish(c *abConfig) *abConfig {
	c.extra, c.adsView = nil, nil
	if c.ads != nil {
		v := *c
		v.extra, v.adsView = c.ads, nil
		c.adsView = &v
	}
	return c
}

var offConfig = &abConfig{}

// cfgFor returns the configuration that applies to uid right now: off for a
// paused or LevelOff app, the ads view for LevelAds, else the shared one.
func (a *adblock) cfgFor(uid int) *abConfig {
	c := a.cfg.Load()
	if !c.on {
		return c
	}
	l := a.levels.Load()
	if l == nil {
		return c
	}
	if until, ok := l.pause[uid]; ok && time.Now().UnixMilli() < until {
		return offConfig
	}
	lvl, ok := l.level[uid]
	switch {
	case !ok:
		return c
	case lvl == LevelOff:
		return offConfig
	case lvl == LevelAds && c.adsView != nil:
		return c.adsView
	}
	return c
}

// levelOf returns uid's blocking level (LevelTrackers if unset).
func (a *adblock) levelOf(uid int) int {
	if l := a.levels.Load(); l != nil {
		if lvl, ok := l.level[uid]; ok {
			return lvl
		}
	}
	return LevelTrackers
}

// per-app counters
type abApp struct {
	dns, cname, sni, quic, bypass, svcb, stitch atomic.Int64
}

// Limits of the first-bytes inspection of a TCP flow. Past any of them the
// flow is let through (fail open).
const (
	helloMaxBytes = 16384 + 512 // one maximal TLS record plus headers
	helloMaxSegs  = 256         // a 16 KB ClientHello in 64-byte segments
	helloMaxMs    = 5000        // an app that stalls mid-ClientHello
	dnsTCPMax     = 2 + 65535   // one maximal DNS message with its length
	maxQUICPkts   = 8           // Initial packets read per QUIC flow
)

// tcpStream reassembles one direction of a TCP stream by sequence number.
// Bytes already seen (retransmissions, keep-alive probes) are ignored, so
// they can't corrupt the buffer.
type tcpStream struct {
	next uint32 // sequence number of the next new byte
	set  bool
	buf  []byte // in-order bytes not yet consumed
}

// add takes one segment. gap=true means the segment starts beyond the next
// expected byte (something before it is missing); the caller holds it back
// so the sender resends in order and nothing is ever forwarded unread.
func (s *tcpStream) add(seq uint32, syn bool, data []byte) (gap bool) {
	if syn {
		s.next, s.set = seq+1, true
		seq++
	}
	if len(data) == 0 {
		return false
	}
	if !s.set {
		s.next, s.set = seq, true
	}
	d := int32(seq - s.next)
	if d > 0 {
		return true
	}
	skip := int(-d)
	if skip >= len(data) {
		return false // nothing new
	}
	s.buf = append(s.buf, data[skip:]...)
	s.next += uint32(len(data) - skip)
	return false
}

// per-flow state
type abFlow struct {
	mu      sync.Mutex
	pending bool // still reading the first bytes (TLS or QUIC)
	up      tcpStream
	segs    int
	t0      int64 // unix ms of the first data byte
	quic    map[uint64][]byte
	blocked bool
	// DNS over TCP (any address, port 53): every message both ways is read.
	dnsTCP bool
	down   tcpStream
	split  *splitEvent // session-split trace entry (split.go); nil if none
}

type adblock struct {
	cfg    atomic.Pointer[abConfig]
	cfgMu  sync.Mutex // held from reading what a new cfg is made of until it is stored, so no change is lost
	mu     sync.Mutex
	apps   map[int]*abApp
	dohIPs map[netip.Addr]struct{} // learned from answers
	levels atomic.Pointer[appLevels]
	loadMs atomic.Int64
	n      atomic.Int64 // entries in the block list
	cands  *candTable   // tracker candidate finder (candidates.go)
	conns  *connLog     // connection recorder (connlog.go), on with cands
	// blocked: names recently refused per app, for allowing on the TV (blockedrecent.go).
	blocked *recentBlocked
	split   splitState  // session-split experiment (split.go), off by default
	stitch  stitchState // stitched-ad rules (stitch.go), per app at LevelAds
	// recent: the last few lookups answered by the filter, with the reason,
	// for Diagnostics on the TV screen. Memory only, never written or sent.
	recentMu sync.Mutex
	recent   []string
}

const maxRecent = 12

func (a *adblock) note(uid int, name, why string) {
	a.recentMu.Lock()
	a.recent = append(a.recent, fmt.Sprintf("uid %d %s: %s", uid, name, why))
	if len(a.recent) > maxRecent {
		a.recent = a.recent[len(a.recent)-maxRecent:]
	}
	a.recentMu.Unlock()
}

func (a *adblock) recentLocal() []string {
	a.recentMu.Lock()
	defer a.recentMu.Unlock()
	return append([]string{}, a.recent...)
}

const maxDoHIPs = 1024

// ddrName is the special-use name of Discovery of Designated Resolvers
// (RFC 9462 4): an SVCB query for it asks the resolver which encrypted DNS
// endpoints it offers. Refused while blocking is on, so apps can't find
// an encrypted resolver that bypasses the filter.
const ddrName = "_dns.resolver.arpa"

func newAdblock() *adblock {
	a := &adblock{apps: map[int]*abApp{}, dohIPs: map[netip.Addr]struct{}{}, cands: newCandTable(), conns: newConnLog(), blocked: newRecentBlocked()}
	a.cfg.Store(&abConfig{})
	return a
}

func (a *adblock) app(uid int) *abApp {
	a.mu.Lock()
	defer a.mu.Unlock()
	x := a.apps[uid]
	if x == nil {
		x = &abApp{}
		a.apps[uid] = x
	}
	return x
}

// match decides a name. allow wins over block, but never over the
// encrypted-DNS list: an allowed name must not open a way around the filter
func (c *abConfig) match(name string) bool {
	if !c.on {
		return false
	}
	if _, ok := c.doh.Match(name); ok {
		return true
	}
	return !c.allowed(name) && c.listed(name)
}

// allowed reports a name you allowed. Between your own two lists the closer
// name decides: with example.com allowed and ads.example.com blocked, the
// second and everything under it stay blocked.
func (c *abConfig) allowed(name string) bool {
	a, ok := c.allow.Match(name)
	if !ok {
		return false
	}
	m, blocked := c.mine.Match(name)
	return !blocked || len(a) >= len(m)
}

// listed reports a name on a list of what to block, for this app's level.
func (c *abConfig) listed(name string) bool {
	_, mine := c.mine.Match(name)
	return mine || c.adListed(name)
}

// adListed is listed without the sites you block yourself.
func (c *abConfig) adListed(name string) bool {
	if _, ok := c.block.Match(name); ok {
		return true
	}
	_, ok := c.extra.Match(name)
	return ok
}

// dohOnly reports a name that is blocked only because it is an
// encrypted-DNS server (so its addresses are worth learning), or by you too:
// blocking a site yourself must not open the server's addresses.
func (c *abConfig) dohOnly(name string) bool {
	if !c.on || c.adListed(name) {
		return false
	}
	_, ok := c.doh.Match(name)
	return ok
}

func (a *adblock) isDoHAddr(c *abConfig, ip netip.Addr) bool {
	ip = ip.Unmap()
	if _, ok := c.dohIPs[ip]; ok {
		return true
	}
	a.mu.Lock()
	_, ok := a.dohIPs[ip]
	a.mu.Unlock()
	return ok
}

// loadList reads one or more domain files (paths separated by commas) into
// one list, plus any bare IP address lines.
func loadList(paths string) (*filter.List, []netip.Addr, error) {
	var b filter.ListBuilder
	var addrs []netip.Addr
	files := 0
	for p := range strings.SplitSeq(paths, ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		f, err := os.Open(p) // #nosec G304 -- paths of the app's own bundled lists, set by the app
		if err != nil {
			return nil, nil, err
		}
		as, _, err := b.Add(f)
		_ = f.Close() // read-only file, already fully read
		if err != nil {
			return nil, nil, err
		}
		addrs = append(addrs, as...)
		files++
	}
	if files == 0 {
		return nil, nil, nil
	}
	return b.List(), addrs, nil
}

// LoadBlocklists reads the block, allow and encrypted-DNS lists (domain
// files; several files per list separated by commas; allow and doh may be
// ""; the encrypted-DNS files may also hold bare IP addresses, one per
// line) and turns blocking on. On any error the previous lists stay in force
// and routing is unaffected.
func (r *Router) LoadBlocklists(blockPath, allowPath, dohPath string) (err error) {
	defer recoverTo(&err)
	r.ab.cfgMu.Lock()
	defer r.ab.cfgMu.Unlock()
	t0 := time.Now()
	c := &abConfig{on: true, dohIPs: map[netip.Addr]struct{}{}}
	if c.block, _, err = loadList(blockPath); err != nil {
		return fmt.Errorf("block list: %w", err)
	}
	if c.allow, _, err = loadList(allowPath); err != nil {
		return fmt.Errorf("allow list: %w", err)
	}
	var ips []netip.Addr
	if c.doh, ips, err = loadList(dohPath); err != nil {
		return fmt.Errorf("encrypted-DNS list: %w", err)
	}
	for _, ip := range ips {
		c.dohIPs[ip] = struct{}{}
	}
	old := r.ab.cfg.Load()
	c.ads, c.mine = old.ads, old.mine // the "Trackers and ads" list and your own sites survive a reload
	r.ab.cfg.Store(finish(c))
	r.ab.loadMs.Store(time.Since(t0).Milliseconds())
	r.ab.n.Store(int64(c.block.Len()))
	// Parsing streams the file but the Go heap grows meanwhile; give the
	// temporary memory back to Android now.
	debug.FreeOSMemory()
	r.logf("ad blocking on: %d domains, %d encrypted-DNS addresses (%d ms)", c.block.Len(), len(c.dohIPs), time.Since(t0).Milliseconds())
	return nil
}

// SetBlocking turns blocking off (lists stay loaded) or back on.
func (r *Router) SetBlocking(on bool) {
	defer func() { _ = recover() }() // gobind: a panic must not cross into Kotlin
	r.ab.cfgMu.Lock()
	defer r.ab.cfgMu.Unlock()
	old := r.ab.cfg.Load()
	c := *old
	c.on = on && old.block != nil
	r.ab.cfg.Store(finish(&c))
	if !c.on {
		r.ab.blocked.clear() // names are kept only while they can be allowed
	}
}

// LoadAdList reads the "Trackers and ads" list (domain files, comma-separated; ""
// removes it). It applies only to apps set to LevelAds. On error the
// previous list stays.
func (r *Router) LoadAdList(path string) (err error) {
	defer recoverTo(&err)
	r.ab.cfgMu.Lock()
	defer r.ab.cfgMu.Unlock()
	l, _, err := loadList(path)
	if err != nil {
		return fmt.Errorf("ads list: %w", err)
	}
	c := *r.ab.cfg.Load()
	c.ads = l
	r.ab.cfg.Store(finish(&c))
	return nil
}

// SetAppLevels replaces every app's blocking level and pause. spec has one
// line per app: "uid=level" or "uid=level,pausedUntilUnixMs" (level 0 off,
// 1 trackers, 2 ads too; apps not listed get 1). A pause leaves the app
// unfiltered until that time, then its level applies again by itself. On a
// bad line nothing changes.
func (r *Router) SetAppLevels(spec string) (err error) {
	defer recoverTo(&err)
	next := &appLevels{level: map[int]int{}, pause: map[int]int64{}}
	for line := range strings.SplitSeq(spec, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		u, rest, ok := strings.Cut(line, "=")
		lv, until, hasPause := strings.Cut(rest, ",")
		uid, e1 := strconv.Atoi(strings.TrimSpace(u))
		level, e2 := strconv.Atoi(strings.TrimSpace(lv))
		if !ok || e1 != nil || e2 != nil || uid < 0 || level < LevelOff || level > LevelAds {
			return fmt.Errorf("bad level entry %q", line)
		}
		next.level[uid] = level
		if hasPause {
			ms, e3 := strconv.ParseInt(strings.TrimSpace(until), 10, 64)
			if e3 != nil || ms < 0 {
				return fmt.Errorf("bad level entry %q", line)
			}
			next.pause[uid] = ms
		}
	}
	r.ab.levels.Store(next)
	return nil
}

// onDNSQuery handles a UDP DNS query to any address on port 53. reply goes
// back to the app; forward says whether the query still goes on to the
// resolver (only to learn an encrypted-DNS server's addresses: its answer is
// dropped by onDNSAnswer).
func (a *adblock) onDNSQuery(p pkt, uid int) (reply []byte, forward bool) {
	c := a.cfgFor(uid)
	if !c.on || p.proto != protoUDP {
		return nil, true
	}
	payload := p.b[p.l4+8:]
	q, ok := filter.ParseQuery(payload)
	if !ok {
		if filter.SeveralQuestions(payload) {
			return buildUDP(p.dst, p.src, p.dport, p.sport, filter.FormatError(payload)), false
		}
		return nil, true
	}
	if q.Name == ddrName {
		// Discovery of Designated Resolvers (RFC 9462): the resolver would
		// tell the app how to upgrade to encrypted DNS. "No records" keeps
		// the app on plain DNS, which is filtered.
		a.app(uid).bypass.Add(1)
		a.note(uid, q.Name, "DDR")
		return buildUDP(p.dst, p.src, p.dport, p.sport, filter.Answer(payload, q, filter.NoData)), false
	}
	if c.match(q.Name) {
		a.app(uid).dns.Add(1)
		a.note(uid, q.Name, fmt.Sprintf("listed (type %d)", q.Type))
		a.blockedName(c, uid, q.Name)
		learn := c.dohOnly(q.Name) && q.Class == 1 && (q.Type == filter.TypeA || q.Type == filter.TypeAAAA)
		return buildUDP(p.dst, p.src, p.dport, p.sport, filter.Answer(payload, q, filter.NullIP)), learn
	}
	if q.Class == 1 && (q.Type == filter.TypeA || q.Type == filter.TypeAAAA || q.Type == filter.TypeHTTPS) {
		a.cands.record(c, uid, q.Name, false)
	}
	if q.Type == filter.TypeHTTPS || q.Type == filter.TypeSVCB {
		a.app(uid).svcb.Add(1)
		a.note(uid, q.Name, fmt.Sprintf("HTTPS/SVCB answered empty (type %d)", q.Type))
		return buildUDP(p.dst, p.src, p.dport, p.sport, filter.Answer(payload, q, filter.NoData)), false
	}
	return nil, true
}

// answerVerdict is what to do with one DNS answer.
type answerVerdict int

const (
	ansDeliver answerVerdict = iota
	ansDrop                  // never reaches the app
	ansCNAME                 // a CNAME target is listed: replace with a blocked answer
)

// judgeAnswer reads one DNS response message. It learns encrypted-DNS
// server addresses as a side effect.
func (a *adblock) judgeAnswer(c *abConfig, msg []byte, uid int) (answerVerdict, filter.Response) {
	resp, ok := filter.ParseResponse(msg)
	if !ok {
		return ansDeliver, resp
	}
	if _, isDoH := c.doh.Match(resp.Q.Name); isDoH { // before allow: see match
		a.mu.Lock()
		for _, ad := range resp.Addrs {
			if len(a.dohIPs) < maxDoHIPs {
				a.dohIPs[ad.Unmap()] = struct{}{}
			}
		}
		a.mu.Unlock()
		return ansDrop, resp
	}
	if c.allowed(resp.Q.Name) {
		a.conns.looked(uid, resp.Q.Name, resp.Addrs)
		return ansDeliver, resp
	}
	if c.listed(resp.Q.Name) {
		return ansDrop, resp // the app was answered locally already
	}
	if slices.ContainsFunc(resp.CNAMEs, c.match) {
		a.app(uid).cname.Add(1)
		a.blockedName(c, uid, resp.Q.Name) // the name the app asked for is what you'd allow
		return ansCNAME, resp
	}
	a.conns.looked(uid, resp.Q.Name, resp.Addrs)
	return ansDeliver, resp
}

// onDNSAnswer inspects a UDP answer already addressed back to the app. It
// returns a replacement packet, or drop=true, or neither to deliver b as is.
func (a *adblock) onDNSAnswer(b []byte, uid int) (rep []byte, drop bool) {
	c := a.cfgFor(uid)
	if !c.on {
		return nil, false
	}
	p, ok := parse(b)
	if !ok || p.proto != protoUDP {
		return nil, false
	}
	payload := p.b[p.l4+8:]
	v, resp := a.judgeAnswer(c, payload, uid)
	switch v {
	case ansDrop:
		return nil, true
	case ansCNAME:
		q := resp.Q
		q.RD = true
		return buildUDP(p.src, p.dst, p.sport, p.dport, filter.Answer(payload, q, filter.NullIP)), false
	}
	return nil, false
}

// newFlow runs once per new flow, before the flow is published (the caller
// holds the router lock; this takes only a.mu). It sets f.ab. ok=false
// refuses the flow and every later packet of it.
func (a *adblock) newFlow(p pkt, f *flow) (ok bool) {
	c := a.cfgFor(f.uid)
	if !c.on {
		return true
	}
	// Port 853: DNS over TLS (RFC 7858) and DNS over QUIC (RFC 9250).
	// Any other port but 53 to an encrypted-DNS server: DoH, including by
	// IP address with no host name to read. Port 53 is plain DNS, which is
	// read and filtered below, so it stays open.
	refuse := p.dport == 853 || (p.dport != 53 && a.isDoHAddr(c, p.dst))
	if refuse {
		a.app(f.uid).bypass.Add(1)
		a.note(f.uid, fmt.Sprintf("%s port %d proto %d", p.dst, p.dport, p.proto), "encrypted-DNS server refused")
		f.ab = &abFlow{blocked: true} // later packets: refused too
		return false
	}
	switch {
	case p.proto == protoTCP && p.dport == 53:
		f.ab = &abFlow{dnsTCP: true}
	case p.proto == protoTCP || (p.proto == protoUDP && p.dport == 443):
		f.ab = &abFlow{pending: true}
	}
	return true
}

func tcpPayload(p pkt) (seq uint32, flags byte, data []byte, ok bool) {
	h := p.b[p.l4:]
	off := int(h[12]>>4) * 4
	if off < 20 || off > len(h) {
		return 0, 0, nil, false
	}
	return binary.BigEndian.Uint32(h[4:8]), h[13], h[off:], true
}

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10
)

// onPacket runs for app packets of flows that have state.
func (a *adblock) onPacket(p pkt, f *flow) (forward bool, reply []byte) {
	ab := f.ab
	ab.mu.Lock()
	defer ab.mu.Unlock()
	if ab.split != nil {
		a.split.count(ab.split, len(p.b), true)
	}
	if ab.blocked {
		if p.proto == protoTCP {
			return false, tcpReset(p)
		}
		return false, portClosed(p)
	}
	if !ab.pending && !ab.dnsTCP {
		return true, nil
	}
	c := a.cfgFor(f.uid)
	if !c.on {
		ab.pending, ab.dnsTCP, ab.up, ab.down, ab.quic = false, false, tcpStream{}, tcpStream{}, nil
		return true, nil
	}
	if p.proto == protoTCP {
		seq, flags, data, ok := tcpPayload(p)
		if !ok || flags&tcpRST != 0 {
			return true, nil
		}
		if ab.up.add(seq, flags&tcpSYN != 0, data) {
			return false, nil // out of order: the app resends it in order
		}
		if ab.dnsTCP {
			return a.dnsTCPQueries(c, ab, p, f.uid)
		}
		if len(data) == 0 {
			return true, nil
		}
		now := time.Now().UnixMilli()
		if ab.t0 == 0 {
			ab.t0 = now
		}
		ab.segs++
		h, res := filter.ParseTLSRecords(ab.up.buf)
		more := ab.segs < helloMaxSegs && len(ab.up.buf) < helloMaxBytes && now-ab.t0 < helloMaxMs
		if res == filter.HelloNeedMore && more {
			return true, nil
		}
		listed := res == filter.HelloOK && h.SNI != "" && c.match(h.SNI)
		// The protocols tell an ad session from the video: wait for them.
		if res == filter.HelloOK && !listed && !h.ALPNKnown() && more {
			return true, nil
		}
		ab.pending, ab.up = false, tcpStream{}
		if listed {
			a.app(f.uid).sni.Add(1)
			a.blockedName(c, f.uid, h.SNI)
			ab.blocked = true
			a.conns.dropped(f.conn)
			return false, tcpReset(p)
		}
		if res == filter.HelloOK && h.SNI != "" {
			if ev, reset := a.split.judge(f.uid, h); ev != nil {
				ab.split = ev
				if reset {
					ab.blocked = true
					a.conns.dropped(f.conn)
					return false, tcpReset(p)
				}
			}
			if refuse, paused := a.stitch.refuse(f.uid, a.levelOf(f.uid) == LevelAds, h); refuse {
				a.app(f.uid).stitch.Add(1)
				ab.blocked = true
				a.conns.dropped(f.conn)
				return false, tcpReset(p)
			} else if paused {
				a.note(f.uid, h.SNI, "stitched-ad rule paused (too many refusals)")
			}
			a.cands.record(c, f.uid, h.SNI, true)
			a.conns.named(f.conn, h.SNI)
		}
		return true, nil
	}
	ab.segs++
	q, err := filter.ParseQUICInitial(p.b[p.l4+8:])
	if err != nil {
		if ab.segs >= maxQUICPkts {
			ab.pending, ab.quic = false, nil
		}
		return true, nil
	}
	a.conns.quicID(f.conn, q.DCID)
	if ab.quic == nil {
		ab.quic = map[uint64][]byte{}
	}
	for k, v := range q.Crypto {
		if len(ab.quic) < 64 {
			ab.quic[k] = v
		}
	}
	h, res := filter.ParseHandshake(filter.AssembleCrypto(ab.quic))
	if res == filter.HelloNeedMore && ab.segs < maxQUICPkts {
		return true, nil
	}
	ab.pending, ab.quic = false, nil
	if res == filter.HelloOK && h.SNI != "" && c.match(h.SNI) {
		a.app(f.uid).quic.Add(1)
		a.blockedName(c, f.uid, h.SNI)
		ab.blocked = true
		a.conns.dropped(f.conn)
		return false, portClosed(p) // so that the app turns to TCP, or gives up, at once
	}
	if res == filter.HelloOK && h.SNI != "" {
		a.cands.record(c, f.uid, h.SNI, true)
		a.conns.named(f.conn, h.SNI)
	}
	return true, nil
}

// nextDNSMsg takes one complete length-prefixed DNS message (RFC 1035
// 4.2.2, RFC 7766) off s, or ok=false if it isn't all there yet.
func nextDNSMsg(s *tcpStream) (msg []byte, ok bool) {
	if len(s.buf) < 2 {
		return nil, false
	}
	n := int(binary.BigEndian.Uint16(s.buf))
	if len(s.buf) < 2+n {
		return nil, false
	}
	msg = s.buf[2 : 2+n]
	s.buf = s.buf[2+n:]
	if len(s.buf) == 0 {
		s.buf = nil
	}
	return msg, true
}

// dnsTCPQueries reads every query the app sends over TCP. A message is only
// usable by the resolver once its last byte arrives, so the segment that
// completes a blocked query is dropped and the app gets a RST: the lookup
// fails, which blocks it as surely as 0.0.0.0. Caller holds ab.mu.
func (a *adblock) dnsTCPQueries(c *abConfig, ab *abFlow, p pkt, uid int) (bool, []byte) {
	for {
		msg, ok := nextDNSMsg(&ab.up)
		if !ok {
			break
		}
		q, ok := filter.ParseQuery(msg)
		if !ok && filter.SeveralQuestions(msg) {
			ab.blocked = true
			return false, tcpReset(p)
		}
		if ok && q.Name == ddrName {
			a.app(uid).bypass.Add(1)
			ab.blocked = true
			return false, tcpReset(p)
		}
		if ok && c.match(q.Name) {
			a.app(uid).dns.Add(1)
			a.blockedName(c, uid, q.Name)
			ab.blocked = true
			return false, tcpReset(p)
		}
		if ok && q.Class == 1 && (q.Type == filter.TypeA || q.Type == filter.TypeAAAA || q.Type == filter.TypeHTTPS) {
			a.cands.record(c, uid, q.Name, false)
		}
	}
	if len(ab.up.buf) > dnsTCPMax {
		ab.dnsTCP, ab.up, ab.down = false, tcpStream{}, tcpStream{} // not DNS: stop reading
	}
	return true, nil
}

// onTunnelPacket runs for packets from the tunnel (already addressed back
// to the app) of flows that have state: answers over DNS-over-TCP.
func (a *adblock) onTunnelPacket(p pkt, f *flow) (forward bool, reply []byte) {
	ab := f.ab
	ab.mu.Lock()
	defer ab.mu.Unlock()
	if ab.split != nil {
		a.split.count(ab.split, len(p.b), false)
	}
	if ab.blocked {
		return false, nil
	}
	if !ab.dnsTCP || p.proto != protoTCP {
		return true, nil
	}
	c := a.cfgFor(f.uid)
	if !c.on {
		return true, nil
	}
	seq, flags, data, ok := tcpPayload(p)
	if !ok || flags&tcpRST != 0 {
		return true, nil
	}
	// The app has received everything before ab.down.next; a RST is only
	// accepted at exactly that sequence number (RFC 5961 3.2).
	rstSeq := seq
	if ab.down.set {
		rstSeq = ab.down.next
	} else if flags&tcpSYN != 0 {
		rstSeq = seq + 1
	}
	if ab.down.add(seq, flags&tcpSYN != 0, data) {
		return false, nil // out of order: the server resends it
	}
	for {
		msg, ok := nextDNSMsg(&ab.down)
		if !ok {
			break
		}
		v, resp := a.judgeAnswer(c, msg, f.uid)
		if v == ansDeliver && resp.ECH {
			// No ECH keys reach apps (same rule as HTTPS/SVCB over UDP).
			a.app(f.uid).svcb.Add(1)
			v = ansDrop
		}
		if v != ansDeliver {
			ab.blocked = true
			return false, tcpRSTAlong(p, rstSeq)
		}
	}
	if len(ab.down.buf) > dnsTCPMax {
		ab.dnsTCP, ab.up, ab.down = false, tcpStream{}, tcpStream{}
	}
	return true, nil
}

// tcpRSTAlong builds a RST travelling the same way as p (from p's sender to
// p's receiver) at sequence number seq, which must be the next byte the
// receiver expects (RFC 9293 3.10.7.4, RFC 5961 3.2).
func tcpRSTAlong(p pkt, seq uint32) []byte {
	hl := 20
	if p.v6 {
		hl = 40
	}
	out := make([]byte, hl+20)
	if p.v6 {
		out[0] = 6 << 4
		binary.BigEndian.PutUint16(out[4:], 20)
		out[6] = protoTCP
		out[7] = 64
		copy(out[8:], p.src.AsSlice())
		copy(out[24:], p.dst.AsSlice())
	} else {
		out[0] = 4<<4 | 5
		binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
		out[8] = 64
		out[9] = protoTCP
		copy(out[12:], p.src.AsSlice())
		copy(out[16:], p.dst.AsSlice())
		ipv4HeaderChecksum(out[:20])
	}
	t := out[hl:]
	binary.BigEndian.PutUint16(t[0:], p.sport)
	binary.BigEndian.PutUint16(t[2:], p.dport)
	binary.BigEndian.PutUint32(t[4:], seq)
	t[12] = 5 << 4
	t[13] = tcpRST
	var ph []byte
	ph = append(ph, p.src.AsSlice()...)
	ph = append(ph, p.dst.AsSlice()...)
	if p.v6 {
		ph = append(ph, 0, 0, 0, 20, 0, 0, 0, protoTCP)
	} else {
		ph = append(ph, 0, protoTCP, 0, 20)
	}
	sum := uint32(onesSum(ph, 0)) + uint32(onesSum(t, 0))
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(t[16:], ^uint16(sum))
	return out
}

// buildUDP makes an IPv4 or IPv6 UDP packet with valid checksums.
func buildUDP(src, dst netip.Addr, sport, dport uint16, payload []byte) []byte {
	ulen := 8 + len(payload)
	var out []byte
	if src.Is4() {
		out = make([]byte, 20+ulen)
		out[0] = 0x45
		out[2], out[3] = byte(len(out)>>8), byte(len(out))
		out[8] = 64
		out[9] = protoUDP
		copy(out[12:], src.AsSlice())
		copy(out[16:], dst.AsSlice())
		ipv4HeaderChecksum(out[:20])
	} else {
		out = make([]byte, 40+ulen)
		out[0] = 0x60
		out[4], out[5] = byte(ulen>>8), byte(ulen)
		out[6] = protoUDP
		out[7] = 64
		copy(out[8:], src.AsSlice())
		copy(out[24:], dst.AsSlice())
	}
	u := out[len(out)-ulen:]
	u[0], u[1], u[2], u[3] = byte(sport>>8), byte(sport), byte(dport>>8), byte(dport)
	u[4], u[5] = byte(ulen>>8), byte(ulen)
	copy(u[8:], payload)
	var ph []byte
	ph = append(ph, src.AsSlice()...)
	ph = append(ph, dst.AsSlice()...)
	if src.Is4() {
		ph = append(ph, 0, protoUDP, byte(ulen>>8), byte(ulen))
	} else {
		ph = append(ph, byte(ulen>>24), byte(ulen>>16), byte(ulen>>8), byte(ulen), 0, 0, 0, protoUDP)
	}
	sum := uint32(onesSum(ph, 0)) + uint32(onesSum(u, 0))
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	cs := ^uint16(sum)
	if cs == 0 {
		cs = 0xffff
	}
	u[6], u[7] = byte(cs>>8), byte(cs)
	return out
}

// BlockAppStatus is one routed app's blocked counts.
type BlockAppStatus struct {
	UID    int   `json:"uid"`
	DNS    int64 `json:"dns"`    // lookups answered locally (UDP) or refused (TCP)
	CNAME  int64 `json:"cname"`  // answers hiding a listed tracker behind a CNAME
	SNI    int64 `json:"sni"`    // TLS connections refused by host name
	QUIC   int64 `json:"quic"`   // QUIC connections dropped by host name
	Bypass int64 `json:"bypass"` // encrypted-DNS connections refused
	SVCB   int64 `json:"svcb"`   // HTTPS/SVCB lookups answered empty
	Stitch int64 `json:"stitch"` // ad-session connections refused (stitch.go)
}

// BlockStatus is BlockStatusJSON's shape.
type BlockStatus struct {
	On      bool             `json:"on"`
	Domains int64            `json:"domains"`
	LoadMs  int64            `json:"loadMs"`
	Apps    []BlockAppStatus `json:"apps"`
}

// BlockStatusJSON returns the blocking counters.
func (r *Router) BlockStatusJSON() (out string) {
	defer func() {
		if p := recover(); p != nil {
			out = `{"error":"internal"}`
		}
	}()
	a := r.ab
	s := BlockStatus{On: a.cfg.Load().on, Domains: a.n.Load(), LoadMs: a.loadMs.Load()}
	a.mu.Lock()
	for uid, x := range a.apps {
		s.Apps = append(s.Apps, BlockAppStatus{uid, x.dns.Load(), x.cname.Load(), x.sni.Load(), x.quic.Load(), x.bypass.Load(), x.svcb.Load(), x.stitch.Load()})
	}
	a.mu.Unlock()
	sort.Slice(s.Apps, func(i, j int) bool { return s.Apps[i].UID < s.Apps[j].UID })
	b, _ := json.Marshal(s)
	return string(b)
}
