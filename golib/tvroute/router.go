// Package tvroute is the router: one Android VpnService TUN, many countries'
// tunnels.
//
// Packets that apps in the VPN's allowed list send arrive on the TUN. For
// each new TCP/UDP flow the router asks Android which app owns it
// (ConnectivityManager.getConnectionOwnerUid, via the OwnerLookup interface),
// maps that app's UID to a country, and forwards the flow into that
// country's WireGuard device. WireGuard configs may all use the same interface
// address, so the source address is rewritten (NAT) to the tunnel's address
// on the way out and back to the TUN address on the way in. DNS sent to the
// VPN's DNS address is redirected to the chosen tunnel's own DNS server.
//
// A country can also leave through a Shadowsocks, SOCKS5 or Hysteria 2
// proxy (proxy.go).
//
// Apps with no country can still be filtered: their UID maps to the direct
// exit (direct.go), which sends their traffic out over the normal
// connection after the same ad and tracker filter.
//
// Exported to Android with gomobile: exported API uses only gobind types.
package tvroute

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/legogit007/tv-router/golib/internal/proxyclient"
	"github.com/legogit007/tv-router/golib/internal/proxylink"
	"github.com/legogit007/tv-router/golib/internal/wgconf"
	"github.com/legogit007/tv-router/golib/internal/wgengine"
	"golang.zx2c4.com/wireguard/tun"
)

// Addresses given to the Android TUN (VpnService.Builder). They are private
// ranges (RFC 1918, RFC 4193) chosen not to clash with common WireGuard config addresses such as 10.2.0.0/16.
const (
	HostIPv4 = "10.111.0.2"
	HostIPv6 = "fd00:6d31:7476::2"
	DNSIPv4  = "10.111.0.53"
)

var (
	hostV4 = netip.MustParseAddr(HostIPv4)
	hostV6 = netip.MustParseAddr(HostIPv6)
	dnsV4  = netip.MustParseAddr(DNSIPv4)
)

// Logger receives human-readable lines. They never contain key material.
type Logger interface {
	Log(line string)
}

// OwnerLookup is implemented in Kotlin with
// ConnectivityManager.getConnectionOwnerUid. It must return -1 when the
// owner is unknown and must never throw.
type OwnerLookup interface {
	OwnerUid(protocol int, localIP string, localPort int, remoteIP string, remotePort int) int
}

// tunnel is one exit: a WireGuard device (dev, cfg), a proxy (proxy.go;
// proxy, link and direct) or the direct exit (direct.go; direct alone).
type tunnel struct {
	country  string
	cfg      *wgconf.Config
	dev      wgengine.Device
	proxy    *proxyclient.Client
	link     *proxylink.Link
	direct   *directNet
	pipe     *pipeTUN
	addr4    netip.Addr
	addr6    netip.Addr
	dns4     netip.Addr // the DNS server, if it is a single one with IPv4
	names    *tunnelDNS // the DNS servers otherwise (tunneldns.go)
	flows    atomic.Int64
	dnsFlows atomic.Int64
	dropped  atomic.Int64
	pushed   atomic.Int64              // app packets handed to WireGuard
	inOK     atomic.Int64              // tunnel packets delivered to an app
	inNoFlow atomic.Int64              // tunnel packets with no matching flow (dropped)
	inFilter atomic.Int64              // tunnel packets dropped by the filter (DNS answers, DNS over TCP)
	probe    atomic.Pointer[exitProbe] // exit-IP check in progress (exitlog.go), or nil
	checkMu  sync.Mutex                // one check stack at a time: the exit-IP log and the location check take turns
	// checkPorts counts the check's connections; each takes the next port
	// in turn (exitlog.go).
	checkPorts atomic.Uint32
	// notResponding: sending with no handshake reply (tunnelwatch.go).
	notResponding atomic.Bool
	// confs are the country's configs (main first, then spares) and confIdx
	// the one this tunnel runs; set before the tunnel is shared (spares.go).
	confs   []string
	confIdx int
	busy    atomic.Bool // a re-lookup or switch is running (spares.go)
	// noAddr: a server's name couldn't be looked up yet (spares.go).
	noAddr atomic.Bool
	stalls stallCounts // stallwatch.go
	frags  fragTable   // packets coming through it in fragments (fragments.go)
	ids    [256]atomic.Uint32
	idSeed atomic.Uint64 // 0 until the first
}

// close shuts the exit down. Closing a WireGuard device closes its pipe.
func (t *tunnel) close() {
	t.closeDNS()
	if t.dev != nil {
		t.dev.Close()
	}
	if t.direct != nil {
		t.direct.close()
	}
	if t.proxy != nil {
		t.proxy.Close()
	}
}

// isCountry tells a country's tunnel from the direct exit.
func (t *tunnel) isCountry() bool { return t.dev != nil || t.proxy != nil }

// kind is ConfigKind of the config in use, "" for the direct exit.
func (t *tunnel) kind() string {
	if !t.isCountry() {
		return ""
	}
	return config{t.cfg, t.link}.kind()
}

// stats returns the seconds since the server's last handshake, or a proxy's
// last answer (-1 for none), and the bytes received and sent.
func (t *tunnel) stats() (age, rx, tx int64) {
	if t.proxy != nil {
		return t.proxy.Stats()
	}
	server, rx, tx := deviceStats(t.dev, t.serverKey())
	return server.age, rx, tx
}

// heard returns what the tunnel watch judges the country's server by: the
// seconds since it was last heard, -1 for never, and the bytes sent to it.
func (t *tunnel) heard() (age, sent int64) {
	if t.proxy != nil {
		age, _, sent = t.proxy.Stats()
		return age, sent
	}
	server, _, _ := deviceStats(t.dev, t.serverKey())
	return server.age, server.sent
}

// serverKey is the public key of the country's server: of several peers, the
// one that carries internet traffic.
func (t *tunnel) serverKey() string {
	if t.cfg == nil {
		return ""
	}
	return t.cfg.InternetPeer()
}

// carries reports whether what comes of p says something about a server. What
// TV Router refuses itself, as out of the tunnel's reach, says nothing; nor
// does an address outside the internet, which the direct exit refuses and a
// country's tunnel can't reach.
func (t *tunnel) carries(p pkt) bool {
	return t.reaches(p.dst) && isPublic(p.dst)
}

type flowKey struct {
	proto  uint8
	lport  uint16
	remote netip.Addr
	rport  uint16
}

// Flow-table limits. A routed app that opens very many flows, or
// keeps sending while its owner can't be found, must not exhaust memory or
// make one binder call (getConnectionOwnerUid) per packet.
const (
	maxFlows = 16384                  // new flows beyond this are dropped until idle ones expire
	maxNeg   = 4096                   // failed lookups remembered at most
	negTTL   = 500 * time.Millisecond // below TCP's 1 s initial RTO (RFC 6298 2.1), so a retried SYN gets a fresh lookup
	flowIdle = 5 * time.Minute
	// An open TCP connection may be quiet for as long as TCP's own keep-alive
	// waits, two hours, and then hear from its server first.
	flowIdleOpen = 2*time.Hour + 4*time.Minute
	fullSweep    = time.Second // at most this often, a full table is searched for flows idle for flowIdle
	// A UDP key reused after this many seconds of quiet may belong to
	// another app by now (its socket closed and the port was handed out
	// again), so its owner is looked up again. Whole seconds: lastSeen is.
	udpRecheck = 2
	gcEvery    = 30 * time.Second
)

type flow struct {
	t        *tunnel
	uid      int
	dnsRedir bool         // to the VPN DNS address: sent on to the tunnel's DNS server
	dns      bool         // port 53 to any address (plain DNS): filtered by adblock
	lastSeen atomic.Int64 // unix seconds
	st       *appStats    // this flow's app's byte counters (never nil)
	ab       *abFlow      // ad-block state of the flow's first bytes; nil if none
	// lookups is how many packets still have their owner looked up, since the
	// app got a DNS answer or an ICMP error. Its socket may end with that, and
	// another app get the port.
	lookups atomic.Int32
	// The opening SYN's sequence number, if the flow began with one (syn): a
	// different one on the same key is a new connection, a repeat is not.
	isn uint32
	syn bool
	tcp atomic.Int32 // tcpNew, tcpOpen or tcpEnding
	// conn notes how the connection went (connlog.go); nil if not watched.
	conn *connWatch
	// outside: the tunnel can't reach the address (ipv6.go).
	outside bool
	// Over TCP to one of several DNS servers (tunneldns.go): the one asked
	// first, and how many have been tried.
	dnsFirst, dnsTries atomic.Int32
	// noQuery: the app sent something else than DNS queries to the VPN DNS
	// address, so anything may be the answer.
	noQuery atomic.Bool
}

// What is known of a flow's TCP connection.
const (
	tcpNew    int32 = iota // the server hasn't answered
	tcpOpen                // it has
	tcpEnding              // either side has sent a FIN or RST
)

// noteTCP follows the connection that p, from either side, belongs to.
func (f *flow) noteTCP(p pkt, fromServer bool) {
	switch {
	case p.proto != protoTCP:
	case p.b[p.l4+13]&(tcpFIN|tcpRST) != 0:
		f.tcp.Store(tcpEnding)
	case fromServer && f.tcp.Load() == tcpNew:
		f.tcp.CompareAndSwap(tcpNew, tcpOpen)
	}
}

// appStats counts one routed app's bytes through the router, so the app can
// show each app's live speed (Android's TrafficStats returns UNSUPPORTED for
// other apps' UIDs since Android 7). Counted at the IP layer, before
// WireGuard encryption, so it's what the app itself sent and received.
type appStats struct {
	rx atomic.Int64 // tunnel → app
	tx atomic.Int64 // app → tunnel

	icmp bucket // errors it gets (icmp.go)
}

// Router owns the TUN and every tunnel.
type Router struct {
	log           Logger
	owner         OwnerLookup
	mu            sync.Mutex
	icmp          bucket              // errors about the VPN DNS address (icmp.go)
	tuns          map[string]*tunnel  // by country code
	spares        map[string][]string // country -> spare configs (AddSpare)
	uids          map[int]string      // uid -> country
	flows         map[flowKey]*flow
	neg           map[flowKey]int64 // failed owner lookups -> expiry (unix ms)
	swept         time.Time         // when a full flow table was last searched
	host          tun.Device
	hostLost      bool // nothing reads host any more
	stop          chan struct{}
	life          context.Context // ends with Stop; nil before Start
	endLife       context.CancelFunc
	wg            sync.WaitGroup
	unrout        atomic.Int64 // packets dropped: owner unknown or unmapped
	unsupp        atomic.Int64 // packets dropped: not TCP/UDP, a bad fragment, or an address the tunnel can't reach
	dotRst        atomic.Int64 // encrypted-DNS (TCP 853) attempts to the VPN DNS address, refused
	flowFull      atomic.Int64 // packets dropped because the flow table was full
	v6Refused     atomic.Int64 // IPv6 packets refused (RST / ICMPv6): the app's tunnel has no IPv6
	aaaaNoData    atomic.Int64 // AAAA lookups answered "no IPv6" for apps whose tunnel has none
	refusedFlows  atomic.Int64 // new flows refused by the filter (encrypted DNS)
	dnsLocal      atomic.Int64 // DNS queries answered by the filter, not sent on
	abHeld        atomic.Int64 // packets held back by the filter (blocked flow, out-of-order segment)
	pktPanics     atomic.Int64 // app packets dropped because handling them panicked (fromAppsSafe)
	udpRefused    atomic.Int64 // UDP packets refused (ICMP): the app's proxy doesn't carry UDP, or that isn't known yet
	reowned       atomic.Int64 // flows found to belong to another app on a re-check, and re-routed
	warned        map[int]bool
	noOwnerLogged int
	// Per-app byte counters, by UID. Only UIDs that got a flow (that is,
	// apps mapped to a country) are added, so its size is bounded by the
	// number of routed apps. Guarded by mu; the counters themselves are atomic.
	apps  map[int]*appStats
	ab    *adblock  // ad and tracker blocking (adblock.go)
	exits exitLog   // exit-IP checks (exitlog.go)
	frags fragTable // packets from apps in fragments (fragments.go)
}

// NewRouter creates an empty router. log may be nil; owner is required.
func NewRouter(log Logger, owner OwnerLookup) *Router {
	return &Router{
		log: log, owner: owner,
		tuns: map[string]*tunnel{}, uids: map[int]string{}, spares: map[string][]string{},
		flows: map[flowKey]*flow{}, neg: map[flowKey]int64{}, warned: map[int]bool{},
		apps: map[int]*appStats{}, ab: newAdblock(),
	}
}

// lifetime ends when routing stops, so that Stop never waits for a lookup or
// check made while routing runs. Before Start there is nothing to end it.
func (r *Router) lifetime() context.Context {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.life == nil {
		return context.Background()
	}
	return r.life
}

func recoverTo(err *error) {
	// gobind: a panic crossing the language boundary exits the program.
	if r := recover(); r != nil {
		*err = fmt.Errorf("internal error: %v", r)
	}
}

func (r *Router) logf(format string, a ...any) {
	if r.log != nil {
		r.log.Log(fmt.Sprintf(format, a...))
	}
}

// AddTunnel parses a wg-quick config and brings its WireGuard device up, or
// parses a proxy link and sets its proxy up (proxy.go).
// Call it before Start, while the app's own traffic is not yet affected
// (the VPN's allowed list never includes this app, so its WireGuard UDP and
// proxy connections always use the normal network). Spares added before it (AddSpare) are
// tried in order if confText can't start, and later stand in for it when
// the country stops answering (spares.go).
func (r *Router) AddTunnel(country, confText string) (err error) {
	defer recoverTo(&err)
	country = strings.ToUpper(strings.TrimSpace(country))
	if country == "" {
		return errors.New("country is empty")
	}
	if country == DirectExit {
		return fmt.Errorf("%s is reserved for the direct exit", country)
	}
	r.mu.Lock()
	_, dup := r.tuns[country]
	confs := append([]string{confText}, r.spares[country]...)
	r.mu.Unlock()
	if dup {
		return fmt.Errorf("%s: already added", country)
	}
	var t *tunnel
	later := -1 // the first config that only lacks its server's address
	var whyLater error
	for i, c := range confs {
		nt, e := r.newTunnel(country, c, resolveEndpoint)
		if e != nil {
			if later < 0 && errors.Is(e, errNoAddress) {
				later, whyLater = i, e
			}
			if i == 0 {
				err = e
			} else {
				r.logf("[%s] spare config %d of %d: %v", country, i+1, len(confs), e)
			}
			continue
		}
		if i > 0 {
			r.logf("[%s] main config didn't start (%v); using spare config %d of %d", country, err, i+1, len(confs))
		}
		nt.confs, nt.confIdx = confs, i
		t = nt
		break
	}
	if t == nil && later >= 0 {
		if nt, e := r.newTunnel(country, confs[later], noAddressYet); e == nil {
			nt.confs, nt.confIdx = confs, later
			nt.notResponding.Store(true)
			t = nt
			r.logf("%v; its apps have no network until it can", whyLater)
		}
	}
	if t == nil {
		r.mu.Lock()
		delete(r.spares, country) // a later AddTunnel starts from fresh spares
		r.mu.Unlock()
		return err
	}
	r.mu.Lock()
	if _, dup := r.tuns[country]; dup {
		r.mu.Unlock()
		t.close()
		return fmt.Errorf("%s: already added", country)
	}
	r.tuns[country] = t
	r.mu.Unlock()
	v4, v6 := "none", "none"
	if t.addr4.IsValid() {
		v4 = t.addr4.String()
	}
	if t.hasIPv6() {
		v6 = t.addr6.String()
	}
	kind := ""
	switch t.kind() {
	case "amneziawg":
		kind = ", AmneziaWG"
	case proxylink.Shadowsocks, proxylink.SOCKS5, proxylink.Hysteria2:
		name := map[string]string{proxylink.Shadowsocks: "Shadowsocks", proxylink.SOCKS5: "SOCKS5", proxylink.Hysteria2: "Hysteria 2"}[t.link.Kind]
		r.logf("[%s] %s proxy set up: IPv6 none, DNS %s over TCP through it", country, name, linkDNS(t.link))
		return nil
	}
	r.logf("[%s] tunnel up: IPv4 %s, IPv6 %s, DNS %s%s", country, v4, v6, t.dnsList(), kind)
	return nil
}

// newWGTunnel brings up a WireGuard device for cfg.
func (r *Router) newWGTunnel(country string, cfg *wgconf.Config, resolve resolver) (*tunnel, error) {
	if cfg.AmneziaIgnored != nil {
		r.logf("[%s] AmneziaWG settings ignored: %v", country, cfg.AmneziaIgnored)
	}
	if err := cfg.Usable(); err != nil {
		return nil, fmt.Errorf("%s: %w", country, err)
	}
	t := &tunnel{country: country, cfg: cfg}
	uapi, err := cfg.UAPI(func(host string) (netip.Addr, error) {
		a, err := resolve(r.lifetime(), host)
		if err != nil {
			return a, fmt.Errorf("%w: %w", errNoAddress, proxyclient.Cause(err))
		}
		if !a.IsValid() {
			t.noAddr.Store(true)
		}
		return a, nil
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", country, err)
	}
	t.addr4, t.addr6 = cfg.Address(false), cfg.Address(true)
	if cfg.MTU < wgconf.MinMTUv6 && slices.ContainsFunc(cfg.Addresses, netip.Addr.Is6) {
		r.logf("[%s] no IPv6: it needs an MTU of %d, this config has %d", country, wgconf.MinMTUv6, cfg.MTU)
	}
	if !t.addr4.IsValid() {
		r.logf("[%s] no IPv4: the config has no IPv4 address, so what needs IPv4 won't work", country)
	}
	dns, public := cfg.DNSServers()
	switch {
	case public:
		r.logf("[%s] no DNS server in the config that it reaches: %s is asked, through the tunnel", country, dns[0])
	case len(dns) == 0:
		r.logf("[%s] no DNS server that it reaches, so names won't work", country)
	}
	r.setDNS(t, dns)
	t.pipe = newPipeTUN(cfg.MTU, func(b []byte) { r.fromTunnel(t, b) })
	t.dev = wgengine.New(t.pipe, cfg.AmneziaWG(), func(f string, a ...any) {
		if t.noAddr.Load() {
			return // each try to send says that there is no address
		}
		r.logf("[%s] wireguard error: "+f, append([]any{country}, a...)...)
	})
	if err := t.dev.IpcSet(uapi); err != nil {
		t.dev.Close()
		return nil, fmt.Errorf("%s: configure: %w", country, err)
	}
	if err := t.dev.Up(); err != nil {
		t.dev.Close()
		return nil, fmt.Errorf("%s: up: %w", country, err)
	}
	return t, nil
}

// mapUID routes every flow owned by uid through country's tunnel (tests;
// the app replaces the whole map with SetUidMap).
func (r *Router) mapUID(uid int, country string) error {
	country = strings.ToUpper(strings.TrimSpace(country))
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.tuns[country]; !ok {
		return fmt.Errorf("no tunnel for %s", country)
	}
	r.uids[uid] = country
	r.neg = map[flowKey]int64{}
	return nil
}

// SetUidMap atomically replaces every uid -> country mapping. spec has one
// "uid=CC" entry per line. Every country must already have a tunnel;
// otherwise nothing changes. Flows whose app now maps to a different tunnel
// (or to none) are forgotten, so their next packet is routed by the new map
// or dropped; flows of unchanged apps keep going.
func (r *Router) SetUidMap(spec string) (err error) {
	defer recoverTo(&err)
	next := map[int]string{}
	for line := range strings.SplitSeq(spec, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		u, cc, ok := strings.Cut(line, "=")
		uid, perr := strconv.Atoi(strings.TrimSpace(u))
		if !ok || perr != nil || uid < 0 {
			return fmt.Errorf("bad uid map entry %q", line)
		}
		next[uid] = strings.ToUpper(strings.TrimSpace(cc))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, cc := range next {
		if _, ok := r.tuns[cc]; !ok {
			return fmt.Errorf("no tunnel for %s", cc)
		}
	}
	r.uids = next
	for k, f := range r.flows {
		if r.tuns[next[f.uid]] != f.t {
			delete(r.flows, k)
			r.ab.conns.dropped(f.conn)
		}
	}
	r.neg = map[flowKey]int64{}
	r.warned = map[int]bool{}
	return nil
}

// Countries lists the countries that have a tunnel, sorted, comma-separated.
// The direct exit isn't a country and isn't listed.
func (r *Router) Countries() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	cs := make([]string, 0, len(r.tuns))
	for c, t := range r.tuns {
		if t.direct == nil || t.proxy != nil {
			cs = append(cs, c)
		}
	}
	sort.Strings(cs)
	return strings.Join(cs, ",")
}

// RemoveTunnel closes one country's tunnel and forgets its uid mappings and
// flows. Packets from apps that mapped to it are then dropped (never leaked).
func (r *Router) RemoveTunnel(country string) (err error) {
	defer recoverTo(&err)
	country = strings.ToUpper(strings.TrimSpace(country))
	r.mu.Lock()
	delete(r.spares, country)
	r.mu.Unlock()
	if !r.removeTunnel(country) {
		return fmt.Errorf("no tunnel for %s", country)
	}
	return nil
}

// removeTunnel closes the exit called name; false when there is none.
func (r *Router) removeTunnel(name string) bool {
	r.mu.Lock()
	t, ok := r.tuns[name]
	if !ok {
		r.mu.Unlock()
		return false
	}
	delete(r.tuns, name)
	for uid, c := range r.uids {
		if c == name {
			delete(r.uids, uid)
		}
	}
	for k, f := range r.flows {
		if f.t == t {
			delete(r.flows, k)
			r.ab.conns.dropped(f.conn)
		}
	}
	r.mu.Unlock()
	t.close()
	r.logf("[%s] tunnel removed", name)
	return true
}

// MTU is the smallest tunnel MTU, but at least 1280 (mtu.go); use it for
// VpnService.Builder.setMtu. Spare configs count too, so a switch to one
// never needs a new VPN interface. The direct exit and
// proxies take any size (directMTU), so they don't count.
func (r *Router) MTU() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := 0
	for _, t := range r.tuns {
		if t.cfg == nil {
			continue
		}
		if m == 0 || t.cfg.MTU < m {
			m = t.cfg.MTU
		}
	}
	for _, confs := range r.spares {
		for _, c := range confs {
			if cfg, err := parseConfig(c, true); err == nil && cfg.wg != nil && (m == 0 || cfg.wg.MTU < m) {
				m = cfg.wg.MTU
			}
		}
	}
	if m == 0 {
		m = wgconf.DefaultMTU
	}
	return max(m, icmpv6MinMTU)
}

// Start starts routing on the VpnService TUN file descriptor. It works on a
// duplicate, so the caller closes its own, whatever Start returns.
func (r *Router) Start(fd int) (err error) {
	defer recoverTo(&err)
	dev, err := openTUN(fd)
	if err != nil {
		return fmt.Errorf("open TUN: %w", err)
	}
	return r.startWithDevice(dev)
}

func (r *Router) startWithDevice(dev tun.Device) error {
	r.mu.Lock()
	if r.host != nil {
		r.mu.Unlock()
		_ = dev.Close() // refusing it; nothing else to do
		return errors.New("already started")
	}
	r.host, r.hostLost = dev, false
	r.stop = make(chan struct{})
	r.life, r.endLife = context.WithCancel(context.Background())
	stop := r.stop
	r.mu.Unlock()
	r.wg.Add(5)
	go r.readHost(dev)
	go r.gcFlows(stop)
	go r.watchTunnels(stop)
	go r.watchStalls(stop)
	go r.watchHealth(stop)
	r.logf("routing started")
	return nil
}

// ReplaceTUN switches a running router to a new VpnService TUN file
// descriptor (duplicated, as in Start) without stopping any tunnel. Use it after establish() returned
// a new interface: the VpnService reference says "The existing interface is
// deactivated when a new one is created", so traffic moves to the new
// interface with no gap, and only then is the old descriptor closed.
func (r *Router) ReplaceTUN(fd int) (err error) {
	defer recoverTo(&err)
	dev, err := openTUN(fd)
	if err != nil {
		return fmt.Errorf("open TUN: %w", err)
	}
	return r.replaceHost(dev)
}

func (r *Router) replaceHost(dev tun.Device) error {
	r.mu.Lock()
	if r.host == nil {
		r.mu.Unlock()
		_ = dev.Close() // refusing it; nothing else to do
		return errors.New("not started")
	}
	old := r.host
	r.host, r.hostLost = dev, false
	r.wg.Add(1) // r.host != nil, so Stop has not reached wg.Wait yet
	r.mu.Unlock()
	go r.readHost(dev)
	_ = old.Close() // ends the old reader; the new interface is already in use
	r.logf("switched to a new VPN interface")
	return nil
}

// Stop closes the TUN and every tunnel.
func (r *Router) Stop() {
	defer func() { _ = recover() }()
	r.mu.Lock()
	host, stop, endLife := r.host, r.stop, r.endLife
	r.host, r.stop, r.hostLost = nil, nil, false
	tuns := r.tuns
	r.tuns = map[string]*tunnel{}
	r.flows = map[flowKey]*flow{}
	r.neg = map[flowKey]int64{}
	r.mu.Unlock()
	if stop != nil {
		close(stop)
		endLife()
	}
	if host != nil {
		_ = host.Close() // unblocks readHost; stopping regardless
	}
	for _, t := range tuns {
		t.close()
	}
	r.wg.Wait()
	r.StopExitLog() // so that it can be turned on again after another Start
	r.logf("routing stopped")
}

// HostLost reports whether routing runs with nothing reading the VPN
// interface: apps with a country get no network until ReplaceTUN.
func (r *Router) HostLost() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.hostLost
}

func (r *Router) readHost(host tun.Device) {
	defer r.wg.Done()
	defer func() {
		if p := recover(); p != nil {
			r.logf("router crashed: %v", p)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.host == host { // not a Stop or a ReplaceTUN
			r.hostLost = true
		}
	}()
	bufs := [][]byte{make([]byte, 65535)}
	sizes := []int{0}
	for {
		n, err := host.Read(bufs, sizes, 0)
		if err != nil {
			r.mu.Lock()
			current := r.host == host
			r.mu.Unlock()
			if current { // not a Stop or a ReplaceTUN
				r.logf("TUN read stopped: %v", err)
			}
			return
		}
		for i := range n {
			r.fromAppsSafe(bufs[i][:sizes[i]]) // #nosec G602 -- tun.Device.Read returns n <= len(bufs)
		}
	}
}

// fromAppsSafe handles one packet and contains a panic to that packet, as
// fromTunnel does: one bad packet must not end routing for every app. The
// packet is dropped (never sent on), so nothing leaks.
func (r *Router) fromAppsSafe(b []byte) {
	defer func() {
		if p := recover(); p != nil {
			r.unsupp.Add(1)
			if n := r.pktPanics.Add(1); n <= 10 {
				r.logf("dropped a packet the router couldn't handle (%d/10 logged): %v", n, p)
			}
		}
	}()
	r.fromApps(b)
}

// fromApps handles one packet an app sent into the VPN.
func (r *Router) fromApps(b []byte) {
	largest := 0 // the app's own largest fragment, if it sent any
	if f, is, ok := readFrag(b); is {
		if !ok {
			r.unsupp.Add(1)
			return
		}
		if b, largest = r.frags.add(f, time.Now()); b == nil {
			return
		}
	}
	p, ok := parse(b)
	if !ok {
		r.unsupp.Add(1)
		return
	}
	// Private DNS "automatic" mode first tries DNS-over-TLS to the network's
	// resolver and falls back to cleartext (Android Developers Blog, "DNS
	// over TLS support in Android P"). Nothing listens on the VPN DNS
	// address except port 53, so refuse other ports at once, as a host with a
	// closed port would, instead of letting it time out.
	if p.dst == dnsV4 && p.dport != 53 {
		if p.proto == protoTCP {
			if rst := tcpReset(p); rst != nil {
				r.writeHost(rst)
				r.dotRst.Add(1)
			}
		} else if r.icmp.take(time.Now()) {
			r.writeHost(portClosed(p))
		}
		return
	}
	key := flowKey{p.proto, p.sport, p.dst, p.dport}
	now := time.Now().Unix()

	r.mu.Lock()
	f := r.flows[key]
	r.mu.Unlock()
	// The key holds no uid: a port another app used a moment ago can be
	// handed to a different app. Where that can have happened, look the
	// owner up again, and start a new flow if it changed, so no app's
	// traffic follows another app's route. A new TCP connection also starts
	// a new flow, so the filter reads its first bytes again.
	syn := isSYN(p)
	var isn uint32
	if syn {
		isn = binary.BigEndian.Uint32(p.b[p.l4+4:])
	}
	uid := uidUnknown
	if f != nil && ownerMayHaveChanged(f, p, now) {
		u := r.owner.OwnerUid(int(p.proto), p.src.String(), int(p.sport), p.dst.String(), int(p.dport))
		changed := u >= 0 && u != f.uid
		// The app that had the port was on the normal connection. The one that
		// has it now may have a country, so it must not go out the same way.
		lost := u < 0 && f.t.direct != nil && !f.t.isCountry()
		if changed || lost || (syn && (!f.syn || isn != f.isn)) {
			r.mu.Lock()
			if r.flows[key] == f {
				delete(r.flows, key)
				r.ab.conns.dropped(f.conn)
			}
			r.mu.Unlock()
			if changed {
				r.reowned.Add(1)
			}
			if u < 0 && !lost {
				u = f.uid
			}
			f, uid = nil, u
		}
	}
	if f == nil {
		nowMs := time.Now().UnixMilli()
		r.mu.Lock()
		if exp, ok := r.neg[key]; ok && nowMs < exp && uid == uidUnknown {
			r.mu.Unlock()
			r.unrout.Add(1)
			return
		}
		full := len(r.flows) >= maxFlows
		if t := time.Now(); full && t.Sub(r.swept) >= fullSweep {
			r.swept = t
			r.forgetIdle(t, flowIdle)
			full = len(r.flows) >= maxFlows
		}
		r.mu.Unlock()
		if full {
			r.flowFull.Add(1)
			return
		}
		if uid == uidUnknown {
			uid = r.owner.OwnerUid(int(p.proto), p.src.String(), int(p.sport), p.dst.String(), int(p.dport))
		}
		r.mu.Lock()
		country, mapped := r.uids[uid]
		t := r.tuns[country]
		if !mapped || t == nil {
			if len(r.neg) < maxNeg {
				r.neg[key] = nowMs + negTTL.Milliseconds()
			}
			if uid < 0 && r.noOwnerLogged < 10 {
				r.noOwnerLogged++
				n := r.noOwnerLogged
				r.mu.Unlock()
				r.logf("no owner for flow %d/10: proto %d, local port %d -> %s port %d", n, p.proto, p.sport, p.dst, p.dport)
				r.mu.Lock()
			}
			if !r.warned[uid] {
				r.warned[uid] = true
				r.mu.Unlock()
				r.logf("dropping traffic from uid %d: no country mapped", uid)
			} else {
				r.mu.Unlock()
			}
			r.unrout.Add(1)
			return
		}
		if len(r.flows) >= maxFlows { // re-checked under the lock
			r.mu.Unlock()
			r.flowFull.Add(1)
			return
		}
		st := r.apps[uid]
		if st == nil {
			st = &appStats{}
			r.apps[uid] = st
		}
		f = &flow{t: t, uid: uid, dnsRedir: p.dst == dnsV4 && p.dport == 53, dns: p.dport == 53, st: st, isn: isn, syn: syn}
		f.outside = !f.dnsRedir && !t.reaches(p.dst)
		// The flow is complete (ad-block state included) before it is
		// published: tunnel goroutines read it as soon as it is in the table.
		allowed := r.ab.newFlow(p, f)
		if allowed && t.carries(p) {
			f.conn = r.ab.conns.start(r.ab.cfgFor(uid), uid, p)
		}
		f.lastSeen.Store(now)
		r.flows[key] = f
		r.mu.Unlock()
		if !allowed {
			r.refusedFlows.Add(1)
			r.refuse(f, p)
			return
		}
		t.flows.Add(1)
		if f.dnsRedir {
			t.dnsFlows.Add(1)
		}
	}
	if p.proto != protoTCP || p.b[p.l4+13]&tcpRST == 0 {
		f.lastSeen.Store(now) // a refusal of what comes in must not keep it coming
	}
	t := f.t

	if f.outside {
		// The VPN interface offers every address to every routed app, also
		// IPv6, but this app's tunnel may reach less. Refuse at once, so the
		// app falls back to another address now instead of after a connect
		// timeout. Never leaks: nothing is sent.
		r.unsupp.Add(1)
		if p.v6 {
			r.v6Refused.Add(1)
		}
		r.refuse(f, p)
		return
	}
	if p.dst == dnsV4 && (!f.dnsRedir || !t.hasDNS()) {
		// e.g. Private DNS probing port 853 on the VPN DNS address.
		t.dropped.Add(1)
		r.refuse(f, p)
		return
	}
	if t.proxy != nil && p.proto == protoUDP && !f.dns && !t.proxy.UDP() {
		r.udpRefused.Add(1)
		r.refuse(f, p)
		return
	}
	if largest == 0 {
		if refusal, ok := t.fits(p); !ok {
			r.tell(f, 1, refusal)
			return
		}
	}
	// Ad blocking runs before the DNS redirect, so local answers and RSTs
	// come from the address the app wrote to.
	if f.dns && p.proto == protoUDP {
		reply, fwd := r.ab.onDNSQuery(p, f.uid)
		if reply != nil {
			r.writeHost(reply)
			f.mayEnd(lookupsAfter)
		}
		if !fwd {
			r.dnsLocal.Add(1)
			return
		}
		// An app whose tunnel has no IPv6 gets "no IPv6 address" for AAAA
		// lookups (NOERROR, no records), so it never tries IPv6 at all.
		// Works with blocking on or off. A query already answered by the
		// blocker (reply != nil) only goes on to learn addresses.
		// With IPv6 for some addresses, the answer decides (toApp).
		if reply == nil && !t.hasIPv6() && !t.someIPv6() {
			if rep := noAAAA(p); rep != nil {
				r.aaaaNoData.Add(1)
				r.writeHost(rep)
				f.mayEnd(lookupsAfter)
				return
			}
		}
	}
	if f.ab != nil {
		fwd, reply := r.ab.onPacket(p, f)
		switch {
		case reply == nil:
		case p.proto == protoTCP:
			f.tcp.Store(tcpEnding) // the only reply is a RST
			r.writeHost(reply)
		default:
			r.tell(f, 1, reply)
		}
		if !fwd {
			r.abHeld.Add(1)
			return
		}
	}
	if f.dnsRedir {
		payload := p.b[p.l4+8:]
		if p.proto == protoUDP && !isQuery(payload) {
			f.noQuery.Store(true)
		}
		switch {
		case t.names == nil:
			p.setDst(t.dns4)
		case p.proto == protoUDP && len(payload) >= dnsHeader:
			if !t.names.lookUp(f, p.sport, payload) {
				t.dropped.Add(1)
				return
			}
			t.pushed.Add(1)
			t.stalls.asked.Add(1)
			f.st.tx.Add(int64(len(b)))
			return
		default:
			p = t.names.out(p, f)
			b = p.b
		}
	}
	src := t.addr4
	if p.v6 {
		src = t.addr6
	}
	if !src.IsValid() {
		// Family the tunnel lacks (IPv6 is refused above; this is a guard).
		r.unsupp.Add(1)
		return
	}
	if !p.v6 && binary.BigEndian.Uint16(b[6:])&dontFrag4 == 0 {
		binary.BigEndian.PutUint16(b[4:], t.nextID(p.dst)) // before setSrc, which makes the checksum
	}
	p.setSrc(src)
	if t.cfg != nil {
		clampMSS(p, t.cfg.MTU)
	}
	f.noteTCP(p, false)
	if p.proto == protoTCP && p.b[p.l4+13]&(tcpFIN|tcpRST) != 0 {
		r.ab.conns.closed(f.conn) // before the server can answer it
	}
	if !t.send(b, largest) {
		t.dropped.Add(1)
		return
	}
	t.pushed.Add(1)
	if wantsAnswer(p) {
		t.stalls.asked.Add(1)
	}
	f.st.tx.Add(int64(len(b)))
}

// uidUnknown marks an owner not looked up yet (OwnerUid itself returns -1
// for "no owner").
const uidUnknown = -2

// isSYN reports the packet that opens a TCP connection (SYN without ACK).
func isSYN(p pkt) bool {
	return p.proto == protoTCP && p.b[p.l4+13]&(tcpSYN|tcpACK) == tcpSYN
}

// ownerMayHaveChanged reports whether packet p, which matches existing flow
// f, may come from a different socket (and so maybe another app) than the
// one that opened f: a new TCP connection (SYN without ACK), UDP soon after
// the app got something that can end its socket, or UDP after a quiet spell.
// Other packets of a live connection never need a binder call.
func ownerMayHaveChanged(f *flow, p pkt, now int64) bool {
	switch p.proto {
	case protoTCP:
		return isSYN(p)
	case protoUDP:
		if f.lookups.Load() > 0 {
			f.lookups.Add(-1)
			return true
		}
		return now-f.lastSeen.Load() >= udpRecheck
	}
	return false
}

// lookupsAfter: the first packets after an answer or an error may be the old
// socket's, on their way already.
const lookupsAfter = 8

// mayEnd has the owner of the next n packets looked up. Not all for a while:
// an app that goes on sending would slow down every other one.
func (f *flow) mayEnd(n int32) {
	if f.lookups.Load() < n {
		f.lookups.Store(n)
	}
}

// fromTunnel handles one decrypted packet from tunnel t.
func (r *Router) fromTunnel(t *tunnel, b []byte) {
	defer func() { _ = recover() }()
	t.stalls.heard.Add(1)
	if b = t.joinFromTunnel(b); b == nil {
		return
	}
	p, ok := parse(b)
	if !ok {
		r.icmpFromTunnel(t, b)
		return
	}
	var host netip.Addr
	switch {
	case !p.v6 && p.dst == t.addr4:
		host = hostV4
	case p.v6 && t.addr6.IsValid() && p.dst == t.addr6:
		host = hostV6
	default:
		return // not addressed to us
	}
	// Replies to the exit-IP check (ports no app can use) go to its stack.
	if isExitProbePacket(t, p) {
		if pr := t.probe.Load(); pr != nil {
			pr.inject(b)
		} else {
			t.inNoFlow.Add(1)
		}
		return
	}
	if t.names != nil && p.sport == 53 {
		if t.names.takes(p) {
			return
		}
		r.mu.Lock()
		f := r.flows[flowKey{p.proto, p.dport, dnsV4, 53}]
		r.mu.Unlock()
		// What is too short for DNS would end the lookup of an app that waits for
		// one, so only an app that sent something else gets it.
		if f != nil && f.t == t && f.dnsRedir && slices.Contains(t.names.addrs, p.src) &&
			(p.proto == protoTCP || len(p.b) < p.l4+8+dnsHeader && f.noQuery.Load()) {
			if p, ok = t.names.in(p, f); ok {
				r.toApp(t, p, f)
			}
			return
		}
	}
	// Only accept packets that belong to a flow we sent through this
	// tunnel; anything else is unsolicited.
	remote := p.src
	if !p.v6 && p.sport == 53 && p.src == t.dns4 {
		r.mu.Lock()
		f := r.flows[flowKey{p.proto, p.dport, dnsV4, 53}]
		r.mu.Unlock()
		if f != nil && f.t == t && f.dnsRedir {
			remote = dnsV4
		}
	}
	r.mu.Lock()
	f := r.flows[flowKey{p.proto, p.dport, remote, p.sport}]
	r.mu.Unlock()
	if f == nil || f.t != t {
		t.inNoFlow.Add(1)
		return
	}
	if remote != p.src {
		p.setSrc(remote)
	}
	p.setDst(host)
	r.toApp(t, p, f)
}

// toApp delivers packet p of flow f, which has the addresses the app knows.
func (r *Router) toApp(t *tunnel, p pkt, f *flow) {
	b := p.b
	f.lastSeen.Store(time.Now().Unix())
	f.noteTCP(p, true)
	if t.cfg != nil {
		clampMSS(p, t.cfg.MTU)
	}
	if f.dns && p.proto == protoUDP {
		rep, drop := r.ab.onDNSAnswer(b, f.uid)
		if drop {
			t.inFilter.Add(1)
			return
		}
		if rep == nil && t.someIPv6() {
			rep = t.uselessAAAA(p)
		}
		if rep != nil {
			b = rep
		}
		f.mayEnd(lookupsAfter)
	} else if f.ab != nil {
		fwd, reply := r.ab.onTunnelPacket(p, f)
		if reply != nil {
			f.tcp.Store(tcpEnding)
			r.writeHost(reply)
		}
		if !fwd {
			t.inFilter.Add(1)
			return
		}
	}
	r.ab.conns.fromServer(f.conn, p)
	t.inOK.Add(1)
	f.st.rx.Add(int64(len(b)))
	r.writeHost(b)
}

func (r *Router) writeHost(b []byte) {
	r.mu.Lock()
	hostDev := r.host
	r.mu.Unlock()
	if hostDev != nil {
		// One reusable one-packet batch per call instead of a new [][]byte
		// (it escapes through the interface call: one allocation per packet
		// delivered to an app, the busiest direction while streaming).
		bp, _ := hostBatch.Get().(*[][]byte)
		(*bp)[0] = b
		_, _ = hostDev.Write(*bp, 0)
		(*bp)[0] = nil // don't keep the packet alive in the pool
		hostBatch.Put(bp)
	}
}

// hostBatch: one-element batches for writeHost, which tunnel goroutines and
// readHost call at the same time.
var hostBatch = sync.Pool{New: func() any {
	b := make([][]byte, 1)
	return &b
}}

// forgetIdle forgets the flows idle for flowIdle, and open TCP connections
// idle for open. r.mu is held. The app's next packet makes the flow again,
// after a fresh owner lookup, but what a server sends before that is lost.
func (r *Router) forgetIdle(now time.Time, open time.Duration) {
	cut, cutOpen := now.Add(-flowIdle).Unix(), now.Add(-open).Unix()
	for k, f := range r.flows {
		c := cut
		if f.tcp.Load() == tcpOpen {
			c = cutOpen
		}
		if f.lastSeen.Load() < c {
			delete(r.flows, k)
		}
	}
}

// gcFlows forgets idle flows until stop is closed.
// stop is passed in, not read from r.stop: Stop sets r.stop to nil, and a
// loop that read the nil channel would never return, so Stop's wg.Wait would
// hang (found by the race detector).
func (r *Router) gcFlows(stop <-chan struct{}) {
	defer r.wg.Done()
	tick := time.NewTicker(gcEvery)
	defer tick.Stop()
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
			now := time.Now()
			nowMs := now.UnixMilli()
			r.mu.Lock()
			r.forgetIdle(now, flowIdleOpen)
			for k, exp := range r.neg {
				if exp <= nowMs {
					delete(r.neg, k)
				}
			}
			tuns := slices.Collect(maps.Values(r.tuns))
			r.mu.Unlock()
			r.frags.expire(now)
			for _, t := range tuns {
				t.frags.expire(now)
			}
		}
	}
}

// TunnelStatus is one row of StatusJSON.
type TunnelStatus struct {
	Country         string `json:"country"`
	HandshakeAgeSec int64  `json:"handshakeAgeSec"` // -1 = none yet; a proxy's last answer
	RxBytes         int64  `json:"rxBytes"`
	TxBytes         int64  `json:"txBytes"`
	Flows           int64  `json:"flows"`
	DNSFlows        int64  `json:"dnsFlows"`
	Dropped         int64  `json:"dropped"`
	IPv6            bool   `json:"ipv6"`          // the config has an IPv6 address (else apps are told "no IPv6")
	Pushed          int64  `json:"pushed"`        // app packets handed to WireGuard
	InOK            int64  `json:"inDelivered"`   // tunnel packets delivered to apps
	InNoFlow        int64  `json:"inNoFlow"`      // tunnel packets with no matching flow
	InFilter        int64  `json:"inFiltered"`    // tunnel packets dropped by the filter
	NotResponding   bool   `json:"notResponding"` // sending with no handshake reply (tunnelwatch.go)
	Config          int    `json:"config"`        // config in use: 1 = the main one, 2… = a spare (spares.go)
	Configs         int    `json:"configs"`       // main + spares
	Kind            string `json:"kind"`          // ConfigKind of the config in use; "" for the direct exit
	// DNSNotResponding: the proxy itself answers, but not the DNS server in its link.
	DNSNotResponding bool `json:"dnsNotResponding"`
	// Times apps waited for an answer while nothing came through the tunnel
	// (stallwatch.go): how often, how often its server was silent too, and the
	// longest of those.
	Stalls         int64 `json:"stalls"`
	StallsSilent   int64 `json:"stallsServerSilent"`
	LongestStallMs int64 `json:"longestStallMs"`
}

// AppStatus is one routed app's byte counters in StatusJSON. The counters
// only grow while the router runs; the app turns two samples into a speed.
type AppStatus struct {
	UID     int   `json:"uid"`
	RxBytes int64 `json:"rxBytes"`
	TxBytes int64 `json:"txBytes"`
}

// Status is StatusJSON's shape.
type Status struct {
	Tunnels       []TunnelStatus `json:"tunnels"` // countries only
	Direct        *TunnelStatus  `json:"direct,omitempty"`
	DirectRefused int64          `json:"directRefused"`    // direct-exit flows refused: not a public address, or the connection limit
	DirectOpen    int64          `json:"directOpen"`       // direct-exit connections open now
	DirectDialed  int64          `json:"directDialed"`     // direct-exit connections opened on the normal network
	DirectFailed  int64          `json:"directDialFailed"` // direct-exit connections the normal network refused or didn't answer
	Apps          []AppStatus    `json:"apps"`
	ActiveFlows   int            `json:"activeFlows"`
	UnroutedPkts  int64          `json:"unroutedPackets"`
	UnsupportPkts int64          `json:"unsupportedPackets"`
	DoTRefused    int64          `json:"dotRefused"`
	FlowLimitPkts int64          `json:"flowLimitPackets"`
	V6Refused     int64          `json:"ipv6Refused"` // IPv6 packets refused: tunnel has no IPv6
	AAAANoData    int64          `json:"aaaaNoData"`  // AAAA lookups answered "no IPv6"
	RefusedFlows  int64          `json:"refusedFlows"`
	DNSLocal      int64          `json:"dnsLocal"`
	ABHeld        int64          `json:"filterHeld"`
	RecentLocal   []string       `json:"recentLocal"`
	UDPRefused    int64          `json:"udpRefused"` // UDP packets refused: the app's proxy doesn't carry UDP
	Reowned       int64          `json:"reowned"`    // flows re-routed because their port had passed to another app
}

// StatusJSON returns a JSON Status snapshot.
func (r *Router) StatusJSON() (out string) {
	defer func() {
		if p := recover(); p != nil {
			out = `{"error":"internal"}`
		}
	}()
	r.mu.Lock()
	s := Status{ActiveFlows: len(r.flows), UnroutedPkts: r.unrout.Load(), UnsupportPkts: r.unsupp.Load(), DoTRefused: r.dotRst.Load(), FlowLimitPkts: r.flowFull.Load(),
		V6Refused: r.v6Refused.Load(), AAAANoData: r.aaaaNoData.Load(),
		RefusedFlows: r.refusedFlows.Load(), DNSLocal: r.dnsLocal.Load(), ABHeld: r.abHeld.Load(), RecentLocal: r.ab.recentLocal(), UDPRefused: r.udpRefused.Load(), Reowned: r.reowned.Load()}
	tuns := make([]*tunnel, 0, len(r.tuns))
	for _, t := range r.tuns {
		tuns = append(tuns, t)
	}
	for uid, st := range r.apps {
		s.Apps = append(s.Apps, AppStatus{uid, st.rx.Load(), st.tx.Load()})
	}
	r.mu.Unlock()
	sort.Slice(s.Apps, func(i, j int) bool { return s.Apps[i].UID < s.Apps[j].UID })
	for _, t := range tuns {
		hs, rx, tx := t.stats()
		ts := TunnelStatus{t.country, hs, rx, tx, t.flows.Load(), t.dnsFlows.Load(), t.dropped.Load(), t.hasIPv6(),
			t.pushed.Load(), t.inOK.Load(), t.inNoFlow.Load(), t.inFilter.Load(), t.notResponding.Load(),
			t.confIdx + 1, max(len(t.confs), 1), t.kind(), t.proxy != nil && t.proxy.DNSDown(),
			t.stalls.all.Load(), t.stalls.silent.Load(), t.stalls.longestMs.Load()}
		if !t.isCountry() && t.direct != nil {
			s.Direct = &ts
			s.DirectRefused = t.direct.refused.Load()
			s.DirectOpen = t.direct.active.Load()
			s.DirectDialed = t.direct.dialed.Load()
			s.DirectFailed = t.direct.dialFailed.Load()
			continue
		}
		s.Tunnels = append(s.Tunnels, ts)
	}
	sort.Slice(s.Tunnels, func(i, j int) bool { return s.Tunnels[i].Country < s.Tunnels[j].Country })
	b, _ := json.Marshal(s)
	return string(b)
}

// peerStats is one peer's part: the seconds since its last handshake, -1 for
// none, and the bytes sent to it.
type peerStats struct{ age, sent int64 }

// deviceStats returns what dev says of the peer with the public key
// serverHex, and the bytes received from and sent to all its peers. The
// engine lists the peers in any order.
func deviceStats(dev wgengine.Device, serverHex string) (server peerStats, rx, tx int64) {
	server.age = -1
	if dev == nil {
		return
	}
	dump, err := dev.IpcGet()
	if err != nil {
		return
	}
	var sec int64
	isServer := false
	for line := range strings.SplitSeq(dump, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if k == "public_key" {
			isServer = v == serverHex
			continue
		}
		n, _ := strconv.ParseInt(v, 10, 64)
		switch k {
		case "last_handshake_time_sec":
			if isServer {
				sec = n
			}
		case "rx_bytes":
			rx += n
		case "tx_bytes":
			tx += n
			if isServer {
				server.sent = n
			}
		}
	}
	if sec > 0 {
		server.age = int64(time.Since(time.Unix(sec, 0)).Seconds())
	}
	return
}

// Rebind re-opens every tunnel's UDP socket. Call it when the TV moves to
// another network (ConnectivityManager.NetworkCallback.onAvailable), so
// WireGuard traffic moves with it. wireguard-go's
// Device.BindUpdate is what the official wireguard-android backend uses for
// the same purpose.
func (r *Router) Rebind() {
	defer func() { _ = recover() }()
	r.mu.Lock()
	tuns := make([]*tunnel, 0, len(r.tuns))
	for _, t := range r.tuns {
		if t.dev != nil { // the direct exit dials on whatever network is current
			tuns = append(tuns, t)
		}
	}
	r.mu.Unlock()
	for _, t := range tuns {
		if err := t.dev.BindUpdate(); err != nil {
			r.logf("[%s] rebind failed: %v", t.country, err)
		}
	}
	r.logf("network changed: %d tunnel(s) rebound", len(tuns))
}

// ReconnectProxies ends every connection through a proxy, so that apps connect
// again at once. Call it when the TV moves to another network: connections
// made on the old one would only time out. The TV's own VPN coming or going is
// no such move.
func (r *Router) ReconnectProxies() {
	defer func() { _ = recover() }()
	r.mu.Lock()
	var proxies []*proxyclient.Client
	for _, t := range r.tuns {
		if t.proxy != nil {
			proxies = append(proxies, t.proxy)
		}
	}
	r.mu.Unlock()
	for _, p := range proxies {
		p.Reset()
	}
	if len(proxies) > 0 {
		r.logf("network changed: connections through %d proxy(s) closed", len(proxies))
	}
}

// ValidateConfig checks that text is a usable wg-quick config or proxy link
// without touching the network. Errors never contain key material or anything
// from a link.
func ValidateConfig(text string) (err error) {
	defer recoverTo(&err)
	_, err = parseConfig(text, false)
	return err
}

// ValidateStoredConfig is ValidateConfig for a config from a backup: like a
// config already on the TV, it may have AmneziaWG settings that an import
// would refuse. They are ignored when it runs.
func ValidateStoredConfig(text string) (err error) {
	defer recoverTo(&err)
	_, err = parseConfig(text, true)
	return err
}

// ConfigServer is the server a config connects to, as written in it
// ("host:port"; the first one of a config with several). It holds no key
// material or passwords, and errors don't either.
func ConfigServer(text string) (server string, err error) {
	defer recoverTo(&err)
	c, err := parseConfig(text, true)
	if err != nil {
		return "", err
	}
	if c.link != nil {
		return c.link.Server(), nil
	}
	return c.wg.Peers[0].Endpoint, nil
}

// ConfigHasPSK reports whether every peer in the config carries a non-zero
// preshared key; a proxy has none. Errors never contain key material.
func ConfigHasPSK(text string) (ok bool, err error) {
	defer recoverTo(&err)
	c, err := parseConfig(text, true)
	if err != nil {
		return false, err
	}
	return c.wg != nil && c.wg.AllPeersHavePSK(), nil
}
