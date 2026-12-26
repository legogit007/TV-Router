package tvroute

// DNS of a WireGuard country whose config has several DNS servers, or one
// with an IPv6 address.
//
// Apps see one server, the VPN's, with an IPv4 address. A config with a single
// IPv4 server needs only the address changed on the way (router.go). For any
// other, lookups over UDP are read, asked at one server after another through
// the tunnel (directdns.go decides when) and answered from the VPN's address.
// Connections over TCP are sent on packet by packet: the first packet of one,
// repeated by the app's system when nothing comes back, goes to the next
// server.
//
// All of it goes through the app's own country. The home network's DNS is
// never asked.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
)

const (
	tunnelLookups  = 256 // at once; an app repeats what isn't answered
	tunnelDNSWait  = 10 * time.Second
	dnsHeader      = 12
	trafficClassV6 = 4 // bits that the class is shifted by in the first two bytes
)

type tunnelDNS struct {
	*dnsServers
	r   *Router
	t   *tunnel
	ctx context.Context // ends with close
	end context.CancelFunc

	mu      sync.Mutex
	wg      sync.WaitGroup           // added to under mu, while ctx is alive
	asked   map[dnsPort][]*dnsWaiter // questions sent to servers
	lookups map[dnsLookup]*appLookup // those of apps
	checks  uint16                   // counts the ports of checks
}

type dnsPort struct{ port, id uint16 }

type dnsLookup struct {
	port, id uint16
	question string
}

type appLookup struct {
	f     *flow
	began time.Time
	ctx   context.Context
	end   context.CancelFunc
}

type dnsWaiter struct {
	server   int
	q        []byte
	question string
	answer   chan []byte // room for one; nil if the server can't be reached
}

// setDNS has t's apps use these servers, in this order. t isn't in use yet.
func (r *Router) setDNS(t *tunnel, servers []netip.Addr) {
	t.dns4, t.names = netip.Addr{}, nil
	switch {
	case len(servers) == 0:
	case len(servers) == 1 && servers[0].Is4():
		t.dns4 = servers[0]
	default:
		ctx, end := context.WithCancel(context.Background())
		t.names = &tunnelDNS{
			dnsServers: newDNSServers(servers), r: r, t: t, ctx: ctx, end: end,
			asked: map[dnsPort][]*dnsWaiter{}, lookups: map[dnsLookup]*appLookup{},
		}
	}
}

func (t *tunnel) hasDNS() bool { return t.dns4.IsValid() || t.names != nil }

// dnsList is for the log.
func (t *tunnel) dnsList() string {
	switch {
	case t.names != nil:
		s := make([]string, len(t.names.addrs))
		for i, a := range t.names.addrs {
			s[i] = a.String()
		}
		return strings.Join(s, ", ")
	case t.dns4.IsValid():
		return t.dns4.String()
	}
	return "none"
}

// closeDNS ends the lookups in progress.
func (t *tunnel) closeDNS() {
	if d := t.names; d != nil {
		d.mu.Lock()
		d.end()
		d.mu.Unlock()
		d.wg.Wait()
	}
}

// start runs f in the background, unless the tunnel is closed.
func (d *tunnelDNS) start(f func()) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctx.Err() != nil {
		return false
	}
	d.wg.Go(func() {
		defer func() { // as for any packet from a tunnel (fromTunnel)
			if e := recover(); e != nil {
				d.r.pktPanics.Add(1)
				d.r.logf("[%s] internal error in a DNS lookup: %v", d.t.country, e)
			}
		}()
		f()
	})
	return true
}

// lookUp finds the answer to the question q that flow f sent. If the app is
// repeating itself, the servers asked so far are asked again, and the search
// goes on.
func (d *tunnelDNS) lookUp(f *flow, port uint16, q []byte) bool {
	key := dnsLookup{port, binary.BigEndian.Uint16(q), questionOf(q)}
	d.mu.Lock()
	if old := d.lookups[key]; old != nil {
		if old.f == f && old.ctx.Err() == nil {
			var again []dnsWaiter
			for _, w := range d.asked[dnsPort{port, key.id}] {
				if w.question == key.question {
					again = append(again, *w)
				}
			}
			d.mu.Unlock()
			for _, w := range again {
				d.send(w.server, port, w.q)
			}
			return true
		}
		old.end() // another app's by now
	} else if len(d.lookups) >= tunnelLookups {
		d.endOne()
	}
	ctx, cancel := context.WithTimeout(d.ctx, tunnelDNSWait)
	own := &appLookup{f: f, began: time.Now(), ctx: ctx, end: cancel}
	d.lookups[key] = own
	d.mu.Unlock()
	settled := func() { // before the app hears of it: it may ask the same again at once
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.lookups[key] == own {
			delete(d.lookups, key)
		}
	}
	done := func() {
		cancel()
		settled()
	}
	q, began := slices.Clone(q), time.Now()
	ok := d.start(func() {
		defer done()
		err := dnsTry[[]byte]{
			ask:    func(ctx context.Context, i int) ([]byte, error) { return d.ask(ctx, i, port, q) },
			worth:  worthOf,
			give:   func(a []byte) { settled(); d.give(ctx, f, port, a) },
			drop:   func([]byte) {},
			silent: func(first, other int) { d.suspect(first, other, q, began) },
		}.run(ctx, d.dnsServers)
		settled()
		if errors.Is(err, errNoServer) && d.current(ctx, f, port) {
			if p, ok := parse(buildUDP(hostV4, dnsV4, port, 53, q)); ok {
				d.r.tell(f, lookupsAfter, portClosed(p))
			}
		} // otherwise no answer: the app asks again
	})
	if !ok {
		done()
	}
	return ok
}

// endOne ends the oldest lookup of the app that has the most, so that no app
// can keep the others from asking. Caller holds d.mu.
func (d *tunnelDNS) endOne() {
	count, most := map[int]int{}, 0
	for _, l := range d.lookups {
		count[l.f.uid]++
		most = max(most, count[l.f.uid])
	}
	var oldest dnsLookup
	var found *appLookup
	for k, l := range d.lookups {
		if count[l.f.uid] == most && (found == nil || l.began.Before(found.began)) {
			oldest, found = k, l
		}
	}
	if found != nil {
		found.end()
		delete(d.lookups, oldest)
	}
}

// questionOf tells the questions of one app apart, if they have the same port
// and ID.
func questionOf(q []byte) string {
	if p, ok := filter.ParseQuery(q); ok {
		return fmt.Sprint(p.Raw, " ", p.Type, " ", p.Class)
	}
	return string(q)
}

// give hands an answer to the app, unless it has asked anew meanwhile.
func (d *tunnelDNS) give(ctx context.Context, f *flow, port uint16, a []byte) {
	if !d.current(ctx, f, port) {
		return
	}
	if p, ok := parse(buildUDP(dnsV4, hostV4, 53, port, a)); ok {
		d.r.toApp(d.t, p, f)
	}
}

// current: the app still waits, and the port isn't another app's by now.
func (d *tunnelDNS) current(ctx context.Context, f *flow, port uint16) bool {
	d.r.mu.Lock()
	defer d.r.mu.Unlock()
	return ctx.Err() == nil && d.r.flows[flowKey{protoUDP, port, dnsV4, 53}] == f
}

// ask sends q to server i from port and waits for the answer until ctx ends.
func (d *tunnelDNS) ask(ctx context.Context, i int, port uint16, q []byte) ([]byte, error) {
	key := dnsPort{port, binary.BigEndian.Uint16(q)}
	w := &dnsWaiter{i, q, questionOf(q), make(chan []byte, 1)}
	d.mu.Lock()
	d.asked[key] = append(d.asked[key], w)
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.forget(key, func(o *dnsWaiter) bool { return o == w })
	}()
	if !d.send(i, port, q) {
		return nil, errors.New("the tunnel is full")
	}
	select {
	case a := <-w.answer:
		if a == nil {
			return nil, errNoServer
		}
		d.answered(i, q, a)
		return a, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// forget takes the questions that match out of d.asked. Caller holds d.mu.
func (d *tunnelDNS) forget(key dnsPort, match func(*dnsWaiter) bool) (gone []*dnsWaiter) {
	var left []*dnsWaiter
	for _, w := range d.asked[key] {
		if match(w) {
			gone = append(gone, w)
		} else {
			left = append(left, w)
		}
	}
	if d.asked[key] = left; left == nil {
		delete(d.asked, key)
	}
	return gone
}

func (d *tunnelDNS) send(i int, port uint16, q []byte) bool {
	b := buildUDP(d.source(i), d.addrs[i], port, 53, q)
	if b[0]>>4 == 4 {
		binary.BigEndian.PutUint16(b[4:], d.t.nextID(d.addrs[i]))
		ipv4HeaderChecksum(b[:ipv4Head])
	}
	return d.t.send(b, 0)
}

var errNoServer = errors.New("the server isn't there")

func (d *tunnelDNS) source(i int) netip.Addr {
	if d.addrs[i].Is4() {
		return d.t.addr4
	}
	return d.t.addr6
}

// takes hands p to the lookup it answers, if there is one.
func (d *tunnelDNS) takes(p pkt) bool {
	a := p.b[p.l4+8:]
	if p.proto != protoUDP || len(a) < dnsHeader {
		return false
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	found := false
	for _, w := range d.forget(dnsPort{p.dport, binary.BigEndian.Uint16(a)}, func(w *dnsWaiter) bool {
		first := !found && d.addrs[w.server] == p.src && sameQuestion(w.q, a)
		found = found || first
		return first
	}) {
		w.answer <- slices.Clone(a)
	}
	return found
}

// unreachable ends the questions that an ICMP error is about. datagram is what
// it quotes of the packet, from the UDP header on.
func (d *tunnelDNS) unreachable(server netip.Addr, datagram []byte) {
	port := binary.BigEndian.Uint16(datagram)
	d.mu.Lock()
	defer d.mu.Unlock()
	for k := range d.asked {
		if k.port != port || len(datagram) >= 10 && k.id != binary.BigEndian.Uint16(datagram[8:]) {
			continue // many errors quote no more than the ports
		}
		for _, w := range d.forget(k, func(w *dnsWaiter) bool { return d.addrs[w.server] == server }) {
			w.answer <- nil
		}
	}
}

// sameQuestion: some errors come back without the question.
func sameQuestion(q, a []byte) bool {
	asked, ok := filter.ParseQuery(q)
	if !ok {
		return true
	}
	r, ok := filter.ParseResponse(a)
	return !ok || r.Q.Raw == asked.Raw && r.Q.Type == asked.Type
}

// suspect: other works, and first has said nothing since began.
func (d *tunnelDNS) suspect(first, other int, q []byte, began time.Time) {
	d.check(d.ctx, first, other, q, began, d.start, func(q []byte, tries int) bool {
		q = slices.Clone(q)
		for range tries {
			d.mu.Lock()
			d.checks++
			port := exitPortFirst + d.checks%(exitPortLast-exitPortFirst+1) // no app has these
			d.mu.Unlock()
			binary.BigEndian.PutUint16(q, uint16(rand.Uint32())) // #nosec G404 G115 -- judges only whether the server is there
			ctx, cancel := context.WithTimeout(d.ctx, dnsNextAfter)
			_, err := d.ask(ctx, first, port, q)
			<-orAtOnce(ctx, err == nil)
			cancel()
			if err == nil || d.heardSince(first, began) {
				return true
			}
		}
		return false
	})
}

// orAtOnce is closed now, or when ctx ends.
func orAtOnce(ctx context.Context, now bool) <-chan struct{} {
	if !now {
		return ctx.Done()
	}
	c := make(chan struct{})
	close(c)
	return c
}

// out is packet p of an app, addressed to the VPN's DNS server, on its way to
// one of the tunnel's.
func (d *tunnelDNS) out(p pkt, f *flow) pkt {
	i := d.first()
	if p.proto == protoTCP {
		if tries := f.dnsTries.Load(); isSYN(p) && f.tcp.Load() == tcpNew {
			if tries == 0 {
				f.dnsFirst.Store(int32(i)) // #nosec G115 -- a config's few servers
			}
			f.dnsTries.Store(tries + 1)
		}
		i = d.serverOf(f)
	}
	return translate(p, d.source(i), d.addrs[i])
}

// serverOf is the server that TCP connection f is with, or trying.
func (d *tunnelDNS) serverOf(f *flow) int {
	return int(f.dnsFirst.Load()+max(f.dnsTries.Load(), 1)-1) % len(d.addrs)
}

// another: TCP connection f isn't open yet, and there is a server it hasn't tried.
func (d *tunnelDNS) another(f *flow) bool {
	tries := int(f.dnsTries.Load()) // 0 if it began before this tunnel did
	return f.tcp.Load() == tcpNew && tries > 0 && tries < len(d.addrs)
}

// in is packet p, which a DNS server sent to flow f, as the app must see it.
// Not ok if it is from a server that was given up, or if the app is better
// off trying the next one.
func (d *tunnelDNS) in(p pkt, f *flow) (pkt, bool) {
	i := slices.Index(d.addrs, p.src)
	if p.proto == protoTCP {
		tries := int(f.dnsTries.Load())
		if i != d.serverOf(f) {
			return p, false
		}
		if f.tcp.Load() == tcpNew {
			if p.b[p.l4+13]&tcpRST != 0 && d.another(f) {
				return p, false // the app's system repeats its first packet
			}
			if first := int(f.dnsFirst.Load()); i != first {
				d.suspect(first, i, nil, time.Now().Add(-time.Duration(tries)*dnsNextAfter))
			}
		}
	}
	clampMSS(p, d.t.cfg.MTU)
	return translate(p, dnsV4, hostV4), true
}

// translate gives p other addresses, which may be of the other IP version.
func translate(p pkt, src, dst netip.Addr) pkt {
	l4 := p.b[p.l4:]
	class, hops := p.b[1], p.b[8]
	if p.v6 {
		class, hops = byte(binary.BigEndian.Uint16(p.b)>>trafficClassV6), p.b[7]
	}
	var b []byte
	if dst.Is4() {
		b = make([]byte, ipv4Head, ipv4Head+len(l4))
		b[0], b[1], b[8], b[9] = 4<<4|5, class, hops, p.proto
		binary.BigEndian.PutUint16(b[2:], uint16(ipv4Head+len(l4))) // #nosec G115 -- an IP packet's
		binary.BigEndian.PutUint16(b[6:], dontFrag4)
		copy(b[12:], src.AsSlice())
		copy(b[16:], dst.AsSlice())
		ipv4HeaderChecksum(b)
	} else {
		b = make([]byte, ipv6Head, ipv6Head+len(l4))
		binary.BigEndian.PutUint16(b, 6<<12|uint16(class)<<trafficClassV6)
		binary.BigEndian.PutUint16(b[4:], uint16(len(l4))) // #nosec G115 -- an IP packet's
		b[6], b[7] = p.proto, hops
		copy(b[8:], src.AsSlice())
		copy(b[24:], dst.AsSlice())
	}
	n := pkt{b: append(b, l4...), v6: dst.Is6(), proto: p.proto, src: src, dst: dst, sport: p.sport, dport: p.dport, l4: len(b)}
	cs := n.b[n.l4ChecksumOffset():]
	was, is := slices.Concat(p.src.AsSlice(), p.dst.AsSlice()), slices.Concat(src.AsSlice(), dst.AsSlice())
	sum := csumMove(binary.BigEndian.Uint16(cs), was, is)
	if p.proto == protoUDP {
		if binary.BigEndian.Uint16(cs) == 0 { // none, which IPv6 doesn't allow
			clear(cs[:2])
			u := buildUDP(src, dst, p.sport, p.dport, l4[8:])
			sum = binary.BigEndian.Uint16(u[len(u)-len(l4)+6:])
		} else if sum == 0 {
			sum = 0xffff
		}
	}
	binary.BigEndian.PutUint16(cs, sum)
	return n
}
