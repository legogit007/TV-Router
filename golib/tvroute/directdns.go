package tvroute

// DNS through the direct exit when the normal network has several DNS servers.
//
// Android asks the next server when one doesn't answer. Apps on the direct
// exit see a single server, the VPN's, so the exit has to do that for them: a
// home DNS server that is off would otherwise leave them without names while
// every other app on the TV works.
//
// The network's order counts, because the first server may be the only one
// that knows the names at home. Another is asked only after dnsNextAfter
// without an answer, or when the first says it failed. If the first turns out
// to be off (checkDNS), the one that answers is asked first for dnsKeepOther,
// so not every lookup waits.

import (
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/stack"

	"github.com/legogit007/tv-router/golib/internal/dnsmatch"
)

const (
	dnsNextAfter = time.Second
	dnsGiveUp    = 4 * time.Second // Android's resolver asks again after 5
	dnsKeepOther = 5 * time.Minute
	dnsAtOnce    = 16 // lookups in progress per app socket; more wait their turn
	dnsChecks    = 3  // times a silent server is asked the same, dnsNextAfter apart, before it counts as off
)

// dnsServers are the normal network's DNS servers: none until it has some, and
// then no lookup gets this far (directNet.dest).
type dnsServers struct {
	addrs    []netip.Addr
	heard    []dnsHeard // of each server
	other    atomic.Pointer[dnsOther]
	checking atomic.Bool // checkDNS runs
}

// dnsHeard is what a server has answered.
type dnsHeard struct {
	last  atomic.Pointer[time.Time] // when it last answered anything, errors included
	known atomic.Pointer[[]byte]    // the last question it had an answer to
}

// dnsOther is a server that answered when the one before it was off.
type dnsOther struct {
	i     int
	since time.Time
}

func newDNSServers(addrs []netip.Addr) *dnsServers {
	return &dnsServers{addrs: addrs, heard: make([]dnsHeard, len(addrs))}
}

// first is the index of the server to ask first.
func (s *dnsServers) first() int {
	if o := s.other.Load(); o != nil && time.Since(o.since) < dnsKeepOther {
		return o.i
	}
	return 0
}

// answered notes that server i answered q with a.
func (s *dnsServers) answered(i int, q, a []byte) {
	now := time.Now()
	s.heard[i].last.Store(&now)
	if worthOf(a) != dnsFailed {
		s.heard[i].known.Store(&q)
	}
}

func (s *dnsServers) heardSince(i int, t time.Time) bool {
	last := s.heard[i].last.Load()
	return last != nil && last.After(t)
}

func isVPNDNS(id stack.TransportEndpointID) bool {
	a, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	return a == directDNS4 && id.LocalPort == 53
}

// dnsWorth is how much an answer settles.
type dnsWorth int

const (
	dnsSettles dnsWorth = iota
	dnsNoName           // no such name, though an earlier server may know it: one at home, say
	dnsFailed           // the server couldn't or wouldn't look
)

func worthOf(answer []byte) dnsWorth {
	if len(answer) < 12 || answer[2]&0x80 == 0 { // not a DNS response: the app's to judge
		return dnsSettles
	}
	switch answer[3] & 0xf {
	case 2, 4, 5: // SERVFAIL, NOTIMP, REFUSED
		return dnsFailed
	case 3: // NXDOMAIN
		return dnsNoName
	}
	return dnsSettles
}

// isQuery tells DNS queries from whatever else an app sends to a DNS server.
func isQuery(m []byte) bool { return len(m) >= dnsHeader && m[2]&0x80 == 0 }

// answers reports whether a, from the server that an app's packet q went to, is
// the answer to it. Something other than a query has nothing to match an answer
// with: there it is whatever comes back.
func answers(q, a []byte) bool {
	if !isQuery(q) {
		return len(a) > 0
	}
	return dnsmatch.IsAnswer(q, a)
}

// readAnswer reads from c until the answer to q comes, or until c's deadline.
func readAnswer(c net.Conn, q, buf []byte) ([]byte, error) {
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		if answers(q, buf[:n]) {
			return buf[:n], nil
		}
	}
}

// dnsTry is one lookup, or one connection, tried at several servers.
type dnsTry[T any] struct {
	ask    func(ctx context.Context, server int) (T, error)
	worth  func(T) dnsWorth
	give   func(T)                // called at most once, with the answer
	drop   func(T)                // called with every other one
	silent func(first, other int) // other works, and first hasn't answered yet
}

type dnsResult[T any] struct {
	pos int // in the order they are asked
	v   T
	err error
}

// run asks one server after another, starting the next when dnsNextAfter has
// passed or the last has failed. An answer that settles nothing waits for the
// servers asked before it, dnsGiveUp at most; a failure also waits for the
// others, dnsNextAfter each. Returns once an answer was given, or why there
// was none.
func (y dnsTry[T]) run(ctx context.Context, s *dnsServers) error {
	ctx, cancel := context.WithCancel(ctx)
	n, first := len(s.addrs), s.first()
	results := make(chan dnsResult[T], n)
	started, ended := 0, 0
	done := make([]bool, n)
	tick := time.NewTicker(dnsNextAfter)
	defer tick.Stop()
	next := func() {
		if started == n {
			return
		}
		pos := started
		started++
		tick.Reset(dnsNextAfter)
		go func() {
			r := dnsResult[T]{pos: pos}
			defer func() {
				if e := recover(); e != nil {
					r.err = fmt.Errorf("internal error: %v", e)
				}
				results <- r // run waits for it
			}()
			r.v, r.err = y.ask(ctx, (first+pos)%n)
		}()
	}
	var held *dnsResult[T] // the best answer so far that settles nothing
	defer func() {
		cancel()
		if held != nil {
			y.drop(held.v)
		}
		for ; ended < started; ended++ {
			if r := <-results; r.err == nil {
				y.drop(r.v)
			}
		}
	}()
	earlierPending := func(pos int) bool {
		for i := range pos {
			if !done[i] {
				return true
			}
		}
		return false
	}

	heardFirst := false // the first server answered, whatever it said
	allHadTime := false // dnsNextAfter has passed since the last one was asked
	overdue := false    // dnsGiveUp has passed
	var failure error   // the last one
	giveUp := time.NewTimer(dnsGiveUp)
	defer giveUp.Stop()
	next()
	for {
		select {
		case r := <-results:
			ended++
			done[r.pos] = true
			if r.err != nil {
				failure = r.err
				next()
				break
			}
			worth := y.worth(r.v)
			if r.pos == 0 {
				heardFirst = true
			} else if !heardFirst && worth != dnsFailed {
				y.silent(first, (first+r.pos)%n)
			}
			if worth == dnsSettles {
				y.give(r.v)
				return nil
			}
			if held == nil {
				held = &r
			} else {
				if worth < y.worth(held.v) {
					r, *held = *held, r
				}
				y.drop(r.v)
			}
			if y.worth(held.v) == dnsFailed {
				next()
			}
		case <-tick.C:
			allHadTime = started == n
			next()
		case <-giveUp.C:
			overdue = true
		}
		all := ended == started && started == n
		if held != nil && (all || overdue ||
			!earlierPending(held.pos) && (allHadTime || y.worth(held.v) == dnsNoName)) {
			y.give(held.v)
			held = nil
			return nil
		}
		if all {
			return failure
		}
	}
}

// checkDNS finds out whether the server asked first is off, now that other
// answered a lookup begun at since and it hasn't. That alone doesn't show it:
// a packet can get lost, and a name whose own servers are broken keeps a good
// server busy for seconds. So it is asked again, for a name it has answered
// before if there is one, and any answer to any lookup clears it. Without
// one, other is asked first. q is what the lookup asked, nil if unknown.
func (d *directNet) checkDNS(s *dnsServers, first, other int, q []byte, since time.Time) {
	s.check(d.ctx, first, other, q, since, func(f func()) bool {
		if !d.reserve() {
			return false
		}
		go func() {
			defer d.release()
			f()
		}()
		return true
	}, func(q []byte, tries int) bool { return d.dnsAnswers(s, first, q, tries, since) })
}

// check is checkDNS for any way to the servers: start runs a function in the
// background, or reports that it can't, and answers asks the first server q
// up to tries times.
func (s *dnsServers) check(ctx context.Context, first, other int, q []byte, since time.Time,
	start func(func()) bool, answers func(q []byte, tries int) bool,
) {
	tries := dnsChecks - 1 // the lookup itself was one
	if known := s.heard[first].known.Load(); known != nil {
		q, tries = *known, dnsChecks
	}
	if q == nil || !s.checking.CompareAndSwap(false, true) {
		return
	}
	if !start(func() {
		defer s.checking.Store(false)
		if s.first() != first || s.heardSince(first, since) || answers(q, tries) || ctx.Err() != nil {
			return
		}
		s.other.Store(&dnsOther{other, time.Now()})
	}) {
		s.checking.Store(false)
	}
}

// dnsAnswers reports whether server i answers q, or has answered anything since.
func (d *directNet) dnsAnswers(s *dnsServers, i int, q []byte, tries int, since time.Time) bool {
	c, err := d.opts.dial(d.ctx, "udp", netip.AddrPortFrom(s.addrs[i], d.opts.dnsPort).String())
	if err != nil {
		return s.heardSince(i, since)
	}
	defer func() { _ = c.Close() }()
	d.dialed.Add(1)
	defer context.AfterFunc(d.ctx, func() { _ = c.Close() })()
	buf, _ := udpBufs.Get().(*[directUDPBuf]byte)
	defer udpBufs.Put(buf)
	check := q
	if isQuery(q) {
		// The app's ID is known to whoever saw its lookup. All tries have the
		// same one, so that a late answer still counts.
		check = slices.Clone(q)
		_, _ = rand.Read(check[:2]) // never fails
	}
	for range tries {
		next := time.Now().Add(dnsNextAfter)
		_, _ = c.Write(check) // fails when the last one was refused; the next may not be
		_ = c.SetReadDeadline(next)
		if a, err := readAnswer(c, check, buf[:]); err == nil {
			s.answered(i, q, a)
			return true
		}
		select {
		case <-time.After(time.Until(next)):
		case <-d.ctx.Done():
			return false
		}
		if s.heardSince(i, since) {
			return true
		}
	}
	return false
}

// dialDNS connects to one of the servers over TCP.
func (d *directNet) dialDNS(s *dnsServers) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(d.ctx, directDialWait)
	defer cancel()
	began := time.Now()
	var conn net.Conn
	err := dnsTry[net.Conn]{
		ask: func(ctx context.Context, i int) (net.Conn, error) {
			return d.opts.dial(ctx, "tcp", netip.AddrPortFrom(s.addrs[i], d.opts.dnsPort).String())
		},
		worth:  func(net.Conn) dnsWorth { return dnsSettles },
		give:   func(c net.Conn) { conn = c },
		drop:   func(c net.Conn) { _ = c.Close() },
		silent: func(first, other int) { d.checkDNS(s, first, other, nil, began) },
	}.run(ctx, s)
	return conn, err
}

// relayDNS answers the lookups an app sends from one UDP socket, until it has
// sent none for idle.
func (d *directNet) relayDNS(in net.Conn, s *dnsServers, idle time.Duration) {
	if !d.track(in) {
		return
	}
	var lookups sync.WaitGroup
	defer lookups.Wait()
	defer d.untrack(in)
	slots := make(chan struct{}, dnsAtOnce)
	buf, _ := udpBufs.Get().(*[directUDPBuf]byte)
	defer udpBufs.Put(buf)
	for {
		_ = in.SetReadDeadline(time.Now().Add(idle))
		n, err := in.Read(buf[:])
		if err != nil {
			return
		}
		q := append([]byte(nil), buf[:n]...)
		select {
		case slots <- struct{}{}:
		case <-d.ctx.Done():
			return
		}
		if !d.reserve() {
			<-slots
			continue
		}
		lookups.Add(1)
		go func() {
			defer lookups.Done()
			defer d.release()
			defer func() { <-slots }()
			ctx, cancel := context.WithTimeout(d.ctx, idle)
			defer cancel()
			began := time.Now()
			_ = dnsTry[[]byte]{
				ask:    func(ctx context.Context, i int) ([]byte, error) { return d.askDNS(ctx, s, i, q) },
				worth:  worthOf,
				give:   func(a []byte) { _, _ = in.Write(a) }, // fails only once the app is gone
				drop:   func([]byte) {},
				silent: func(first, other int) { d.checkDNS(s, first, other, q, began) },
			}.run(ctx, s) // no answer: the app asks again, as it would have without this
		}()
	}
}

// askDNS sends q to server i and waits for its answer until ctx ends.
func (d *directNet) askDNS(ctx context.Context, s *dnsServers, i int, q []byte) ([]byte, error) {
	dst := netip.AddrPortFrom(s.addrs[i], d.opts.dnsPort)
	c, err := d.opts.dial(ctx, "udp", dst.String())
	if err != nil {
		d.dialError("udp", dst, err)
		return nil, err
	}
	d.dialed.Add(1)
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(ctx, func() { _ = c.SetDeadline(time.Unix(1, 0)) })()
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf, _ := udpBufs.Get().(*[directUDPBuf]byte)
	defer udpBufs.Put(buf)
	a, err := readAnswer(c, q, buf[:])
	if err != nil {
		return nil, err
	}
	s.answered(i, q, a)
	return append([]byte(nil), a...), nil
}
