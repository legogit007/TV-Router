// Package proxyclient sends connections through one Shadowsocks, SOCKS5 or
// Hysteria 2 server.
//
// It opens sockets to that server only. A destination it can't reach through
// the server is an error, never a connection of its own. Its errors and log
// lines name neither the server nor anything from its link.
package proxyclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-shadowsocks2/cipher"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/legogit007/tv-router/golib/internal/dnsmatch"
	"github.com/legogit007/tv-router/golib/internal/proxylink"
)

// DialHost opens every socket of this package, on the TV's own network.
// A variable so tests can watch where it goes.
var DialHost = (&net.Dialer{}).DialContext

// Online reports whether the TV has a network at all. It sends nothing:
// connecting a UDP socket only looks up a route. It is apart from DialHost
// because no traffic goes through it. A variable so tests can be offline.
var Online = func() bool {
	for _, a := range []string{"1.1.1.1:53", "[2606:4700:4700::1111]:53"} {
		if c, err := net.Dial("udp", a); err == nil {
			_ = c.Close()
			return true
		}
	}
	return false
}

// clock is the time. A variable so tests can change the TV's clock.
var clock = time.Now

// Times are the client's waits. A variable so tests can run quickly.
var Times = struct {
	SilentAfter time.Duration // sent with no answer: ask the proxy something
	CheckEvery  time.Duration // between such checks
	CheckFor    time.Duration // checks stop this long after apps last sent
	CheckWait   time.Duration // one check
	UDPTry      time.Duration // one of the UDP check's queries
	UDPEvery    time.Duration // the UDP check's answer is good for this long
	DNSWait     time.Duration // one query over TCP
	DNSReused   time.Duration // the same, on a connection that may be dead
	DNSIdle     time.Duration // how long an idle DNS connection is kept
	DNSDown     time.Duration // lookups without an answer, from a proxy that is there: blame the link's DNS server
	// Hysteria 2 only.
	Connect      time.Duration // connecting and signing in
	ConnectAgain time.Duration // a failed connect stands for the next ones this long, so many apps don't hammer the server
	HalfClosed   time.Duration // without data, after the app's side ended
}{
	SilentAfter: 3 * time.Second,
	CheckEvery:  5 * time.Second,
	CheckFor:    30 * time.Second,
	CheckWait:   5 * time.Second,
	UDPTry:      2 * time.Second,
	UDPEvery:    5 * time.Minute,
	DNSWait:     10 * time.Second,
	DNSReused:   2 * time.Second,
	DNSIdle:     10 * time.Second,
	DNSDown:     20 * time.Second,

	Connect:      10 * time.Second,
	ConnectAgain: time.Second,
	HalfClosed:   60 * time.Second,
}

const (
	udpTries    = 3
	udpAgain    = 30 * time.Second // after a UDP check that a silent proxy failed
	maxDatagram = 65535
	// synBytes is what a dial that failed counts as sent: its first packet, or
	// the wish to send one.
	synBytes = 40
)

// checkServer answers the client's own checks, through the proxy, unless the
// link names a DNS server.
var checkServer = netip.MustParseAddrPort("1.1.1.1:53")

// What is known about the proxy and UDP.
const (
	udpUnknown = iota
	udpYes
	udpNo
)

var (
	errClosed = errors.New("the proxy connection is closed")
	errReset  = errors.New("the network or the proxy's address changed")
	errDest   = errors.New("bad destination")
	ErrNoAddr = errors.New("the proxy's address isn't known yet")
)

// epoch is the time between two resets. Its context ends dials in progress.
type epoch struct {
	ctx    context.Context
	cancel context.CancelFunc
	server netip.AddrPort
	dial   *hysteria2Dial // the latest, or nil; under Client.mu
}

// Client is one proxy server and the connections through it.
type Client struct {
	link   *proxylink.Link
	dns    netip.AddrPort // answers the checks: the link's DNS server or checkServer
	method cipher.Method  // nil except for Shadowsocks
	logf   func(string, ...any)
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu      sync.Mutex
	closed  bool
	ep      *epoch
	conns   map[*sock]struct{}
	idle    []*idleConn // for DNS (dnstcp.go)
	lookups lookups     // linkdns.go

	start      time.Time // what now counts from
	rx, tx     atomic.Int64
	lastAnswer atomic.Int64 // when, by now; 0 for never
	lastHeard  atomic.Int64 // when the proxy last showed it is there, relaying or not, by now
	lastSent   atomic.Int64 // the same as lastAnswer, without the client's own checks
	waiting    atomic.Int64 // when the first bytes with no answer yet were sent; 0 for none
	sentNow    chan struct{}
	authFailed atomic.Bool
	connectErr atomic.Pointer[connectError] // why Hysteria 2 last failed to connect; nil once it did

	udp        atomic.Int32
	udpChecked atomic.Int64 // by now; 0 for never
	udpAsk     chan struct{}
	dnsSlots   chan struct{}
}

// New makes a client for the proxy l at server, and starts finding out
// whether it carries UDP. While server has no address, every connection fails
// at once; SetServer gives it one.
func New(l *proxylink.Link, server netip.AddrPort, logf func(string, ...any)) (*Client, error) {
	c := &Client{
		link: l, dns: checkServer, logf: logf, start: clock(), conns: map[*sock]struct{}{},
		sentNow: make(chan struct{}, 1), udpAsk: make(chan struct{}, 1), dnsSlots: make(chan struct{}, maxDNS),
	}
	if l.DNS.IsValid() {
		c.dns = netip.AddrPortFrom(l.DNS, 53)
	}
	if l.Kind == proxylink.Shadowsocks {
		m, err := newMethod(l)
		if err != nil {
			return nil, err
		}
		c.method = m
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	c.newEpoch(server)
	c.askUDP()
	c.spawn(c.watchSilence)
	c.spawn(c.watchUDP)
	return c, nil
}

func (c *Client) newEpoch(server netip.AddrPort) {
	ctx, cancel := context.WithCancel(c.ctx)
	c.ep = &epoch{ctx: ctx, cancel: cancel, server: server}
}

// spawn runs f in a goroutine that Close waits for; false once closed.
func (c *Client) spawn(f func()) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer func() { _ = recover() }() // f closes what it opened
		f()
	}()
	return true
}

// now is the time in nanoseconds since the client started, never 0. The TV's
// clock can be corrected at any moment and must not make an answer look newer.
func (c *Client) now() int64 { return int64(clock().Sub(c.start)) + 1 }

// since is the time since at, a value of now.
func (c *Client) since(at int64) time.Duration { return time.Duration(c.now() - at) }

// Server is the address in use.
func (c *Client) Server() netip.AddrPort {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ep.server
}

// SetServer moves to another address of the same proxy.
func (c *Client) SetServer(server netip.AddrPort) {
	c.udp.Store(udpUnknown)
	c.reset(server)
}

// Reset closes every connection, so apps connect again on the network that
// is current now, and checks UDP again.
func (c *Client) Reset() { c.reset(netip.AddrPort{}) }

func (c *Client) reset(server netip.AddrPort) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	old := c.ep
	if !server.IsValid() {
		server = old.server
	}
	c.newEpoch(server)
	conns, h := c.takeConns(), old.hysteria2Conn()
	c.mu.Unlock()
	old.cancel()
	if h != nil {
		h.end()
	}
	for s := range conns {
		_ = s.Conn.Close()
	}
	c.askUDP()
}

// takeConns empties the lists of connections; c.mu is held.
func (c *Client) takeConns() map[*sock]struct{} {
	conns := c.conns
	c.conns = map[*sock]struct{}{}
	for _, i := range c.idle {
		i.timer.Stop()
	}
	c.idle = nil
	return conns
}

// Close ends every connection and waits for the client's goroutines.
func (c *Client) Close() {
	c.mu.Lock()
	c.closed = true
	conns, h := c.takeConns(), c.ep.hysteria2Conn()
	c.mu.Unlock()
	c.udp.Store(udpUnknown)
	c.cancel()
	if h != nil {
		h.end()
	}
	for s := range conns {
		_ = s.Conn.Close()
	}
	c.wg.Wait()
}

// Stats returns the seconds since the proxy last answered (-1 for never) and
// the bytes received from and sent to it.
func (c *Client) Stats() (answerAge, rx, tx int64) {
	answerAge = -1
	if at := c.lastAnswer.Load(); at != 0 {
		answerAge = int64(c.since(at).Seconds())
	}
	return answerAge, c.rx.Load(), c.tx.Load()
}

// Hint says what to check when the proxy has been silent; "" when nothing
// points at its settings.
func (c *Client) Hint() string {
	switch {
	case c.link.Kind == proxylink.SOCKS5:
		if c.authFailed.Load() {
			return "check its username and password"
		}
	case c.link.Kind == proxylink.Hysteria2:
		why := c.connectErr.Load()
		switch {
		case why == nil:
		case why == errNoAnswer && c.link.Obfs != "" && c.lastAnswer.Load() == 0:
			return "check its obfuscation password"
		default:
			return why.hint
		}
	// A Shadowsocks server gives no reasons, so a DNS server that doesn't
	// answer looks the same as a wrong password or a server that is gone.
	case c.lastAnswer.Load() != 0:
		if c.link.DNS.IsValid() {
			return "it may also be the DNS server in its link that doesn't answer"
		}
	case c.link.Keys() != nil:
		return "check its password, its cipher and the TV's clock" + c.orDNS()
	default:
		return "check its password and cipher" + c.orDNS()
	}
	return ""
}

func (c *Client) orDNS() string {
	if c.link.DNS.IsValid() {
		return ", and the DNS server in its link"
	}
	return ""
}

// sent notes n bytes on their way to the proxy. own: the client's own check,
// which doesn't call for another.
func (c *Client) sent(n int, own bool) {
	c.tx.Add(int64(n))
	if own {
		return
	}
	now := c.now()
	c.lastSent.Store(now)
	if c.waiting.Load() == 0 && c.waiting.CompareAndSwap(0, now) {
		select {
		case c.sentNow <- struct{}{}:
		default:
		}
	}
}

// Ask finds out whether an idle proxy still answers, the way it is done when
// an app gets no answer: with checks until one is answered, for CheckFor at
// most. It returns at once.
func (c *Client) Ask() { c.sent(0, false) }

// failed notes a dial that got nowhere.
func (c *Client) failed(err error, own bool) {
	if !errors.Is(err, context.Canceled) && (!noRoute(err) || Online()) {
		c.sent(synBytes, own)
	}
}

// answered notes bytes that show the proxy relays.
func (c *Client) answered() {
	c.lastAnswer.Store(c.now())
	c.waiting.Store(0)
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// watchSilence asks the proxy something whenever bytes got no answer for a
// while. A destination that says nothing is then told from a proxy that
// doesn't relay.
func (c *Client) watchSilence() {
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.sentNow:
		}
		for {
			since := c.waiting.Load()
			if since == 0 {
				break
			}
			if d := Times.SilentAfter - c.since(since); d > 0 {
				if !sleep(c.ctx, d) {
					return
				}
				continue
			}
			if c.since(c.lastSent.Load()) > Times.CheckFor {
				c.waiting.Store(0) // the next bytes sent start again
				break
			}
			next := time.Now().Add(Times.CheckEvery)
			c.check()
			if !sleep(c.ctx, time.Until(next)) {
				return
			}
		}
	}
}

// check reports whether the DNS server answered.
func (c *Client) check() bool {
	if h := c.hysteria2Conn(); h != nil {
		c.spawn(h.ask)
	}
	ctx, cancel := context.WithTimeout(c.ctx, Times.CheckWait)
	defer cancel()
	c.asking(c.dns)
	conn, err := c.dialTCP(ctx, c.dns.String(), true)
	if err != nil {
		return false
	}
	defer func() { _ = conn.Close() }()
	if _, err = roundTrip(ctx, conn, checkQuery()); err != nil {
		return false
	}
	c.told(c.dns)
	return true
}

// UDP reports whether the proxy carries UDP, as far as is known. An old
// answer is checked again in the background.
func (c *Client) UDP() bool {
	at := c.udpChecked.Load()
	if at != 0 && c.since(at) > Times.UDPEvery && c.udpChecked.CompareAndSwap(at, c.now()) {
		c.askUDP()
	}
	return c.udp.Load() == udpYes
}

func (c *Client) askUDP() {
	select {
	case c.udpAsk <- struct{}{}:
	default:
	}
}

func (c *Client) watchUDP() {
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.udpAsk:
		}
		c.mu.Lock()
		ep := c.ep
		c.mu.Unlock()
		began := c.now()
		ok, refused := c.tryUDP(ep.ctx)
		silent := func() bool { return !ok && !refused && c.lastAnswer.Load() < began }
		// Nor is a dead DNS server about UDP. 1.1.1.1 is taken to be there.
		ownDNS := !ok && !refused && c.link.DNS.IsValid()
		answers := false
		if (silent() || ownDNS) && ep.ctx.Err() == nil {
			answers = c.check() // a closed UDP port refuses before TCP had time to answer
		}
		if ep.ctx.Err() != nil {
			continue // a reset asked again
		}
		if silent() || ownDNS && !answers {
			// The proxy says nothing at all: that isn't about UDP.
			c.udpChecked.Store(c.now() - int64(Times.UDPEvery-udpAgain))
			continue
		}
		c.udpChecked.Store(c.now())
		state := int32(udpNo)
		if ok {
			state = udpYes
		}
		if c.udp.Swap(state) != state {
			switch {
			case ok:
				c.logf("the proxy carries UDP")
			case ownDNS:
				c.logf("the proxy doesn't carry UDP, or the DNS server in its link answers over TCP only: apps are told there is no UDP and use TCP")
			default:
				c.logf("the proxy doesn't carry UDP: apps are told so at once and use TCP")
			}
		}
	}
}

// tryUDP sends DNS queries by UDP through the proxy until one is answered.
// refused: the proxy said that it doesn't carry UDP.
func (c *Client) tryUDP(ctx context.Context) (ok, refused bool) {
	ctx, cancel := context.WithTimeout(ctx, udpTries*Times.UDPTry)
	defer cancel()
	conn, err := c.dialUDP(ctx, c.dns)
	if err != nil {
		return false, errors.Is(err, ErrRefused)
	}
	defer func() { _ = conn.Close() }()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	q, b := checkQuery(), make([]byte, maxDatagram)
	for range udpTries {
		if _, err := conn.Write(q); err != nil {
			return false, false
		}
		_ = conn.SetReadDeadline(time.Now().Add(Times.UDPTry))
		for {
			n, err := conn.Read(b)
			if dnsmatch.IsAnswer(q, b[:n]) {
				return true, false
			}
			if isTimeout(err) {
				break // ask again
			}
			if err != nil {
				return false, false
			}
		}
	}
	return false, false
}

// DialContext connects to address through the proxy. "tcp" takes an IP
// address or a name, which the link's DNS server looks up or, without one, the
// proxy; "udp" takes an IP address.
// UDP to port 53 becomes DNS over TCP, so names resolve through a proxy
// without UDP too.
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4":
		if host, port, err := net.SplitHostPort(address); err == nil && c.link.DNS.IsValid() {
			if _, err := netip.ParseAddr(host); err != nil {
				return c.dialName(ctx, host, port)
			}
		}
		return c.dialTCP(ctx, address, false)
	case "udp", "udp4":
		to, err := netip.ParseAddrPort(address)
		if err != nil || to.Port() == 0 {
			return nil, errDest
		}
		if to.Port() == 53 {
			return c.newDNSConn(to), nil
		}
		return c.dialUDP(ctx, to)
	}
	return nil, net.UnknownNetworkError(network)
}

func (c *Client) dialTCP(ctx context.Context, address string, own bool) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || host == "" || len(host) > 255 {
		return nil, errDest
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return nil, errDest
	}
	if c.link.Kind == proxylink.Hysteria2 {
		return c.hysteria2TCP(ctx, address, own)
	}
	to := M.ParseSocksaddrHostPort(host, uint16(n))
	raw, err := c.open(ctx, "tcp", 0, own)
	if err != nil {
		return nil, err
	}
	var conn net.Conn
	err = within(ctx, raw, func() (err error) {
		if c.method != nil {
			conn, err = c.shadowsocksTCP(raw, to)
			return err
		}
		conn = &stream{sock: raw, in: raw}
		_, err = c.socks5(raw, cmdConnect, to)
		return err
	})
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}

func (c *Client) dialUDP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	switch c.link.Kind {
	case proxylink.Shadowsocks:
		return c.shadowsocksUDP(ctx, to)
	case proxylink.Hysteria2:
		return c.hysteria2UDP(ctx, to)
	}
	return c.socks5UDP(ctx, to)
}

// open connects to the proxy server: to its own port, or to another one for
// a SOCKS5 server's UDP relay or a Hysteria 2 server with several.
func (c *Client) open(ctx context.Context, network string, port uint16, own bool) (*sock, error) {
	c.mu.Lock()
	ep, closed := c.ep, c.closed
	c.mu.Unlock()
	if closed {
		return nil, errClosed
	}
	server := ep.server
	if !server.IsValid() {
		return nil, ErrNoAddr // not a word to the system's dialer, which would take it for this TV
	}
	if port != 0 {
		server = netip.AddrPortFrom(server.Addr(), port)
	}
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(ep.ctx, cancel)()
	conn, err := DialHost(dctx, network, server.String())
	if err == nil && network == "udp" && conn.LocalAddr().String() == conn.RemoteAddr().String() {
		// A proxy on the TV itself is gone, and the system gave this socket its
		// port. It would take what it sends for the proxy's answers. For TCP,
		// the Go library sees to it.
		_ = conn.Close()
		conn, err = nil, syscall.ECONNREFUSED
	}
	if err != nil {
		err = Cause(err)
		c.failed(err, own)
		return nil, err
	}
	s := &sock{Conn: conn, c: c, own: own}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ep != ep {
		_ = conn.Close()
		return nil, errReset
	}
	c.conns[s] = struct{}{}
	return s, nil
}

// noRoute reports that the TV sent nothing. Either it is offline, or the
// network it is on has no way to the proxy, such as to an IPv6 address.
func noRoute(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.ENETDOWN) || errors.Is(err, syscall.EADDRNOTAVAIL)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// Cause strips addresses and names from a network error.
func Cause(err error) error {
	for {
		var op *net.OpError
		if !errors.As(err, &op) || op.Err == nil {
			break
		}
		err = op.Err
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return errors.New(dns.Err)
	}
	return err
}

// within runs f, which reads and writes conn, until ctx ends.
func within(ctx context.Context, conn net.Conn, f func() error) error {
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	err := f()
	if !stop() {
		return ctx.Err()
	}
	return err
}

// sock is a socket to the proxy server.
type sock struct {
	net.Conn
	c   *Client
	own bool
	// readErr is the socket's own last read error: the Shadowsocks library
	// returns errors for packets it can't use in the same way.
	readErr error
}

func (s *sock) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	s.c.rx.Add(int64(n))
	s.readErr = Cause(err)
	return n, s.readErr
}

func (s *sock) Write(p []byte) (int, error) {
	n, err := s.Conn.Write(p)
	if n > 0 {
		s.c.sent(n, s.own)
	}
	return n, Cause(err)
}

func (s *sock) CloseWrite() error {
	if c, ok := s.Conn.(interface{ CloseWrite() error }); ok {
		return Cause(c.CloseWrite())
	}
	return s.Close()
}

func (s *sock) Close() error {
	s.c.mu.Lock()
	delete(s.c.conns, s)
	s.c.mu.Unlock()
	return Cause(s.Conn.Close())
}

// contain turns a panic of the Shadowsocks library into an error that ends
// this connection only.
func (s *sock) contain(err *error) {
	if p := recover(); p != nil {
		_ = s.Close()
		*err = errors.New("the proxy sent something unusable")
	}
}

// stream is a TCP connection through the proxy.
type stream struct {
	*sock          // to the server
	in    net.Conn // what the app's bytes go through
}

func (s *stream) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	defer s.contain(&err)
	n, err = s.in.Read(p)
	if n > 0 {
		s.c.answered()
	}
	return n, Cause(err)
}

func (s *stream) Write(p []byte) (n int, err error) {
	defer s.contain(&err)
	n, err = s.in.Write(p)
	return n, Cause(err)
}

// readFull is io.ReadFull that calls a missing answer what it is.
func readFull(r io.Reader, b []byte) error {
	if _, err := io.ReadFull(r, b); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return errors.New("the proxy closed the connection")
		}
		return fmt.Errorf("no answer from the proxy: %w", err)
	}
	return nil
}
