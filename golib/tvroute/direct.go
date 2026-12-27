package tvroute

// Direct exit: ad and tracker blocking for apps that have no country.
//
// Such an app is put in the VPN's allowed list like a routed app, so its
// packets reach the router and pass through the same filter (adblock.go),
// but its UID maps to DirectExit instead of a country. The direct exit is
// a gVisor user-space TCP/IP stack (the one wireguard-go's tun/netstack
// uses) that ends each of the app's TCP and UDP flows and opens it again
// with an ordinary socket of this process. TV Router is never in its own
// VPN's allowed list, so those sockets use the TV's normal connection
// ("un-added applications will use networking as if the VPN wasn't
// running", VpnService.Builder reference).
//
// What the direct exit opens:
//   - public (global unicast, non-private) addresses, on any port;
//   - DNS (port 53): the VPN DNS address goes to the normal network's DNS
//     servers (directdns.go), and DNS sent straight to one of those servers is
//     allowed even when it is a home-network address. Android 17's local
//     network protection exempts port 53 to the device's DNS server
//     (developer.android.com/privacy-and-security/local-network-permission).
//
// Everything else (home-network, carrier-grade NAT, link-local, loopback,
// multicast, reserved; see isPublic) is refused, as for routed apps: a
// filtered app would otherwise reach the home network through TV Router's
// sockets. "Local network access" (LocalNetwork.kt) is the way to reach
// devices at home; it takes that traffic out of the VPN.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/legogit007/tv-router/golib/internal/proxyclient"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// DirectExit is the direct exit's name in SetUidMap ("uid=DIRECT"). It can't
// clash with a country, which is always two letters.
const DirectExit = "DIRECT"

// The direct exit's own addresses, the counterpart of a WireGuard config's
// Address and DNS lines. Private ranges next to the TUN's (router.go).
var (
	directAddr4 = netip.MustParseAddr("10.111.1.2")
	directAddr6 = netip.MustParseAddr("fd00:6d31:7476:1::2")
	directDNS4  = netip.MustParseAddr("10.111.1.53") // stands for the normal network's DNS server
)

const (
	// The stack's link MTU. Packets from apps are never larger than the
	// VPN interface's MTU, and a large link MTU lets a big UDP answer
	// (DNS over 1500 bytes) go back to the app whole: the router drops IP
	// fragments (packet.go).
	directMTU = 65535

	// Open connections at most (TCP and UDP together). Each one holds an
	// OS socket and two copy buffers, so this bounds both file descriptors
	// and memory; a TV app uses a few dozen.
	maxDirectConns = 1024

	// How long a UDP flow may be quiet. Well-known ports need less: QUIC opens
	// a new connection when it must. A game or a call may not.
	directUDPIdle   = 2 * time.Minute
	directLowIdle   = 60 * time.Second // ports below 1024
	directDNSIdle   = 10 * time.Second
	directQueue     = 512 // packets from the stack that the router hasn't taken yet
	directTCPQueued = 512 // TCP handshakes in progress (tcp.NewForwarder maxInFlight)
	directUDPBuf    = 65535
)

// directDialWait bounds one dial. A variable so tests can run quickly.
var directDialWait = 10 * time.Second

// directOpts holds what the tests replace, and what a proxy country
// (proxy.go) sets; SetDirect uses the defaults.
type directOpts struct {
	name    string // for the log
	dnsPort uint16
	allow   func(netip.Addr) bool
	dial    func(ctx context.Context, network, address string) (net.Conn, error)
	// passErrors resets the app's connection when the other side broke, so
	// a cut-off download doesn't look finished.
	passErrors bool
	// failed, if set, is told why a connection wasn't opened, before the app
	// sees it fail: the app gets the same RST, or silence, whatever the cause.
	// err is nil when the exit itself didn't take it.
	failed func(proto uint8, id stack.TransportEndpointID, err error)
}

func defaultDirectOpts() directOpts {
	var d net.Dialer // Go's default TCP keep-alive (15 s)
	return directOpts{name: DirectExit, dnsPort: 53, allow: isPublic, dial: d.DialContext}
}

// notInternet lists IPv4 ranges that netip's IsGlobalUnicast/IsPrivate
// still accept but that are not ordinary internet hosts (IANA IPv4
// Special-Purpose Address Registry, RFC 6890). Shared address space is the
// ISP's carrier-grade NAT side: refusing it keeps filtered apps away from
// devices behind the same ISP NAT, as for the home network.
var notInternet = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),     // "this network" (RFC 791, RFC 1122 §3.2.1.3)
	netip.MustParsePrefix("100.64.0.0/10"), // shared address space, carrier-grade NAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),  // IETF protocol assignments (RFC 6890)
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking (RFC 2544)
	netip.MustParsePrefix("240.0.0.0/4"),   // reserved (RFC 1112 §4)
}

// nat64 is the NAT64 well-known prefix (RFC 6052 §2.1). It carries an IPv4
// address in its last 32 bits; RFC 6052 §3.1 forbids it for private
// addresses, and that IPv4 address is checked like any other here.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// isPublic: a unicast internet address (not home-network, carrier-grade
// NAT, link-local, loopback, multicast, unspecified, broadcast or reserved).
func isPublic(a netip.Addr) bool {
	a = a.Unmap()
	if a.Is6() && nat64.Contains(a) {
		b := a.As16()
		return isPublic(netip.AddrFrom4([4]byte(b[12:])))
	}
	if !a.IsGlobalUnicast() || a.IsPrivate() {
		return false
	}
	for _, p := range notInternet {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// SetDirect starts the direct exit, or updates it when it runs.
// dnsServers lists the normal network's DNS servers in Android's order
// (LinkProperties.getDnsServers), separated by commas; ipv6 says whether
// the normal network has IPv6 internet. Without it, apps on the direct exit
// are told there is no IPv6, as for a country without IPv6.
//
// dnsServers may be empty: at boot, routing can start before the TV has a
// network. Names don't resolve until a later call brings the servers.
//
// A change of DNS servers applies to new lookups at once. A change of ipv6
// replaces the exit: open connections through it end, and apps reconnect.
func (r *Router) SetDirect(dnsServers string, ipv6 bool) (err error) {
	defer recoverTo(&err)
	dns, err := parseDNSServers(dnsServers)
	if err != nil {
		return err
	}
	return r.setDirect(dns, ipv6, defaultDirectOpts())
}

func (r *Router) setDirect(dns []netip.Addr, ipv6 bool, opts directOpts) error {
	r.mu.Lock()
	if old := r.tuns[DirectExit]; old != nil && old.addr6.IsValid() == ipv6 {
		old.direct.setDNS(dns)
		r.mu.Unlock()
		r.logf("[%s] DNS servers updated: %s", DirectExit, joinAddrs(dns))
		return nil
	}
	r.mu.Unlock()

	t := &tunnel{country: DirectExit, addr4: directAddr4, dns4: directDNS4}
	if ipv6 {
		t.addr6 = directAddr6
	}
	t.pipe = newPipeTUN(directMTU, func(b []byte) { r.fromTunnel(t, b) })
	opts.failed = func(proto uint8, id stack.TransportEndpointID, err error) { r.directFailed(t, proto, id, err) }
	d, err := newDirectNet(t.pipe, dns, opts, r.logf)
	if err != nil {
		_ = t.pipe.Close() // nothing reads it yet
		return err
	}
	t.direct = d

	r.mu.Lock()
	old := r.tuns[DirectExit]
	r.tuns[DirectExit] = t
	if old != nil {
		// Their state lives in the old stack; the next packet starts a
		// fresh flow through the new one.
		for k, f := range r.flows {
			if f.t == old {
				delete(r.flows, k)
				r.ab.conns.dropped(f.conn)
			}
		}
	}
	r.mu.Unlock()
	if old != nil {
		old.close()
	}
	v6 := "no"
	if ipv6 {
		v6 = "yes"
	}
	r.logf("[%s] direct exit up: normal connection, IPv6 %s, DNS %s", DirectExit, v6, joinAddrs(dns))
	return nil
}

// directFailed records why t, the direct exit or a proxy country, didn't open
// the app's connection id. Only what the server or the way to it did counts;
// no network, or no room for another connection, is the TV's own doing. A
// proxy that can't be reached or signed in to says nothing about the server.
func (r *Router) directFailed(t *tunnel, proto uint8, id stack.TransportEndpointID, err error) {
	remote, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	r.mu.Lock()
	f := r.flows[flowKey{proto, id.RemotePort, remote, id.LocalPort}]
	r.mu.Unlock()
	if f == nil || f.t != t {
		return
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, syscall.ETIMEDOUT):
		r.ab.conns.failed(f.conn, kindUnanswered)
	case t.proxy != nil:
		// For UDP, a refusal is about UDP itself.
		if proto == protoTCP && errors.Is(err, proxyclient.ErrRefused) {
			r.ab.conns.failed(f.conn, kindRefused)
		} else {
			r.ab.conns.dropped(f.conn)
		}
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET),
		// Connecting a UDP socket sends nothing, so there "no route to the
		// host" is the TV's own finding.
		proto == protoTCP && errors.Is(err, syscall.EHOSTUNREACH):
		r.ab.conns.failed(f.conn, kindRefused)
	default:
		r.ab.conns.dropped(f.conn)
	}
}

// RemoveDirect stops the direct exit and forgets the apps mapped to it, so
// their packets are dropped until they leave the VPN. Does nothing when it
// isn't running.
func (r *Router) RemoveDirect() {
	defer func() { _ = recover() }()
	r.removeTunnel(DirectExit)
}

func parseDNSServers(s string) ([]netip.Addr, error) {
	var out []netip.Addr
	for f := range strings.SplitSeq(s, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		a, err := netip.ParseAddr(f) // keeps an IPv6 zone such as %wlan0
		if err != nil {
			return nil, fmt.Errorf("bad DNS server %q", f)
		}
		a = a.Unmap()
		if a.IsUnspecified() || a.IsMulticast() {
			return nil, fmt.Errorf("bad DNS server %q", f)
		}
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out, nil
}

func joinAddrs(as []netip.Addr) string {
	if len(as) == 0 {
		return "none yet"
	}
	s := make([]string, len(as))
	for i, a := range as {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}

// directLink is the stack's link. gVisor's own channel link drops what its
// queue can't hold, and TCP takes many seconds to recover from the hundreds of
// packets a fast download can lose that way when the router falls behind.
// This one has the stack wait. Nothing the router does with a packet waits
// for the stack, so the queue always moves on.
type directLink struct {
	*channel.Endpoint // its queue isn't used
	out               chan *stack.PacketBuffer
	done              <-chan struct{} // closed when the exit closes: nothing waits any more
	late              chan struct{}   // holds one: something was sent since done
}

func (l *directLink) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
	// The select below may pick the queue though done is closed, and
	// endHandshakes must hear of every packet sent since.
	select {
	case <-l.done:
		select {
		case l.late <- struct{}{}:
		default:
		}
		return 0, &tcpip.ErrClosedForSend{}
	default:
	}
	for i, pkt := range pkts.AsSlice() {
		p := pkt.Clone()
		select {
		case l.out <- p:
		case <-l.done:
			p.DecRef()
			return i, &tcpip.ErrClosedForSend{}
		}
	}
	return pkts.Len(), nil
}

// directNet is one direct exit: a gVisor stack fed from the tunnel's pipe.
type directNet struct {
	st     *stack.Stack
	ep     *directLink
	pipe   *pipeTUN
	opts   directOpts
	dns    atomic.Pointer[dnsServers]
	ctx    context.Context // cancelled by close: ends dials, the pumps and waits for the queue
	cancel context.CancelFunc
	pumps  sync.WaitGroup // the two packet pumps
	flows  sync.WaitGroup // one per open connection

	active     atomic.Int64 // connections open or being opened
	refused    atomic.Int64 // flows refused: destination not allowed or limit reached
	dialed     atomic.Int64 // connections opened on the normal network
	dialFailed atomic.Int64 // connections the normal network refused or didn't answer
	logf       func(format string, a ...any)

	mu     sync.Mutex
	conns  map[io.Closer]struct{} // closed by close
	udp    map[*udpFlow]struct{}  // those that can make room
	closed bool
}

func newDirectNet(p *pipeTUN, dns []netip.Addr, opts directOpts, logf func(string, ...any)) (*directNet, error) {
	if opts.failed == nil {
		opts.failed = func(uint8, stack.TransportEndpointID, error) {}
	}
	st := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ctx, cancel := context.WithCancel(context.Background())
	ep := &directLink{Endpoint: channel.New(0, directMTU, ""), out: make(chan *stack.PacketBuffer, directQueue), done: ctx.Done(), late: make(chan struct{}, 1)}
	fail := func(step string, e tcpip.Error) (*directNet, error) {
		cancel()
		st.Close()
		st.Wait()
		return nil, fmt.Errorf("direct exit: %s: %s", step, e)
	}
	if e := st.CreateNIC(1, ep); e != nil {
		return fail("create NIC", e)
	}
	// Accept packets to any address and answer from it: the stack stands in
	// for every server the app talks to.
	if e := st.SetPromiscuousMode(1, true); e != nil {
		return fail("promiscuous mode", e)
	}
	if e := st.SetSpoofing(1, true); e != nil {
		return fail("spoofing", e)
	}
	st.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
	})
	sack := tcpip.TCPSACKEnabled(true)
	if e := st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); e != nil {
		return fail("TCP SACK", e)
	}

	d := &directNet{st: st, ep: ep, pipe: p, opts: opts, ctx: ctx, cancel: cancel, conns: map[io.Closer]struct{}{}, udp: map[*udpFlow]struct{}{}, logf: logf}
	d.setDNS(dns)
	st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(st, 0, directTCPQueued, d.onTCP).HandlePacket)
	st.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(st, d.onUDP).HandlePacket)

	d.pumps.Add(2)
	go d.toStack()
	go d.fromStack()
	return d, nil
}

func (d *directNet) setDNS(dns []netip.Addr) { d.dns.Store(newDNSServers(dns)) }

// toStack hands packets the router sent into the exit to the stack.
func (d *directNet) toStack() {
	defer d.pumps.Done()
	bufs, sizes := [][]byte{make([]byte, directMTU)}, []int{0}
	for {
		n, err := d.pipe.Read(bufs, sizes, 0)
		if err != nil {
			return // pipe closed
		}
		if n == 0 || sizes[0] == 0 {
			continue
		}
		b := bufs[0][:sizes[0]]
		proto := header.IPv4ProtocolNumber
		if b[0]>>4 == 6 {
			proto = header.IPv6ProtocolNumber
		}
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		d.ep.InjectInbound(proto, pkb)
		pkb.DecRef()
	}
}

// fromStack hands the stack's packets (the "servers'" answers) to the router.
func (d *directNet) fromStack() {
	defer d.pumps.Done()
	bufs := make([][]byte, 1)
	for {
		var pkb *stack.PacketBuffer
		select {
		case pkb = <-d.ep.out:
		case <-d.ctx.Done():
			return
		}
		v := pkb.ToView() // a copy, which the router may change
		pkb.DecRef()
		bufs[0] = v.AsSlice()
		_, _ = d.pipe.Write(bufs, 0) // fails only once the pipe is closed
		v.Release()                  // the router keeps nothing of it
	}
}

// dest returns where a flow to addr:port goes on the normal network, or
// false when it is refused.
func (d *directNet) dest(addr tcpip.Address, port uint16) (netip.AddrPort, bool) {
	a, ok := netip.AddrFromSlice(addr.AsSlice())
	if !ok {
		return netip.AddrPort{}, false
	}
	a = a.Unmap()
	servers := d.dns.Load().addrs
	switch {
	case a == directDNS4 && port == 53 && len(servers) > 0:
		return netip.AddrPortFrom(servers[0], d.opts.dnsPort), true
	case a == directDNS4:
		// No DNS server yet. The router refuses other ports to this address.
	case d.opts.allow(a):
		return netip.AddrPortFrom(a, port), true
	case port == 53 && slices.ContainsFunc(servers, func(s netip.Addr) bool { return s.WithZone("") == a }):
		return netip.AddrPortFrom(a, d.opts.dnsPort), true
	}
	d.refused.Add(1)
	return netip.AddrPort{}, false
}

// reserve counts a new connection, or refuses it at the limit or once closing.
// Counting under mu means close, which sets closed under it, waits for every
// connection that got in. Each one ends with release.
func (d *directNet) reserve() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return false
	}
	if d.active.Add(1) > maxDirectConns && !d.makeRoom() {
		d.active.Add(-1)
		d.refused.Add(1)
		return false
	}
	d.flows.Add(1)
	return true
}

func (d *directNet) release() {
	d.active.Add(-1)
	d.flows.Done()
}

// track registers c to be closed by close; false (and c closed) once closing.
func (d *directNet) track(c io.Closer) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		_ = c.Close()
		return false
	}
	d.conns[c] = struct{}{}
	return true
}

func (d *directNet) untrack(c io.Closer) {
	d.mu.Lock()
	delete(d.conns, c)
	d.mu.Unlock()
	_ = c.Close()
}

func (d *directNet) onTCP(req *tcp.ForwarderRequest) {
	id := req.ID()
	dst, ok := d.dest(id.LocalAddress, id.LocalPort)
	if !ok || !d.reserve() {
		d.opts.failed(protoTCP, id, nil)
		req.Complete(true) // RST: what a closed port looks like
		return
	}
	go func() {
		defer d.release()
		// The app's SYN is answered only once the server accepted, so a
		// refused or unreachable server looks the same to the app.
		var out net.Conn
		var err error
		if s := d.dns.Load(); isVPNDNS(id) && len(s.addrs) > 1 {
			out, err = d.dialDNS(s)
		} else {
			ctx, cancel := context.WithTimeout(d.ctx, directDialWait)
			out, err = d.opts.dial(ctx, "tcp", dst.String())
			cancel()
		}
		if err != nil {
			d.dialError("tcp", dst, err)
			d.opts.failed(protoTCP, id, err)
			req.Complete(true)
			return
		}
		d.dialed.Add(1)
		var wq waiter.Queue
		ep, e := req.CreateEndpoint(&wq)
		if e != nil {
			d.opts.failed(protoTCP, id, nil)
			req.Complete(true)
			_ = out.Close()
			return
		}
		req.Complete(false)
		ep.SocketOptions().SetKeepAlive(true) // notices an app that went away
		var broke func()
		if d.opts.passErrors {
			broke = func() { ep.SocketOptions().SetLinger(tcpip.LingerOption{Enabled: true}) } // RST on close
		}
		d.splice(gonet.NewTCPConn(&wq, ep), out, broke)
	}()
}

// endChecks drops what is left of earlier exit checks' connections. A check
// goes away without closing them properly, and this stack would still hold
// them when the next checks use the same few ports again.
func (d *directNet) endChecks() {
	for _, e := range d.st.RegisteredEndpoints() {
		ep, ok := e.(*tcp.Endpoint)
		if !ok {
			continue
		}
		info, ok := ep.Info().(*stack.TransportEndpointInfo)
		if ok && info.ID.RemotePort >= exitPortFirst && info.ID.RemotePort <= exitPortLast {
			ep.Abort()
		}
	}
}

// maxDialErrorsLogged: the first few failures say why; more only add noise.
const maxDialErrorsLogged = 10

func (d *directNet) dialError(network string, dst netip.AddrPort, err error) {
	if errors.Is(err, proxyclient.ErrNoAddr) {
		return // said once, when the tunnel started
	}
	if n := d.dialFailed.Add(1); n <= maxDialErrorsLogged && d.logf != nil && d.ctx.Err() == nil {
		d.logf("[%s] %s %s failed %d/%d: %v", d.opts.name, network, dst, n, maxDialErrorsLogged, err)
	}
}

// splice copies both ways until both directions have ended. broke, if set, is
// called before in is closed because out failed.
func (d *directNet) splice(in, out net.Conn, broke func()) {
	if !d.track(in) {
		_ = out.Close()
		return
	}
	defer d.untrack(in)
	if !d.track(out) {
		return
	}
	defer d.untrack(out)
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyHalf(out, in, nil)
	}()
	copyHalf(in, out, broke)
	<-done
}

// copyHalf copies src to dst, then passes the end of the stream on (FIN), or
// calls broke, if set, and closes dst when it ended with an error.
func copyHalf(dst, src net.Conn, broke func()) {
	if _, err := io.Copy(dst, src); err != nil && broke != nil {
		broke()
		_ = dst.Close()
		return
	}
	if c, ok := dst.(interface{ CloseWrite() error }); ok {
		_ = c.CloseWrite()
	} else {
		_ = dst.Close()
	}
}

// onUDP always reports the datagram as handled: an unhandled one makes the
// stack answer with ICMP port unreachable, and a dropped flow should look
// like a firewall that says nothing.
func (d *directNet) onUDP(req *udp.ForwarderRequest) bool {
	id := req.ID()
	dst, ok := d.dest(id.LocalAddress, id.LocalPort)
	if !ok || !d.reserve() {
		d.opts.failed(protoUDP, id, nil)
		return true // dropped, as by a firewall
	}
	var wq waiter.Queue
	ep, e := req.CreateEndpoint(&wq)
	if e != nil {
		d.release()
		d.opts.failed(protoUDP, id, nil)
		return true
	}
	in := gonet.NewUDPConn(&wq, ep)
	idle := udpIdle(id.LocalPort)
	if s := d.dns.Load(); isVPNDNS(id) && len(s.addrs) > 1 {
		go func() {
			defer d.release()
			d.relayDNS(in, s, idle)
		}()
		return true
	}
	go func() {
		kept := true
		defer func() {
			if kept {
				d.release()
			} else {
				d.flows.Done()
			}
		}()
		// A proxy may never answer. The limit is the dial's, not the flow's.
		ctx, cancel := context.WithTimeout(d.ctx, directDialWait)
		out, err := d.opts.dial(ctx, "udp", dst.String())
		cancel()
		if err != nil {
			d.dialError("udp", dst, err)
			d.opts.failed(protoUDP, id, err)
			_ = in.Close()
			return
		}
		d.dialed.Add(1)
		kept = d.relayUDP(in, out, idle)
	}()
	return true
}

func udpIdle(port uint16) time.Duration {
	switch {
	case port == 53:
		return directDNSIdle
	case port < 1024:
		return directLowIdle
	default:
		return directUDPIdle
	}
}

// udpFlow is a UDP flow that relayUDP carries.
type udpFlow struct {
	in, out net.Conn
	last    atomic.Int64 // when either way last carried a datagram, UnixNano
}

func (f *udpFlow) quiet() time.Duration { return time.Since(time.Unix(0, f.last.Load())) }

// makeRoom ends the UDP flow that has been quiet longest, if that is longer
// than directLowIdle, and gives its place away. So the longer wait of high
// ports never costs an app a new connection. Caller holds d.mu.
func (d *directNet) makeRoom() bool {
	var oldest *udpFlow
	most := directLowIdle
	for f := range d.udp {
		if q := f.quiet(); q > most {
			oldest, most = f, q
		}
	}
	if oldest == nil {
		return false
	}
	delete(d.udp, oldest)
	d.active.Add(-1)
	_ = oldest.in.Close()
	_ = oldest.out.Close()
	return true
}

// udpBufs reuses relayUDP's buffers. Every DNS lookup is a flow of its own and
// needs two, far more memory than the lookup itself.
var udpBufs = sync.Pool{New: func() any { return new([directUDPBuf]byte) }}

// relayUDP passes datagrams both ways until neither way has carried one
// for idle, or either side fails. kept is false if makeRoom gave away the
// place that reserve took.
func (d *directNet) relayUDP(in, out net.Conn, idle time.Duration) (kept bool) {
	if !d.track(in) {
		_ = out.Close()
		return true
	}
	defer d.untrack(in)
	if !d.track(out) {
		return true
	}
	defer d.untrack(out)
	f := &udpFlow{in: in, out: out}
	f.last.Store(time.Now().UnixNano())
	d.mu.Lock()
	d.udp[f] = struct{}{}
	d.mu.Unlock()
	pump := func(dst, src net.Conn) {
		defer func() { _ = in.Close(); _ = out.Close() }() // ends the other way too
		buf, _ := udpBufs.Get().(*[directUDPBuf]byte)
		defer udpBufs.Put(buf)
		b := buf[:]
		for {
			_ = src.SetReadDeadline(time.Unix(0, f.last.Load()).Add(idle))
			n, err := src.Read(b)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && f.quiet() < idle {
					continue // the other way was active meanwhile
				}
				return
			}
			f.last.Store(time.Now().UnixNano())
			if _, err := dst.Write(b[:n]); err != nil {
				return
			}
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		pump(in, out)
	}()
	pump(out, in)
	<-done
	d.mu.Lock()
	defer d.mu.Unlock()
	_, kept = d.udp[f]
	delete(d.udp, f)
	return kept
}

// close stops the exit and every connection through it, and waits for them.
func (d *directNet) close() {
	d.cancel()
	_ = d.pipe.Close() // ends toStack
	d.mu.Lock()
	d.closed = true // no new flows from here on
	conns := d.conns
	d.conns = map[io.Closer]struct{}{}
	d.mu.Unlock()
	for c := range conns {
		_ = c.Close()
	}
	d.st.Close()
	d.pumps.Wait()
	d.endHandshakes()
	d.st.Wait()
}

// endHandshakes waits for every flow, and ends the handshakes with apps that
// began too late for the stack's Close, which aborts only the endpoints it has
// by then. CreateEndpoint can't be cancelled and would try for two minutes.
// It registers its endpoint before it sends the SYN-ACK, so by the time the
// closed link hears of that packet, the endpoint is there to abort.
func (d *directNet) endHandshakes() {
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		d.flows.Wait()
	}()
	for {
		select {
		case <-ended:
			return
		case <-d.ep.late:
			for _, e := range d.st.RegisteredEndpoints() {
				e.Abort()
			}
		}
	}
}
