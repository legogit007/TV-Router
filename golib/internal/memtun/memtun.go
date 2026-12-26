// Package memtun is a tunnel's TUN side in memory: a network stack of its own
// to connect through, without a VPN interface. The checks use one per country.
//
// wireguard-go's tun/netstack does the same, but its Close closes a channel
// the stack may still be sending on. That is a panic in a goroutine of the
// stack, which ends the whole app and the VPN with it, whenever a check stops
// while data flows. Here packets wait on a context instead, and nothing the stack
// sends on is ever closed.
package memtun

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.zx2c4.com/wireguard/tun"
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

	"github.com/legogit007/tv-router/golib/internal/wgconf"
)

const (
	queued  = 256             // packets on their way to the engine; more wait
	dnsWait = 5 * time.Second // for one DNS server, when there is another
	minDial = 2 * time.Second // for one address of several, if there is that much time
)

// TUN is the device for the engine, and dials through it. The engine closes it.
type TUN struct {
	st     *stack.Stack
	link   *link
	events chan tun.Event
	mtu    int
	dns    []netip.Addr
	v4, v6 bool            // names are looked up for addresses of this kind
	ctx    context.Context // ends with Close
	close  func() error
}

var _ tun.Device = (*TUN)(nil)

// link has the stack wait while the queue is full.
type link struct {
	*channel.Endpoint // its queue isn't used
	out               chan *stack.PacketBuffer
	done              <-chan struct{}
}

func (l *link) WritePackets(pkts stack.PacketBufferList) (int, tcpip.Error) {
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

// New creates the TUN of a tunnel with these addresses and DNS servers, for
// tests.
func New(addrs, dns []netip.Addr, mtu int) (*TUN, error) {
	return start(addrs, dns, nil, mtu)
}

// ForConfig creates the TUN of cfg. It reaches what apps reach through that
// tunnel; anything else fails at once.
func ForConfig(cfg *wgconf.Config) (*TUN, error) {
	var addrs []netip.Addr
	for _, a := range cfg.Addresses {
		if cfg.Address(a.Is6()).IsValid() {
			addrs = append(addrs, a)
		}
	}
	dns, _ := cfg.DNSServers()
	allowed := []netip.Prefix{}
	for _, p := range cfg.Peers {
		allowed = append(allowed, p.AllowedIPs...)
	}
	t, err := start(addrs, dns, allowed, cfg.MTU)
	if err == nil {
		t.v6 = cfg.PublicIPv6()
	}
	return t, err
}

// start: allowed is what the tunnel carries, nil for everything.
func start(addrs, dns []netip.Addr, allowed []netip.Prefix, mtu int) (*TUN, error) {
	ctx, cancel := context.WithCancel(context.Background())
	t := &TUN{
		st: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
			HandleLocal:        true,
		}),
		link:   &link{Endpoint: channel.New(0, uint32(mtu), ""), out: make(chan *stack.PacketBuffer, queued), done: ctx.Done()},
		events: make(chan tun.Event, 1),
		mtu:    mtu,
		dns:    dns,
		ctx:    ctx,
	}
	t.close = sync.OnceValue(func() error {
		// First: it ends what waits in WritePackets, and dials that start too
		// late for the stack to end them. Both would hold Wait up.
		cancel()
		close(t.events)
		t.st.Close()
		t.st.Wait()
		return nil
	})
	if err := t.setUp(addrs, allowed); err != nil {
		_ = t.close()
		return nil, err
	}
	t.events <- tun.EventUp
	return t, nil
}

func (t *TUN) setUp(addrs []netip.Addr, allowed []netip.Prefix) error {
	sack := tcpip.TCPSACKEnabled(true)
	if e := t.st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); e != nil {
		return fmt.Errorf("TCP SACK: %s", e)
	}
	if e := t.st.CreateNIC(1, t.link); e != nil {
		return fmt.Errorf("create NIC: %s", e)
	}
	for _, a := range addrs {
		pa := tcpip.ProtocolAddress{Protocol: ipv6.ProtocolNumber, AddressWithPrefix: tcpip.AddrFromSlice(a.AsSlice()).WithPrefix()}
		if a.Is4() {
			pa.Protocol = ipv4.ProtocolNumber
			t.v4 = true
		} else {
			t.v6 = true
		}
		if e := t.st.AddProtocolAddress(1, pa, stack.AddressProperties{}); e != nil {
			return fmt.Errorf("add %v: %s", a, e)
		}
	}
	var routes []tcpip.Route
	if allowed != nil {
		for _, p := range allowed {
			p = p.Masked()
			dst, err := tcpip.NewSubnet(tcpip.AddrFromSlice(p.Addr().AsSlice()), tcpip.MaskFromBytes(net.CIDRMask(p.Bits(), p.Addr().BitLen())))
			if err != nil {
				return fmt.Errorf("allowed IP %v: %w", p, err)
			}
			routes = append(routes, tcpip.Route{Destination: dst, NIC: 1})
		}
		t.st.SetRouteTable(routes)
		return nil
	}
	if t.v4 {
		routes = append(routes, tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	}
	if t.v6 {
		routes = append(routes, tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	}
	t.st.SetRouteTable(routes)
	return nil
}

func (t *TUN) Name() (string, error)    { return "memory", nil }
func (t *TUN) File() *os.File           { return nil }
func (t *TUN) Events() <-chan tun.Event { return t.events }
func (t *TUN) MTU() (int, error)        { return t.mtu, nil }
func (t *TUN) BatchSize() int           { return 1 }

// Stack is for tests that need more than DialContext.
func (t *TUN) Stack() *stack.Stack { return t.st }

// Close ends every connection. Nothing of the stack runs after it.
func (t *TUN) Close() error { return t.close() }

// Read gives the engine a packet the stack sends.
func (t *TUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-t.ctx.Done():
		return 0, os.ErrClosed
	case p := <-t.link.out:
		v := p.ToView()
		p.DecRef()
		defer v.Release()
		n, err := v.Read(bufs[0][offset:])
		if err != nil {
			return 0, err
		}
		sizes[0] = n
		return 1, nil
	}
}

// Write takes packets that came through the tunnel.
func (t *TUN) Write(bufs [][]byte, offset int) (int, error) {
	for i, b := range bufs {
		b = b[offset:]
		if len(b) == 0 {
			continue
		}
		proto := header.IPv4ProtocolNumber
		switch b[0] >> 4 {
		case 4:
		case 6:
			proto = header.IPv6ProtocolNumber
		default:
			return i, syscall.EAFNOSUPPORT
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		t.link.InjectInbound(proto, p)
		p.DecRef()
	}
	return len(bufs), nil
}

// DialContext connects over TCP. A name is looked up at the tunnel's own DNS
// servers, through the tunnel.
func (t *TUN) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, net.UnknownNetworkError(network)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(t.ctx, cancel)()
	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(service, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("port %q: %w", service, err)
	}
	addrs, err := t.lookUp(ctx, host)
	if err != nil {
		return nil, err
	}
	var first error
	for i, a := range addrs {
		conn, err := t.dial(ctx, netip.AddrPortFrom(a, uint16(port)), len(addrs)-i)
		if err == nil {
			return conn, nil
		}
		if first == nil {
			first = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, first
}

// dial leaves time for the other addresses when left of them, this one
// included, are still to be tried.
func (t *TUN) dial(ctx context.Context, to netip.AddrPort, left int) (net.Conn, error) {
	if end, ok := ctx.Deadline(); ok && left > 1 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, max(time.Until(end)/time.Duration(left), minDial))
		defer cancel()
	}
	fa, proto := fullAddress(to)
	conn, err := gonet.DialContextTCP(ctx, t.st, fa, proto)
	if err != nil {
		return nil, err // not conn: a nil *TCPConn is no nil net.Conn
	}
	return conn, nil
}

func fullAddress(a netip.AddrPort) (tcpip.FullAddress, tcpip.NetworkProtocolNumber) {
	proto := ipv6.ProtocolNumber
	if a.Addr().Is4() {
		proto = ipv4.ProtocolNumber
	}
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(a.Addr().AsSlice()), Port: a.Port()}, proto
}

// lookUp gives the addresses the tunnel can reach, IPv6 first.
func (t *TUN) lookUp(ctx context.Context, host string) ([]netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{a.Unmap()}, nil
	}
	kind := "ip"
	switch {
	case !t.v6:
		kind = "ip4"
	case !t.v4:
		kind = "ip6"
	}
	err := error(&net.DNSError{Err: "the tunnel has no DNS server", Name: host})
	for i, server := range t.dns {
		var found []netip.Addr
		found, err = t.ask(ctx, server, kind, host, i == len(t.dns)-1)
		var no *net.DNSError
		if errors.As(err, &no) {
			no.Server = server.String() // Go names the one it thinks it asked
		}
		if ctx.Err() != nil || no != nil && no.IsNotFound {
			break
		}
		if err == nil {
			var v6, v4 []netip.Addr
			for _, a := range found {
				if a = a.Unmap(); a.Is4() {
					v4 = append(v4, a)
				} else {
					v6 = append(v6, a)
				}
			}
			return append(v6, v4...), nil
		}
	}
	return nil, err
}

func (t *TUN) ask(ctx context.Context, server netip.Addr, kind, host string, last bool) ([]netip.Addr, error) {
	if !last {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dnsWait)
		defer cancel()
	}
	to := netip.AddrPortFrom(server.Unmap(), 53)
	r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		if network == "tcp" { // the answer didn't fit in a UDP packet
			return t.dial(ctx, to, 1)
		}
		fa, proto := fullAddress(to)
		conn, err := gonet.DialUDP(t.st, nil, &fa, proto)
		if err != nil {
			return nil, err
		}
		return conn, nil
	}}
	return r.LookupNetIP(ctx, kind, host+".") // the dot: a full name, never tried with a search domain
}
