package tvroute

// Countries that leave through a Shadowsocks, SOCKS5 or Hysteria 2 proxy.
//
// Such a country works like the direct exit (direct.go): a user-space TCP/IP
// stack ends the app's connections, and each is opened again. Here that is
// always through the proxy (internal/proxyclient), which connects to the
// proxy server and nothing else. A connection the proxy can't make is
// refused, never made another way.
//
// What differs from a WireGuard country:
//   - There is no IPv6: apps are told so, as for a config without it.
//   - The country's DNS server is the one in the link (dns=), or 1.1.1.1. It
//     is asked through the proxy, so it can be one only the proxy reaches. All
//     DNS goes over TCP, which every proxy carries.
//   - Other UDP needs a proxy that carries it. Until that is known, and when
//     it doesn't, the app is told "port unreachable" at once and uses TCP.
//   - The proxy's last answer takes the place of the last handshake.

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"

	"github.com/legogit007/tv-router/golib/internal/proxyclient"
	"github.com/legogit007/tv-router/golib/internal/proxylink"
	"github.com/legogit007/tv-router/golib/internal/wgconf"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// proxyDNS is for a link that names no DNS server.
var proxyDNS = netip.MustParseAddr("1.1.1.1")

func linkDNS(l *proxylink.Link) netip.Addr { return cmp.Or(l.DNS, proxyDNS) }

// proxyKeyLife is how long a proxy's answer is good for while apps send. The
// client asks for one itself after a few seconds without. A variable so tests
// can run quickly.
var proxyKeyLife = 30 * time.Second

// proxyOpts is how a proxy country's exit differs from the direct one. Its
// dial isn't here: it is always the proxy's. A variable so tests can let apps
// ask for this machine.
var proxyOpts = directOpts{dnsPort: 53, allow: isPublic, passErrors: true}

// config is one country config of either kind: exactly one field is set.
type config struct {
	wg   *wgconf.Config
	link *proxylink.Link
}

// parseConfig reads a config. stored: it is on the TV or in a backup already
// (wgconf.ParseStored).
func parseConfig(text string, stored bool) (c config, err error) {
	switch {
	case proxylink.Is(text):
		c.link, err = proxylink.Parse(text)
	case stored:
		c.wg, err = wgconf.ParseStored(text)
	default:
		c.wg, err = wgconf.Parse(text)
	}
	return c, err
}

func (c config) kind() string {
	switch {
	case c.link != nil:
		return c.link.Kind
	case c.wg.AmneziaWG():
		return "amneziawg"
	}
	return "wireguard"
}

// ConfigKind says what a config is: "wireguard", "amneziawg", "shadowsocks",
// "socks5" or "hysteria2". Errors never contain key material or passwords.
func ConfigKind(text string) (kind string, err error) {
	defer recoverTo(&err)
	c, err := parseConfig(text, true)
	if err != nil {
		return "", err
	}
	return c.kind(), nil
}

// newTunnel parses confText and brings up what it describes, without adding
// it to the router. Errors start with the country. resolve looks up a server's
// name; without an address from it, the tunnel waits for one (spares.go).
func (r *Router) newTunnel(country, confText string, resolve resolver) (*tunnel, error) {
	c, err := parseConfig(confText, true)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", country, err)
	}
	if c.link != nil {
		return r.newProxyTunnel(country, c.link, resolve)
	}
	return r.newWGTunnel(country, c.wg, resolve)
}

// resolver is resolveEndpoint, or noAddressYet.
type resolver = func(ctx context.Context, host string) (netip.Addr, error)

func (r *Router) newProxyTunnel(country string, l *proxylink.Link, resolve resolver) (*tunnel, error) {
	addr, err := netip.ParseAddr(l.Host)
	if err != nil {
		if addr, err = resolve(r.lifetime(), l.Host); err != nil {
			return nil, fmt.Errorf("%s: %w: %w", country, errNoAddress, proxyclient.Cause(err))
		}
	}
	client, err := proxyclient.New(l, netip.AddrPortFrom(addr, l.Port), func(f string, a ...any) {
		r.logf("[%s] "+f, append([]any{country}, a...)...)
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", country, err)
	}
	t := &tunnel{country: country, link: l, proxy: client, addr4: directAddr4, dns4: directDNS4}
	t.noAddr.Store(!addr.IsValid())
	t.pipe = newPipeTUN(directMTU, func(b []byte) { r.fromTunnel(t, b) })
	opts := proxyOpts
	opts.name, opts.dial = country, client.DialContext
	opts.failed = func(proto uint8, id stack.TransportEndpointID, err error) { r.directFailed(t, proto, id, err) }
	if t.direct, err = newDirectNet(t.pipe, []netip.Addr{linkDNS(l)}, opts, r.logf); err != nil {
		_ = t.pipe.Close() // nothing reads it yet
		client.Close()
		return nil, fmt.Errorf("%s: %w", country, err)
	}
	return t, nil
}

// relookupProxy is relookup for a proxy's name.
func (r *Router) relookupProxy(t *tunnel, first bool) {
	waiting := t.noAddr.Load()
	addrs, err := lookupHost(r.lifetime(), t.link.Host)
	if err != nil {
		if !waiting {
			r.logf("[%s] looking up its server's name again failed: %v", t.country, proxyclient.Cause(err))
		}
		return
	}
	next, why := nextAddr(addrs, t.proxy.Server().Addr())
	if !next.IsValid() {
		if first {
			r.logf("[%s] its server's name still gives the same, single address", t.country)
		}
		return
	}
	if !r.stillIn(t) {
		return
	}
	t.proxy.SetServer(netip.AddrPortFrom(next, t.link.Port))
	if waiting {
		why = foundAddr
		t.noAddr.Store(false)
	}
	r.logf("[%s] %s (%s)", t.country, why, family(next))
}

// icmp4PortUnreachable tells an app that nothing takes the UDP packet p: from
// p's destination, quoting as much of p as fits in 576 bytes, which every
// host accepts. The kernel finds the socket by the quoted packet.
func icmp4PortUnreachable(p pkt) []byte {
	const head, most = 20 + 8, 576
	quote := p.b[:min(len(p.b), most-head)]
	out := make([]byte, head+len(quote))
	out[0] = 4<<4 | 5
	binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
	out[8] = 64
	out[9] = protoICMP
	copy(out[12:], p.dst.AsSlice())
	copy(out[16:], p.src.AsSlice())
	ipv4HeaderChecksum(out[:20])
	m := out[20:]
	m[0] = 3 // destination unreachable
	m[1] = 3 // port unreachable
	copy(m[8:], quote)
	binary.BigEndian.PutUint16(m[2:], ^onesSum(m, 0))
	return out
}
