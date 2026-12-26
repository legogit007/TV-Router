package tvroute

// Addresses that an app's tunnel can't reach, and IPv6 for apps whose tunnel
// has none.
//
// The VPN interface always carries an IPv6 address and a ::/0 route, so
// Android tells every routed app that IPv6 works. When an app's country
// config has no IPv6 address, those packets can't go anywhere. Before
// 0.10.3 they were dropped silently, so an app that tried IPv6 first waited
// for a connect timeout before falling back to IPv4. Now:
//   - AAAA lookups get NOERROR with no records (RFC 2308 "NODATA"), so the
//     app never learns an IPv6 address to try;
//   - an IPv6 packet that still arrives (hard-coded address, cached answer)
//     is refused at once: TCP with a RST, UDP with "port unreachable", the
//     one ICMP error that Android tells every connected UDP socket about.
//
// The same refusal goes for an address outside the config's AllowedIPs, and
// for IPv4 in a tunnel with only an IPv6 address.
// Nothing is sent outside the VPN in either case.

import (
	"net/netip"
	"slices"

	"github.com/legogit007/tv-router/golib/filter"
)

// noAAAA answers a UDP DNS query for AAAA (class IN) with NODATA from the
// address the app asked. Anything else returns nil (not handled).
func noAAAA(p pkt) []byte {
	if p.proto != protoUDP || len(p.b) < p.l4+8 {
		return nil
	}
	payload := p.b[p.l4+8:]
	q, ok := filter.ParseQuery(payload)
	if !ok || q.Type != filter.TypeAAAA || q.Class != 1 {
		return nil
	}
	return buildUDP(p.dst, p.src, p.dport, p.sport, filter.Answer(payload, q, filter.NoData))
}

// refuse tells an app of t at once that nothing takes its packet p.
func (r *Router) refuse(f *flow, p pkt) {
	if p.proto != protoTCP {
		r.tell(f, 1, portClosed(p))
	} else if rst := tcpReset(p); rst != nil {
		r.writeHost(rst)
	}
}

// reaches reports whether packets to a can go through t.
func (t *tunnel) reaches(a netip.Addr) bool {
	if a.Is6() && !t.addr6.IsValid() || a.Is4() && !t.addr4.IsValid() {
		return false
	}
	return t.cfg == nil || t.cfg.Reaches(a)
}

// hasIPv6 reports whether t's apps can use IPv6 on the internet.
func (t *tunnel) hasIPv6() bool {
	return t.addr6.IsValid() && (t.cfg == nil || t.cfg.PublicIPv6())
}

// someIPv6 reports whether they can use IPv6 for some addresses, but none on
// the internet: a private network's, say.
func (t *tunnel) someIPv6() bool {
	return t.cfg != nil && t.addr6.IsValid() && !t.cfg.PublicIPv6() && t.cfg.AnyIPv6()
}

// uselessAAAA is "no IPv6 address" in place of answer p if the tunnel reaches
// none of its IPv6 addresses, else nil.
func (t *tunnel) uselessAAAA(p pkt) []byte {
	payload := p.b[p.l4+8:]
	resp, ok := filter.ParseResponse(payload)
	if !ok || resp.Q.Type != filter.TypeAAAA || len(resp.Addrs) == 0 || slices.ContainsFunc(resp.Addrs, t.reaches) {
		return nil
	}
	resp.Q.RD = true
	return buildUDP(p.src, p.dst, p.sport, p.dport, filter.Answer(payload, resp.Q, filter.NoData))
}
