package tvroute

// IPv6 for apps whose tunnel has none.
//
// The VPN interface always carries an IPv6 address and a ::/0 route, so
// Android tells every routed app that IPv6 works. When an app's country
// config has no IPv6 address, those packets can't go anywhere. Before
// 0.10.3 they were dropped silently, so an app that tried IPv6 first waited
// for a connect timeout before falling back to IPv4. Now:
//   - AAAA lookups get NOERROR with no records (RFC 2308 "NODATA"), so the
//     app never learns an IPv6 address to try;
//   - an IPv6 packet that still arrives (hard-coded address, cached answer)
//     is refused at once: TCP with a RST, UDP with ICMPv6 "no route to
//     destination" (RFC 4443 3.1, code 0).
// Nothing is sent outside the VPN in either case.

import (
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

// refuseV6 builds the immediate refusal for an IPv6 packet the app's tunnel
// can't carry: a TCP RST, or an ICMPv6 destination unreachable for UDP.
func refuseV6(p pkt) []byte {
	if !p.v6 {
		return nil
	}
	if p.proto == protoTCP {
		return tcpReset(p)
	}
	return icmpError(p, icmpv6Unreachable, icmpv6NoRoute, 0)
}
