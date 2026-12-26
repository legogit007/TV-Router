package tvroute

// ICMP and ICMPv6 errors for apps: those made here, and those that come
// through a WireGuard tunnel. The app's system finds the socket by the packet
// quoted in the error.

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/legogit007/tv-router/golib/internal/wgconf"
)

const (
	protoICMP   = 1
	protoICMPv6 = 58

	icmpUnreachable    = 3
	icmpPortClosed     = 3 // codes of icmpUnreachable
	icmpTooBig         = 4
	icmpHostGone       = 1
	icmpv6Unreachable  = 1
	icmpv6PortClosed   = 4
	icmpv6TooBig       = 2
	icmpv6MinMTU       = wgconf.MinMTUv6 // an ICMPv6 error must not be larger
	icmpv4Most         = 576             // every host takes this much
	icmpBurst, icmpHz  = 100, 100
	icmpHead, icmpHop  = 8, 64
	ipv4Head, ipv6Head = 20, 40
)

// icmpError builds an error about packet p, from p's destination to its
// source. mtu is for "too big" alone. nil for multicast and broadcast, which
// must not be answered with errors.
func icmpError(p pkt, typ, code uint8, mtu int) []byte {
	if p.dst.IsMulticast() || p.dst == broadcast4 {
		return nil
	}
	return icmpMessage(p.dst, p.src, typ, code, mtu, p.b)
}

// portClosed is the error that Android tells every connected UDP socket about.
func portClosed(p pkt) []byte {
	if p.v6 {
		return icmpError(p, icmpv6Unreachable, icmpv6PortClosed, 0)
	}
	return icmpError(p, icmpUnreachable, icmpPortClosed, 0)
}

// icmpMessage quotes as much of a packet as fits.
func icmpMessage(from, to netip.Addr, typ, code uint8, mtu int, quote []byte) []byte {
	head, most, proto := ipv4Head, icmpv4Most, byte(protoICMP)
	if to.Is6() {
		head, most, proto = ipv6Head, icmpv6MinMTU, protoICMPv6
	}
	quote = quote[:min(len(quote), most-head-icmpHead)]
	out := make([]byte, head+icmpHead+len(quote))
	m := out[head:]
	m[0], m[1] = typ, code
	binary.BigEndian.PutUint32(m[4:], uint32(mtu)) // #nosec G115 -- an MTU; IPv4 has it in the last two bytes
	copy(m[icmpHead:], quote)
	if to.Is6() {
		out[0] = 6 << 4
		binary.BigEndian.PutUint16(out[4:], uint16(len(m))) // #nosec G115 -- below most
		out[6], out[7] = proto, icmpHop
		copy(out[8:], from.AsSlice())
		copy(out[24:], to.AsSlice())
	} else {
		out[0] = 4<<4 | 5
		binary.BigEndian.PutUint16(out[2:], uint16(len(out))) // #nosec G115 -- at most most
		out[8], out[9] = icmpHop, proto
		copy(out[12:], from.AsSlice())
		copy(out[16:], to.AsSlice())
		ipv4HeaderChecksum(out[:ipv4Head])
	}
	binary.BigEndian.PutUint16(m[2:], ^icmpSum(out, m))
	return out
}

// icmpSum adds up message m of packet b, all ones if its checksum is right.
func icmpSum(b, m []byte) uint16 {
	var pseudo uint32
	if b[0]>>4 == 6 {
		pseudo = uint32(onesSum(slices.Concat(b[8:40], []byte{0, 0, b[4], b[5], 0, 0, 0, protoICMPv6}), 0))
	}
	return onesSum(m, pseudo)
}

// icmpFromTunnel handles what comes through t and is neither TCP nor UDP. An
// error about a packet that t sent for an app goes on to that app, which
// otherwise waits for an answer, or keeps sending more than the path takes.
// It must match a connection in use, or it could be anyone's guess.
//
// The app's system looks for its own packet in the error, so the addresses in
// the quote are put back too. The connection isn't touched: the error may be
// wrong or forged, and the app's system knows how to judge it.
func (r *Router) icmpFromTunnel(t *tunnel, b []byte) {
	proto, from, to, m, ok := ipHeader(b)
	if !ok || len(m) < icmpHead || (to != t.addr4 && to != t.addr6) || icmpSum(b, m) != 0xffff {
		return
	}
	tooBig := false
	switch v6 := to.Is6(); {
	case !v6 && proto == protoICMP && m[0] == icmpUnreachable:
		tooBig = m[1] == icmpTooBig
	case v6 && proto == protoICMPv6 && m[0] == icmpv6Unreachable:
	case v6 && proto == protoICMPv6 && m[0] == icmpv6TooBig:
		tooBig = true
	default:
		return
	}
	quote := slices.Clone(m[icmpHead:])
	proto, src, remote, l4, ok := ipHeader(quote)
	if !ok || src != to || len(l4) < 8 || (proto != protoTCP && proto != protoUDP) {
		return
	}
	f, known := r.quoted(t, proto, remote, l4, tooBig)
	if f == nil {
		return
	}
	if !tooBig {
		r.ab.conns.unreachable(f.conn)
	}
	if t.cfg == nil {
		return
	}
	mtu := 0
	if tooBig {
		if mtu, ok = usableMTU(m, quote); !ok {
			return
		}
	}
	host, typ, code := hostV4, m[0], m[1]
	if to.Is6() {
		host = hostV6
	}
	if from == remote {
		from = known
	}
	if known.Is4() && to.Is6() { // a DNS server with IPv6 (tunneldns.go)
		from, host = known, hostV4
		typ, code = icmpUnreachable, icmpHostGone
		switch {
		case tooBig:
			code, mtu = icmpTooBig, mtu-(ipv6Head-ipv4Head)
		case m[1] == icmpv6PortClosed:
			code = icmpPortClosed
		}
	}
	r.tell(f, lookupsAfter, icmpMessage(from, host, typ, code, mtu, requote(quote, l4, proto, host, known)))
}

// quoted finds the flow of a packet that t sent to remote, and the address
// that the app knows remote by. A question to a DNS server that isn't there
// ends here, and the next server is asked.
func (r *Router) quoted(t *tunnel, proto uint8, remote netip.Addr, l4 []byte, tooBig bool) (*flow, netip.Addr) {
	key := flowKey{proto, binary.BigEndian.Uint16(l4), remote, binary.BigEndian.Uint16(l4[2:])}
	one := remote == t.dns4
	several := t.names != nil && slices.Contains(t.names.addrs, remote)
	if key.rport == 53 && (one || several) {
		if several && proto == protoUDP && !tooBig {
			t.names.unreachable(remote, l4)
		}
		redirected := key
		redirected.remote = dnsV4
		r.mu.Lock()
		f := r.flows[redirected]
		r.mu.Unlock()
		if f != nil && f.t == t && f.dnsRedir {
			if several && (proto == protoUDP || t.names.addrs[t.names.serverOf(f)] != remote) {
				return nil, remote
			}
			if several && !tooBig && t.names.another(f) {
				return nil, remote // the app's system repeats its first packet
			}
			return f, dnsV4
		}
	}
	r.mu.Lock()
	f := r.flows[key]
	r.mu.Unlock()
	if f == nil || f.t != t {
		return nil, remote
	}
	return f, remote
}

// usableMTU is the packet size that "too big" message m asks for. Not ok if it
// makes no sense: not less than what was sent, or too little for IPv6. For
// IPv4, Linux needs the true value: below its minimum it lets routers split
// the packets.
func usableMTU(m, quote []byte) (mtu int, ok bool) {
	if quote[0]>>4 == 6 {
		sent := ipv6Head + int(binary.BigEndian.Uint16(quote[4:]))
		mtu = int(min(binary.BigEndian.Uint32(m[4:]), maxIPData))
		return mtu, mtu >= icmpv6MinMTU && mtu < sent
	}
	mtu = int(binary.BigEndian.Uint16(m[6:]))
	return mtu, mtu < int(binary.BigEndian.Uint16(quote[2:]))
}

// requote gives a quoted packet the addresses it had when the app sent it. l4
// is its part from the TCP or UDP header on, cut short.
func requote(quote, l4 []byte, proto uint8, src, dst netip.Addr) []byte {
	at, n := 12, 4
	if quote[0]>>4 == 6 {
		at, n = 8, 16
	}
	was, is := slices.Clone(quote[at:at+2*n]), slices.Concat(src.AsSlice(), dst.AsSlice())
	sum := 6
	if proto == protoTCP {
		sum = 16
	}
	if len(l4) >= sum+2 {
		if cs := binary.BigEndian.Uint16(l4[sum:]); cs != 0 || proto == protoTCP {
			cs = csumMove(cs, was, is)
			if cs == 0 && proto == protoUDP {
				cs = 0xffff
			}
			binary.BigEndian.PutUint16(l4[sum:], cs)
		}
	}
	if len(was) == len(is) {
		copy(quote[at:], is)
		if src.Is4() {
			ipv4HeaderChecksum(quote[:len(quote)-len(l4)])
		}
		return quote
	}
	out := make([]byte, ipv4Head, ipv4Head+len(l4))
	out[0], out[8], out[9] = 4<<4|5, quote[7], proto
	extra := len(quote) - len(l4) - ipv6Head                                                            // a Fragment header
	binary.BigEndian.PutUint16(out[2:], uint16(int(binary.BigEndian.Uint16(quote[4:]))-extra+ipv4Head)) // #nosec G115 -- a quoted length
	binary.BigEndian.PutUint16(out[6:], dontFrag4)
	copy(out[12:], is)
	ipv4HeaderChecksum(out)
	return append(out, l4...)
}

// tell sends an ICMP error to the app of flow f, unless b is nil or the app has
// had enough of them. Most errors end the app's socket, and the port may be
// another app's next, so the owner of the next lookups packets is looked up. For
// what TV Router refuses itself, 1 is enough: nothing goes out.
func (r *Router) tell(f *flow, lookups int32, b []byte) {
	if b == nil || !f.st.icmp.take(time.Now()) {
		return
	}
	if !isTooBig(b) {
		f.mayEnd(lookups)
	}
	r.writeHost(b)
}

func isTooBig(b []byte) bool {
	if b[0]>>4 == 6 {
		return b[ipv6Head] == icmpv6TooBig
	}
	return b[ipv4Head+1] == icmpTooBig
}

// bucket allows icmpBurst at once and icmpHz a second. The zero value is full.
type bucket struct {
	mu   sync.Mutex
	used float64
	last time.Time
}

func (k *bucket) take(now time.Time) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.used = max(0, k.used-now.Sub(k.last).Seconds()*icmpHz)
	k.last = now
	if k.used > icmpBurst-1 {
		return false
	}
	k.used++
	return true
}
