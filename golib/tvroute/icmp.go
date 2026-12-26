package tvroute

// ICMP and ICMPv6 errors made here for apps. The app's system finds the
// socket by the packet quoted in the error.

import (
	"encoding/binary"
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
	head, most, proto := ipv4Head, icmpv4Most, byte(protoICMP)
	if p.v6 {
		head, most, proto = ipv6Head, icmpv6MinMTU, protoICMPv6
	}
	quote := p.b[:min(len(p.b), most-head-icmpHead)]
	out := make([]byte, head+icmpHead+len(quote))
	m := out[head:]
	m[0], m[1] = typ, code
	binary.BigEndian.PutUint32(m[4:], uint32(mtu)) // #nosec G115 -- an MTU; IPv4 has it in the last two bytes
	copy(m[icmpHead:], quote)
	sum := uint32(onesSum(m, 0))
	if p.v6 {
		out[0] = 6 << 4
		binary.BigEndian.PutUint16(out[4:], uint16(len(m))) // #nosec G115 -- below most
		out[6], out[7] = proto, icmpHop
		copy(out[8:], p.dst.AsSlice())
		copy(out[24:], p.src.AsSlice())
		sum += uint32(onesSum(slices.Concat(out[8:40], []byte{0, 0, out[4], out[5], 0, 0, 0, proto}), 0))
	} else {
		out[0] = 4<<4 | 5
		binary.BigEndian.PutUint16(out[2:], uint16(len(out))) // #nosec G115 -- at most most
		out[8], out[9] = icmpHop, proto
		copy(out[12:], p.dst.AsSlice())
		copy(out[16:], p.src.AsSlice())
		ipv4HeaderChecksum(out[:ipv4Head])
	}
	binary.BigEndian.PutUint16(m[2:], ^onesSum(nil, sum))
	return out
}

// tell sends an ICMP error to an app of t, if there haven't been too many.
func (r *Router) tell(t *tunnel, b []byte) {
	if b != nil && t.icmp.take(time.Now()) {
		r.writeHost(b)
	}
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
