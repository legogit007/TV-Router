package tvroute

// Tunnels with a small MTU.
//
// The VPN interface has one MTU for all countries, and 1280 at least: IPv6
// needs that much, and Android refuses an interface with less. So a tunnel
// may carry less than the interface, and then sees to it itself.

import (
	"encoding/binary"
	"net/netip"
)

var broadcast4 = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// fits reports whether t can carry p, which came in one piece. If not,
// refusal tells the app to send less at once. An IPv4 packet that may be
// split fits, because send splits it.
func (t *tunnel) fits(p pkt) (refusal []byte, ok bool) {
	switch {
	case t.cfg == nil || len(p.b) <= t.cfg.MTU:
		return nil, true
	case p.v6:
		return icmpError(p, icmpv6TooBig, 0, t.cfg.MTU), false
	case binary.BigEndian.Uint16(p.b[6:])&dontFrag4 != 0:
		return icmpError(p, icmpUnreachable, icmpTooBig, t.cfg.MTU), false
	}
	return nil, true
}

// clampMSS lowers the largest segment that a SYN or SYN-ACK asks for to what
// fits in mtu, so that neither side sends more.
func clampMSS(p pkt, mtu int) {
	if p.proto != protoTCP || p.b[p.l4+13]&tcpSYN == 0 {
		return
	}
	most := uint16(mtu - ipv6Head - 20) // #nosec G115 -- an MTU is 576 to 65535
	if !p.v6 {
		most = uint16(mtu - ipv4Head - 20) // #nosec G115 -- as above
	}
	end := min(p.l4+int(p.b[p.l4+12]>>4)*4, len(p.b))
	for i := p.l4 + 20; i < end; {
		switch p.b[i] {
		case 0: // the end
			return
		case 1: // padding
			i++
			continue
		}
		if i+1 >= end || p.b[i+1] < 2 || i+int(p.b[i+1]) > end {
			return
		}
		if p.b[i] == 2 && p.b[i+1] == 4 {
			p.lower16(i+2, most)
			return
		}
		i += int(p.b[i+1])
	}
}

// lower16 lowers the number at offset i of the TCP header to most, and
// corrects the checksum, whose words may start in the middle of the number.
func (p *pkt) lower16(i int, most uint16) {
	if binary.BigEndian.Uint16(p.b[i:]) <= most {
		return
	}
	from := i - (i-p.l4)%2
	words := p.b[from : from+2+2*((i-p.l4)%2)]
	var old [4]byte
	copy(old[:], words)
	binary.BigEndian.PutUint16(p.b[i:], most)
	cs := p.b[p.l4ChecksumOffset():]
	binary.BigEndian.PutUint16(cs, csumUpdate(binary.BigEndian.Uint16(cs), old[:len(words)], words))
}
