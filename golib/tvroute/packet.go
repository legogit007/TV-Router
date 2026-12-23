package tvroute

import (
	"encoding/binary"
	"net/netip"
)

// IP protocol numbers (RFC 790 / IANA). These match the IPPROTO_TCP and
// IPPROTO_UDP values that ConnectivityManager.getConnectionOwnerUid accepts.
const (
	protoTCP = 6
	protoUDP = 17
)

// pkt is a parsed view of one IP packet. Only TCP and UDP over IPv4 or IPv6
// (with no IPv6 extension headers) are handled; everything else is dropped,
// because getConnectionOwnerUid only supports TCP and UDP.
type pkt struct {
	b        []byte
	v6       bool
	proto    uint8
	src, dst netip.Addr
	sport    uint16
	dport    uint16
	l4       int // offset of the TCP/UDP header
}

// parse returns ok=false for anything that isn't a complete, unfragmented
// (or first-fragment) TCP/UDP packet.
func parse(b []byte) (p pkt, ok bool) {
	if len(b) < 1 {
		return p, false
	}
	p.b = b
	switch b[0] >> 4 {
	case 4: // RFC 791
		if len(b) < 20 {
			return p, false
		}
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl {
			return p, false
		}
		if int(binary.BigEndian.Uint16(b[2:4])) != len(b) {
			return p, false
		}
		if binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
			return p, false // non-first fragment: no ports to route by
		}
		p.proto = b[9]
		p.src = netip.AddrFrom4([4]byte(b[12:16]))
		p.dst = netip.AddrFrom4([4]byte(b[16:20]))
		p.l4 = ihl
	case 6: // RFC 8200
		if len(b) < 40 {
			return p, false
		}
		if int(binary.BigEndian.Uint16(b[4:6]))+40 != len(b) {
			return p, false
		}
		p.v6 = true
		p.proto = b[6] // next header; extension headers are not followed
		p.src = netip.AddrFrom16([16]byte(b[8:24]))
		p.dst = netip.AddrFrom16([16]byte(b[24:40]))
		p.l4 = 40
	default:
		return p, false
	}
	switch p.proto {
	case protoTCP:
		if len(b) < p.l4+20 {
			return p, false
		}
	case protoUDP:
		if len(b) < p.l4+8 {
			return p, false
		}
	default:
		return p, false
	}
	p.sport = binary.BigEndian.Uint16(b[p.l4 : p.l4+2])
	p.dport = binary.BigEndian.Uint16(b[p.l4+2 : p.l4+4])
	return p, true
}

const protoICMP = 1

// parseUnreachable reads an ICMP or ICMPv6 "destination unreachable" and
// returns the app connection it is about, as fromTunnel's flow key.
// tunnelAddr is the address the error came to, which is also the one the
// quoted packet was sent from. "Packet too big" is left out: that
// connection goes on with smaller packets.
func parseUnreachable(b []byte) (key flowKey, tunnelAddr netip.Addr, ok bool) {
	proto, _, dst, msg, ok := ipHeader(b)
	if !ok || len(msg) < 8 {
		return key, tunnelAddr, false
	}
	v6 := dst.Is6()
	switch {
	case !v6 && proto == protoICMP && msg[0] == 3 && msg[1] != 4:
	case v6 && proto == protoICMPv6 && msg[0] == 1:
	default:
		return key, tunnelAddr, false
	}
	// The quoted packet is cut short, so parse would refuse it.
	proto, src, remote, l4, ok := ipHeader(msg[8:])
	if !ok || src != dst || len(l4) < 4 || (proto != protoTCP && proto != protoUDP) {
		return key, tunnelAddr, false
	}
	return flowKey{proto, binary.BigEndian.Uint16(l4), remote, binary.BigEndian.Uint16(l4[2:])}, dst, true
}

// ipHeader splits an IP packet, which may be cut short after its header. It
// refuses all but the first fragment: the others have no transport header.
func ipHeader(b []byte) (proto uint8, src, dst netip.Addr, rest []byte, ok bool) {
	switch {
	case len(b) >= 20 && b[0]>>4 == 4:
		ihl := int(b[0]&0x0f) * 4
		if ihl < 20 || len(b) < ihl || binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
			return 0, src, dst, nil, false
		}
		return b[9], netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20])), b[ihl:], true
	case len(b) >= 40 && b[0]>>4 == 6:
		return b[6], netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40])), b[40:], true
	}
	return 0, src, dst, nil, false
}

func (p *pkt) l4ChecksumOffset() int {
	if p.proto == protoTCP {
		return p.l4 + 16 // RFC 9293 section 3.1
	}
	return p.l4 + 6 // RFC 768
}

// setSrc and setDst rewrite an address in place and patch the IPv4 header
// checksum and the TCP/UDP checksum (whose pseudo-header covers addresses).
// The new address must be the same family as the packet.
func (p *pkt) setSrc(a netip.Addr) { p.setAddr(true, a) }
func (p *pkt) setDst(a netip.Addr) { p.setAddr(false, a) }

func (p *pkt) setAddr(src bool, a netip.Addr) {
	var off int
	switch {
	case !p.v6 && src:
		off = 12
	case !p.v6:
		off = 16
	case src:
		off = 8
	default:
		off = 24
	}
	n := 4
	if p.v6 {
		n = 16
	}
	field := p.b[off : off+n]
	var old [16]byte
	copy(old[:], field)
	newb := a.AsSlice()

	csOff := p.l4ChecksumOffset()
	cs := binary.BigEndian.Uint16(p.b[csOff:])
	// RFC 768: an IPv4 UDP checksum of zero means "not computed"; leave it.
	if p.proto != protoUDP || p.v6 || cs != 0 {
		cs = csumUpdate(cs, old[:n], newb)
		if p.proto == protoUDP && cs == 0 {
			cs = 0xffff // RFC 768: a computed zero is sent as all ones
		}
		binary.BigEndian.PutUint16(p.b[csOff:], cs)
	}
	copy(field, newb)
	if !p.v6 {
		ipv4HeaderChecksum(p.b[:p.l4])
	}
	if src {
		p.src = a
	} else {
		p.dst = a
	}
}

// csumUpdate applies RFC 1624 eqn. 3: HC' = ~(~HC + ~m + m'), summed over the
// 16-bit words of the changed field.
func csumUpdate(hc uint16, oldField, newField []byte) uint16 {
	sum := uint32(^hc)
	for i := 0; i+1 < len(oldField); i += 2 {
		sum += uint32(^binary.BigEndian.Uint16(oldField[i:]))
		sum += uint32(binary.BigEndian.Uint16(newField[i:]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ipv4HeaderChecksum recomputes the header checksum (RFC 791, RFC 1071).
func ipv4HeaderChecksum(h []byte) {
	h[10], h[11] = 0, 0
	binary.BigEndian.PutUint16(h[10:], ^onesSum(h, 0))
}

func onesSum(b []byte, initial uint32) uint16 {
	sum := initial
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum)
}

// tcpReset builds the RST a closed port sends in reply to segment p
// (RFC 9293 section 3.10.7.1): if p has ACK, the RST takes its sequence
// number from p's ACK field; otherwise it has sequence 0 and acknowledges
// everything p occupied. Returns nil for RST segments (never answer a RST).
func tcpReset(p pkt) []byte {
	h := p.b[p.l4:]
	flags := h[13]
	const fin, syn, rst, ack = 0x01, 0x02, 0x04, 0x10
	if flags&rst != 0 {
		return nil
	}
	dataOff := int(h[12]>>4) * 4
	if dataOff < 20 || dataOff > len(h) {
		return nil
	}
	segLen := uint32(len(h) - dataOff)
	if flags&syn != 0 {
		segLen++
	}
	if flags&fin != 0 {
		segLen++
	}
	var seq, ackNum uint32
	var outFlags byte = rst
	if flags&ack != 0 {
		seq = binary.BigEndian.Uint32(h[8:12])
	} else {
		ackNum = binary.BigEndian.Uint32(h[4:8]) + segLen
		outFlags |= ack
	}

	hl := 20
	if p.v6 {
		hl = 40
	}
	out := make([]byte, hl+20)
	if p.v6 {
		out[0] = 6 << 4
		binary.BigEndian.PutUint16(out[4:], 20)
		out[6] = protoTCP
		out[7] = 64
		copy(out[8:], p.dst.AsSlice())
		copy(out[24:], p.src.AsSlice())
	} else {
		out[0] = 4<<4 | 5
		binary.BigEndian.PutUint16(out[2:], uint16(len(out)))
		out[8] = 64
		out[9] = protoTCP
		copy(out[12:], p.dst.AsSlice())
		copy(out[16:], p.src.AsSlice())
		ipv4HeaderChecksum(out[:20])
	}
	t := out[hl:]
	binary.BigEndian.PutUint16(t[0:], p.dport)
	binary.BigEndian.PutUint16(t[2:], p.sport)
	binary.BigEndian.PutUint32(t[4:], seq)
	binary.BigEndian.PutUint32(t[8:], ackNum)
	t[12] = 5 << 4
	t[13] = outFlags

	// Checksum over the pseudo-header and segment.
	var ph []byte
	ph = append(ph, p.dst.AsSlice()...)
	ph = append(ph, p.src.AsSlice()...)
	if p.v6 {
		ph = append(ph, 0, 0, 0, 20, 0, 0, 0, protoTCP)
	} else {
		ph = append(ph, 0, protoTCP, 0, 20)
	}
	sum := uint32(onesSum(ph, 0)) + uint32(onesSum(t, 0))
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(t[16:], ^uint16(sum))
	return out
}
