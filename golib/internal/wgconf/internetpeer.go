package wgconf

import "net/netip"

// InternetPeer is the public key (hex) of the peer that carries internet
// traffic: the one with all of IPv4 or half of it, else the one with all
// public IPv6, else the one with the widest AllowedIPs. Of equals it is the
// last, as in WireGuard, where a later peer takes over an address range. ""
// without peers.
func (c *Config) InternetPeer() (publicKeyHex string) {
	const none = 1000
	best := none
	for _, p := range c.Peers {
		rank := none
		for _, ip := range p.AllowedIPs {
			rank = min(rank, internetRank(ip))
		}
		if rank <= best {
			best, publicKeyHex = rank, p.PublicKeyHex
		}
	}
	return publicKeyHex
}

// internetRank is lower the more of the internet ip covers.
func internetRank(ip netip.Prefix) int {
	bits := ip.Bits()
	switch v4 := ip.Addr().Is4(); {
	case v4 && bits <= 1:
		return bits
	case !v4 && bits <= 3: // 2000::/3 is all of public IPv6
		return 10 + bits
	case v4:
		return 100 + bits
	}
	return 200 + bits
}
