package wgconf

import "net/netip"

// MinMTUv6 is what IPv6 needs. A tunnel with less has none.
const MinMTUv6 = 1280

var public6 = netip.MustParsePrefix("2000::/3")

// Address is the tunnel's own address of an IP version, the zero Addr if it
// can't carry that version.
func (c *Config) Address(v6 bool) netip.Addr {
	for _, a := range c.Addresses {
		if a.Is6() == v6 && (!v6 || c.MTU >= MinMTUv6) {
			return a
		}
	}
	return netip.Addr{}
}

// Reaches reports whether packets to a can go through the tunnel. WireGuard
// drops those to an address outside AllowedIPs without a word.
func (c *Config) Reaches(a netip.Addr) bool {
	if !c.Address(a.Is6()).IsValid() {
		return false
	}
	for _, p := range c.Peers {
		for _, allowed := range p.AllowedIPs {
			if allowed.Contains(a) {
				return true
			}
		}
	}
	return false
}

// PublicIPv6 reports whether the tunnel reaches IPv6 addresses on the
// internet, or some of them.
func (c *Config) PublicIPv6() bool {
	if !c.Address(true).IsValid() {
		return false
	}
	for _, p := range c.Peers {
		for _, allowed := range p.AllowedIPs {
			if allowed.Overlaps(public6) {
				return true
			}
		}
	}
	return false
}
