package wgconf

import (
	"net/netip"
	"slices"
)

// Cloudflare's, for a config without a DNS server that the tunnel reaches.
// Proxy countries use the first of them too.
var publicDNS = []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("2606:4700:4700::1111")}

// DNSServers are the DNS servers for what goes through the tunnel, in the
// config's order. Those that it can't reach are left out. public tells that
// none is left and a public one takes their place. That one is asked through
// the tunnel too, so there is none if it can't be reached either.
func (c *Config) DNSServers() (servers []netip.Addr, public bool) {
	for _, a := range c.DNS {
		if a = a.Unmap().WithZone(""); c.Reaches(a) && !slices.Contains(servers, a) {
			servers = append(servers, a)
		}
	}
	if len(servers) > 0 {
		return servers, false
	}
	for _, a := range publicDNS {
		if c.Reaches(a) {
			return []netip.Addr{a}, true
		}
	}
	return nil, false
}
