package wgconf

import (
	"net/netip"
	"testing"
)

func TestInternetPeer(t *testing.T) {
	for name, c := range map[string]struct {
		ips  [][]string // of each peer
		want string
	}{
		"one":                {[][]string{{"10.0.0.0/8"}}, "0"},
		"first":              {[][]string{{"0.0.0.0/0", "::/0"}, {"10.9.0.0/24"}}, "0"},
		"last":               {[][]string{{"10.9.0.0/24"}, {"0.0.0.0/0"}}, "1"},
		"halves":             {[][]string{{"192.168.0.0/16"}, {"0.0.0.0/1", "128.0.0.0/1"}}, "1"},
		"IPv4 before IPv6":   {[][]string{{"0.0.0.0/0"}, {"::/0"}}, "0"},
		"IPv6 only":          {[][]string{{"fd00::/8"}, {"::/0"}}, "1"},
		"IPv4 at home only":  {[][]string{{"10.9.0.5/32"}, {"::/0"}}, "1"},
		"public IPv6 only":   {[][]string{{"2000::/3"}, {"10.0.0.0/8"}}, "0"},
		"the later wins":     {[][]string{{"0.0.0.0/0"}, {"0.0.0.0/0"}}, "1"},
		"a peer without any": {[][]string{{}, {"10.9.0.0/24"}}, "1"},
	} {
		cfg := &Config{}
		for i, ips := range c.ips {
			p := Peer{PublicKeyHex: string(rune('0' + i))}
			for _, s := range ips {
				p.AllowedIPs = append(p.AllowedIPs, netip.MustParsePrefix(s))
			}
			cfg.Peers = append(cfg.Peers, p)
		}
		if got := cfg.InternetPeer(); got != c.want {
			t.Errorf("%s: peer %s, want %s", name, got, c.want)
		}
	}
	if got := (&Config{}).InternetPeer(); got != "" {
		t.Errorf("no peers: %q", got)
	}
}
