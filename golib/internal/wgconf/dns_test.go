package wgconf

import (
	"fmt"
	"testing"
)

func TestDNSServers(t *testing.T) {
	const both = "10.0.0.2, fd00::2"
	for _, c := range []struct {
		address, dns, allowed, want string
		public                      bool
	}{
		{both, "10.0.0.1, fd00::1", "0.0.0.0/0, ::/0", "[10.0.0.1 fd00::1]", false},
		{both, "10.0.0.1, 10.0.0.1, ::ffff:10.0.0.1", "0.0.0.0/0", "[10.0.0.1]", false},
		{both, "fd00::1, 10.0.0.1", "0.0.0.0/0", "[10.0.0.1]", false},
		{"fd00::2", "10.0.0.1, fd00::1", "0.0.0.0/0, ::/0", "[fd00::1]", false},
		{both, "", "0.0.0.0/0, ::/0", "[1.1.1.1]", true},
		{both, "example.com", "0.0.0.0/0", "[1.1.1.1]", true},
		{both, "192.168.1.1", "1.0.0.0/8", "[1.1.1.1]", true},
		{"fd00::2", "", "::/0", "[2606:4700:4700::1111]", true},
		{both, "10.0.0.1", "192.168.0.0/16", "[]", false},
	} {
		cfg, err := reachConf(t, c.address+"\nDNS = "+c.dns, 1420, c.allowed)
		if err != nil {
			t.Fatal(err)
		}
		got, public := cfg.DNSServers()
		if fmt.Sprint(got) != c.want || public != c.public {
			t.Errorf("%+v: %v, %v", c, got, public)
		}
	}
}
