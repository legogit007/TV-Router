package wgconf

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func reachConf(t *testing.T, address string, mtu int, allowed string) (*Config, error) {
	t.Helper()
	key := strings.Repeat("A", 43) + "="
	return Parse(fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nMTU = %d\n[Peer]\nPublicKey = %s\nEndpoint = 192.0.2.1:51820\nAllowedIPs = %s\n",
		key, address, mtu, key, allowed))
}

func TestWhatATunnelReaches(t *testing.T) {
	const both = "10.0.0.2/32, fd00::2/128"
	for _, c := range []struct {
		address string
		mtu     int
		allowed string
		reached string // of the addresses below
		ipv6    bool
	}{
		{both, 1420, "0.0.0.0/0, ::/0", "1.1.1.1 10.9.9.9 2606:4700::1111 fd00::9", true},
		{both, 1420, "0.0.0.0/0", "1.1.1.1 10.9.9.9", false},
		{both, 1279, "0.0.0.0/0, ::/0", "1.1.1.1 10.9.9.9", false},
		{both, 1420, "0.0.0.0/0, fd00::/8", "1.1.1.1 10.9.9.9 fd00::9", false},
		{both, 1420, "10.0.0.0/8, 2606:4700::/32", "10.9.9.9 2606:4700::1111", true},
		{both, 1420, "0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1", "1.1.1.1 10.9.9.9 2606:4700::1111 fd00::9", true},
		{both, 1420, "", "", false},
		{"10.0.0.2", 1420, "0.0.0.0/0, ::/0", "1.1.1.1 10.9.9.9", false},
		{"fd00::2", 1420, "0.0.0.0/0, ::/0", "2606:4700::1111 fd00::9", true},
	} {
		cfg, err := reachConf(t, c.address, c.mtu, c.allowed)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, a := range []string{"1.1.1.1", "10.9.9.9", "2606:4700::1111", "fd00::9"} {
			if cfg.Reaches(netip.MustParseAddr(a)) {
				got = append(got, a)
			}
		}
		if strings.Join(got, " ") != c.reached || cfg.PublicIPv6() != c.ipv6 {
			t.Errorf("%+v: reaches %v, public IPv6 %v", c, got, cfg.PublicIPv6())
		}
	}
}

// Such a tunnel can't carry anything: IPv6 needs 1280.
func TestIPv6OnlyNeedsMTU1280(t *testing.T) {
	if _, err := reachConf(t, "fd00::2", 1279, "::/0"); err == nil || !strings.Contains(err.Error(), "1280") {
		t.Errorf("error %v", err)
	}
	for _, c := range []struct {
		address string
		mtu     int
	}{{"fd00::2", 1280}, {"fd00::2, 10.0.0.2", 1279}} {
		if _, err := reachConf(t, c.address, c.mtu, "::/0"); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

// A config that was stored before such ones were refused must not make a
// backup useless. It is refused when it is used.
func TestStoredConfigThatCarriesNothing(t *testing.T) {
	conf := "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=\nAddress = 2001:db8:1::2/128\nMTU = 1200\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI=\nEndpoint = 192.0.2.1:1\nAllowedIPs = ::/0\n"
	if _, err := Parse(conf); err == nil {
		t.Error("a new one was taken")
	}
	c, err := ParseStored(conf)
	if err != nil {
		t.Fatal(err)
	}
	if c.Usable() == nil {
		t.Error("said to be usable")
	}
}
