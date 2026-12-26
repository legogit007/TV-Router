package tvroute

import (
	"encoding/binary"
	"fmt"
	"strings"
	"testing"

	"github.com/legogit007/tv-router/golib/filter"
)

func reachRouter(t *testing.T, address, allowed string) (*Router, *hostCapture, *lineLog) {
	t.Helper()
	priv, _, _, _ := genKey(t)
	_, pub, _, _ := genKey(t)
	lines := &lineLog{}
	r := NewRouter(lines, &countingOwner{uid: 10001})
	t.Cleanup(r.Stop)
	if err := r.AddTunnel("UK", fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = 10.2.0.1\n\n"+
		"[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:1\nAllowedIPs = %s\n", priv, address, pub, allowed)); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10001=UK"); err != nil {
		t.Fatal(err)
	}
	h := &hostCapture{}
	r.host = h
	return r, h, lines
}

// An address outside AllowedIPs, or of an IP version the tunnel has no address
// for, is refused at once: WireGuard would drop the packets without a word.
func TestUnreachableAddressesAreRefused(t *testing.T) {
	const both = "10.2.0.2/32, 2001:db8:1::2/128"
	for _, c := range []struct {
		name, address, allowed string
		v6, refused            bool
	}{
		{"IPv6 address, IPv4 allowed", both, "0.0.0.0/0", true, true},
		{"the same, IPv4", both, "0.0.0.0/0", false, false},
		{"both allowed", both, "0.0.0.0/0, ::/0", true, false},
		{"part of IPv4 allowed", both, "10.0.0.0/8", false, true},
		{"only an IPv6 address, IPv4", "2001:db8:1::2", "0.0.0.0/0, ::/0", false, true},
		{"only an IPv6 address, IPv6", "2001:db8:1::2", "0.0.0.0/0, ::/0", true, false},
	} {
		r, h, _ := reachRouter(t, c.address, c.allowed)
		app, server := ends(c.v6)
		syn := buildPacket(t, c.v6, protoTCP, app, server, 41000, 443, nil)
		p, _ := parse(syn)
		syn[p.l4+13] = tcpSYN
		r.fromApps(syn)
		r.fromApps(buildPacket(t, c.v6, protoUDP, app, server, 41001, 443, []byte("x")))
		got := h.take()
		if !c.refused {
			if len(got) != 0 {
				t.Errorf("%s: refused", c.name)
			}
			continue
		}
		if len(got) != 2 {
			t.Errorf("%s: %d answers, want 2", c.name, len(got))
			continue
		}
		if p, ok := parse(got[0]); !ok || p.proto != protoTCP || p.b[p.l4+13]&tcpRST == 0 {
			t.Errorf("%s: no RST", c.name)
		}
		// Linux tells a UDP socket about "port unreachable", not about "no route".
		at, want := ipv4Head, [2]byte{icmpUnreachable, icmpPortClosed}
		if c.v6 {
			at, want = ipv6Head, [2]byte{icmpv6Unreachable, icmpv6PortClosed}
		}
		if [2]byte(got[1][at:at+2]) != want {
			t.Errorf("%s: ICMP %x", c.name, got[1][at:at+2])
		}
	}
}

func TestNoIPv6InAllowedIPsMeansNoIPv6(t *testing.T) {
	r, h, lines := reachRouter(t, "10.2.0.2/32, 2001:db8:1::2/128", "0.0.0.0/0")
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41000, 53, dnsQuery("video.example.com", filter.TypeAAAA)))
	got := h.take()
	if len(got) != 1 || binary.BigEndian.Uint16(got[0][28+6:]) != 0 {
		t.Errorf("no \"no IPv6 address\" answer: %x", got)
	}
	var s Status
	jsonInto(t, r.StatusJSON(), &s)
	if s.Tunnels[0].IPv6 {
		t.Error("the status says that it has IPv6")
	}
	if l := strings.Join(lines.all(), "\n"); !strings.Contains(l, "IPv6 none") {
		t.Errorf("log %q", l)
	}
}

func TestIPv6OnlyTunnelIsLogged(t *testing.T) {
	_, _, lines := reachRouter(t, "2001:db8:1::2", "::/0")
	if l := strings.Join(lines.all(), "\n"); !strings.Contains(l, "no IPv4") || strings.Contains(l, "invalid") {
		t.Errorf("log %q", l)
	}
}

func TestConfigWithoutDNSServerIsLogged(t *testing.T) {
	_, _, lines := reachRouter(t, "10.2.0.2", "0.0.0.0/5, 1.0.0.0/8")
	if l := strings.Join(lines.all(), "\n"); !strings.Contains(l, "1.1.1.1 is asked, through the tunnel") {
		t.Errorf("log %q", l)
	}
	_, _, lines = reachRouter(t, "10.2.0.2", "192.168.0.0/16")
	if l := strings.Join(lines.all(), "\n"); !strings.Contains(l, "names won't work") || !strings.Contains(l, "DNS none") {
		t.Errorf("log %q", l)
	}
}
