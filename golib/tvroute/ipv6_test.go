package tvroute

import (
	"encoding/binary"
	"testing"

	"github.com/legogit007/tv-router/golib/filter"
)

// The lab tunnel (fakeTunnel) has IPv4 only, like a config with no IPv6
// address. Its apps must never wait on IPv6.

func TestAAAAAnsweredNoDataWithoutTunnelIPv6(t *testing.T) {
	for _, conf := range []string{"off", fullConf} {
		r, tn, h := labRouter(t, conf)
		for i, dst := range []string{DNSIPv4, "8.8.8.8"} {
			sport := uint16(41000 + i)
			r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, dst, sport, 53, dnsQuery("video.example.com", filter.TypeAAAA)))
			if pushed(tn) != 0 {
				t.Fatalf("%s/%s: AAAA query reached the tunnel", conf, dst)
			}
			got := h.take()
			if len(got) != 1 {
				t.Fatalf("%s/%s: no local AAAA answer", conf, dst)
			}
			p, _ := parse(got[0])
			if p.src.String() != dst || p.sport != 53 || p.dport != sport {
				t.Fatalf("%s: answer from %v:%d to %d", conf, p.src, p.sport, p.dport)
			}
			if binary.BigEndian.Uint16(got[0][p.l4+6:]) != l4Checksum(p) {
				t.Fatal("bad UDP checksum")
			}
			resp, ok := filter.ParseResponse(got[0][p.l4+8:])
			if !ok || resp.RCode != 0 || len(resp.Addrs) != 0 || resp.Q.Type != filter.TypeAAAA {
				t.Fatalf("%s: want NOERROR with no records, got %+v", conf, resp)
			}
		}
		// A lookups are untouched.
		r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41010, 53, dnsQuery("video.example.com", filter.TypeA)))
		if pushed(tn) != 1 || len(h.take()) != 0 {
			t.Fatalf("%s: A query not forwarded", conf)
		}
		var s Status
		jsonInto(t, r.StatusJSON(), &s)
		if s.AAAANoData != 2 {
			t.Fatalf("%s: aaaaNoData = %d", conf, s.AAAANoData)
		}
	}
}

func TestAAAAForwardedWithTunnelIPv6(t *testing.T) {
	r, tn, h := labRouter(t, "off")
	tn.addr6 = netip6("2001:db8:1::2")
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41100, 53, dnsQuery("video.example.com", filter.TypeAAAA)))
	if pushed(tn) != 1 || len(h.take()) != 0 {
		t.Fatal("AAAA must go to the resolver when the tunnel has IPv6")
	}
}

// A blocked name's AAAA keeps the blocker's answer (::) and count.
func TestBlockedAAAAStillCountedAsBlocked(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41200, 53, dnsQuery("x.ads.example.com", filter.TypeAAAA)))
	got := h.take()
	if pushed(tn) != 0 || len(got) != 1 {
		t.Fatal("want exactly one local answer")
	}
	p, _ := parse(got[0])
	resp, _ := filter.ParseResponse(got[0][p.l4+8:])
	if len(resp.Addrs) != 1 || !resp.Addrs[0].IsUnspecified() {
		t.Fatalf("blocked AAAA should be ::, got %+v", resp)
	}
	var b BlockStatus
	jsonInto(t, r.BlockStatusJSON(), &b)
	if len(b.Apps) != 1 || b.Apps[0].DNS != 1 {
		t.Fatalf("blocked count: %+v", b.Apps)
	}
}

// The DoH-name learner answers 0.0.0.0/:: and still forwards; no second
// (NODATA) answer may be added.
func TestDoHLearnAAAANoDoubleAnswer(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41300, 53, dnsQuery("dns.example", filter.TypeAAAA)))
	if len(h.take()) != 1 || pushed(tn) != 1 {
		t.Fatal("want one local answer and one forwarded learning query")
	}
}

func TestIPv6TCPRefusedWithRST(t *testing.T) {
	r, tn, h := labRouter(t, "off")
	syn := buildPacket(t, true, protoTCP, HostIPv6, "2606:4700::1111", 41400, 443, nil)
	syn[40+13] = 0x02
	p0, _ := parse(syn)
	binary.BigEndian.PutUint16(syn[p0.l4ChecksumOffset():], l4Checksum(p0))
	r.fromApps(syn)
	if pushed(tn) != 0 {
		t.Fatal("IPv6 SYN reached the tunnel")
	}
	p := lastRST(t, h.take())
	if !p.v6 || p.src.String() != "2606:4700::1111" || p.dport != 41400 {
		t.Fatalf("RST from %v to port %d", p.src, p.dport)
	}
	var s Status
	jsonInto(t, r.StatusJSON(), &s)
	if s.V6Refused != 1 {
		t.Fatalf("ipv6Refused = %d", s.V6Refused)
	}
}

func TestIPv6UDPRefusedWithICMPv6(t *testing.T) {
	r, tn, h := labRouter(t, "off")
	in := buildPacket(t, true, protoUDP, HostIPv6, "2606:4700::1111", 41500, 443, make([]byte, 1350))
	r.fromApps(in)
	if pushed(tn) != 0 {
		t.Fatal("IPv6 UDP reached the tunnel")
	}
	got := h.take()
	if len(got) != 1 {
		t.Fatal("no ICMPv6 error")
	}
	m := got[0]
	if len(m) > icmpv6MinMTU || m[0]>>4 != 6 || m[6] != protoICMPv6 || m[40] != 1 || m[40+1] != 4 {
		t.Fatalf("not an ICMPv6 unreachable within 1280 bytes (len %d)", len(m))
	}
	if int(binary.BigEndian.Uint16(m[4:]))+40 != len(m) {
		t.Fatal("bad payload length")
	}
	if string(m[8:24]) != string(netip6("2606:4700::1111").AsSlice()) || string(m[24:40]) != string(netip6(HostIPv6).AsSlice()) {
		t.Fatal("wrong addresses")
	}
	// The checksum over pseudo-header + message must verify to all ones.
	body := len(m) - 40
	var ph []byte
	ph = append(ph, m[8:40]...)
	ph = append(ph, byte(body>>24), byte(body>>16), byte(body>>8), byte(body), 0, 0, 0, protoICMPv6)
	sum := uint32(onesSum(ph, 0)) + uint32(onesSum(m[40:], 0))
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	if sum != 0xffff {
		t.Fatalf("ICMPv6 checksum does not verify: %#x", sum)
	}
	if string(m[48:48+40]) != string(in[:40]) {
		t.Fatal("quoted packet must start with the offending IPv6 header")
	}
}

// With IPv6 in the tunnel, IPv6 flows are forwarded as before.
func TestIPv6ForwardedWithTunnelIPv6(t *testing.T) {
	r, tn, h := labRouter(t, "off")
	tn.addr6 = netip6("2001:db8:1::2")
	r.fromApps(buildPacket(t, true, protoUDP, HostIPv6, "2606:4700::1111", 41600, 443, []byte("x")))
	if pushed(tn) != 1 || len(h.take()) != 0 {
		t.Fatal("IPv6 not forwarded through a tunnel that has IPv6")
	}
}

func TestDDRRefused(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41700, 53, dnsQuery("_dns.resolver.arpa", filter.TypeSVCB)))
	if pushed(tn) != 0 {
		t.Fatal("DDR query reached the resolver")
	}
	got := h.take()
	if len(got) != 1 {
		t.Fatal("no local DDR answer")
	}
	p, _ := parse(got[0])
	resp, ok := filter.ParseResponse(got[0][p.l4+8:])
	if !ok || resp.RCode != 0 || resp.ECH || len(resp.Addrs) != 0 || resp.Q.Type != filter.TypeSVCB {
		t.Fatalf("want NODATA, got %+v", resp)
	}
	// over TCP: refused
	q := dnsQuery("_dns.resolver.arpa", filter.TypeSVCB)
	r.fromApps(tcpTo(t, DNSIPv4, 41701, 53, 0x02, nil))
	r.fromApps(tcpTo(t, DNSIPv4, 41701, 53, 0x18, append([]byte{0, byte(len(q))}, q...)))
	lastRST(t, h.take())
	var b BlockStatus
	jsonInto(t, r.BlockStatusJSON(), &b)
	if len(b.Apps) != 1 || b.Apps[0].Bypass != 2 || b.Apps[0].DNS != 0 {
		t.Fatalf("DDR should count as 2 bypasses: %+v", b.Apps)
	}
	// blocking off: DDR passes (nothing to protect)
	r2, tn2, _ := labRouter(t, "off")
	r2.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41702, 53, dnsQuery("_dns.resolver.arpa", filter.TypeSVCB)))
	if pushed(tn2) != 1 {
		t.Fatal("with blocking off DDR should be forwarded")
	}
}
