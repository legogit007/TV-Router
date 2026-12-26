package tvroute

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
	"github.com/legogit007/tv-router/golib/internal/wgconf"
)

// icmpFor is an error from a router at from about the packet quote, as it
// comes through a tunnel. IPv4 routers quote little.
func icmpFor(t *testing.T, from string, quote []byte, typ, code byte, mtu int) []byte {
	t.Helper()
	p, ok := parse(quote)
	if !ok {
		t.Fatal("bad quote")
	}
	head, proto := ipv4Head, byte(protoICMP)
	if p.v6 {
		head, proto = ipv6Head, protoICMPv6
	} else {
		quote = quote[:min(len(quote), p.l4+8)]
	}
	quote = quote[:min(len(quote), icmpv6MinMTU-head-8)]
	b := make([]byte, head+8, head+8+len(quote))
	src := netip.MustParseAddr(from)
	b[head], b[head+1] = typ, code
	binary.BigEndian.PutUint32(b[head+4:], uint32(mtu))
	b = append(b, quote...)
	var ph []byte
	if p.v6 {
		b[0], b[6], b[7] = 6<<4, proto, 60
		binary.BigEndian.PutUint16(b[4:], uint16(len(b)-40))
		copy(b[8:], src.AsSlice())
		copy(b[24:], p.src.AsSlice())
		ph = slices.Concat(b[8:40], []byte{0, 0, b[4], b[5], 0, 0, 0, proto})
	} else {
		b[0], b[8], b[9] = 4<<4|5, 60, proto
		binary.BigEndian.PutUint16(b[2:], uint16(len(b)))
		copy(b[12:], src.AsSlice())
		copy(b[16:], p.src.AsSlice())
		ipv4HeaderChecksum(b[:20])
	}
	binary.BigEndian.PutUint16(b[head+2:], ^onesSum(b[head:], uint32(onesSum(ph, 0))))
	return b
}

// readICMP checks an error that an app gets, and takes it apart.
func readICMP(t *testing.T, b []byte) (src, dst netip.Addr, typ, code byte, mtu int, quote []byte) {
	t.Helper()
	_, src, dst, m, ok := ipHeader(b)
	if !ok || len(m) < 8 {
		t.Fatalf("not ICMP: %x", b)
	}
	var ph uint32
	if dst.Is6() {
		ph = uint32(onesSum(slices.Concat(b[8:40], []byte{0, 0, b[4], b[5], 0, 0, 0, protoICMPv6}), 0))
	} else if onesSum(b[:20], 0) != 0xffff || int(binary.BigEndian.Uint16(b[2:])) != len(b) {
		t.Fatal("bad IPv4 header")
	}
	if onesSum(m, ph) != 0xffff {
		t.Fatal("bad ICMP checksum")
	}
	return src, dst, m[0], m[1], int(binary.BigEndian.Uint32(m[4:])), m[8:]
}

// errorLab has a UDP connection from port 41000 to port 443, and returns what
// went into the tunnel for it.
func errorLab(t *testing.T, v6 bool, size int) (r *Router, tn *tunnel, h *hostCapture, app, sent []byte) {
	t.Helper()
	r, tn, h = fragLab(t, "off", 1420)
	from, server := ends(v6)
	app = buildPacket(t, v6, protoUDP, from, server, 41000, 443, pattern(size))
	if !v6 {
		app[6] = 0x40
		ipv4HeaderChecksum(app[:20])
	}
	r.fromApps(slices.Clone(app))
	return r, tn, h, app, drain(tn)[0]
}

func TestICMPErrorsReachTheApp(t *testing.T) {
	for _, c := range []struct {
		v6        bool
		typ, code byte
		mtu, want int
	}{
		{false, 3, 3, 0, 0}, {false, 3, 1, 0, 0}, {true, 1, 4, 0, 0}, {true, 1, 0, 0, 0},
		{false, 3, 4, 1000, 1000}, {false, 3, 4, 300, 300}, {false, 3, 4, 0, 0}, {true, 2, 0, 1280, 1280},
	} {
		r, tn, h, app, sent := errorLab(t, c.v6, 1300)
		from := "192.0.2.77"
		if c.v6 {
			from = "2001:db8:77::1"
		}
		r.fromTunnel(tn, icmpFor(t, from, sent, c.typ, c.code, c.mtu))
		got := h.take()
		if len(got) != 1 {
			t.Errorf("%+v: %d packets to the app", c, len(got))
			continue
		}
		host, _ := ends(c.v6)
		src, dst, typ, code, mtu, quote := readICMP(t, got[0])
		if src.String() != from || dst.String() != host || typ != c.typ || code != c.code || mtu != c.want {
			t.Errorf("%+v: %v -> %v type %d code %d MTU %d", c, src, dst, typ, code, mtu)
		}
		// The app's system must find its own packet in it, checksums included.
		if !bytes.Equal(quote, app[:len(quote)]) {
			t.Errorf("%+v: quotes\n%x, the app sent\n%x", c, quote, app[:len(quote)])
		}
	}
}

func TestICMPErrorAboutRedirectedDNS(t *testing.T) {
	r, tn, h := fragLab(t, "off", 1420)
	q := buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41000, 53, dnsQuery("a.example.com", filter.TypeA))
	r.fromApps(slices.Clone(q))
	sent := drain(tn)[0]
	r.fromTunnel(tn, icmpFor(t, "10.2.0.1", sent, 3, 3, 0))
	got := h.take()
	if len(got) != 1 {
		t.Fatalf("%d packets to the app", len(got))
	}
	src, _, _, _, _, quote := readICMP(t, got[0])
	if p, _, dst, _, ok := ipHeader(quote); !ok || p != protoUDP || src != dnsV4 || dst != dnsV4 {
		t.Errorf("from %v about %v", src, dst)
	}
}

func TestICMPErrorsThatDoNotReachTheApp(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		r, tn, h, _, sent := errorLab(t, v6, 1300)
		app, server := ends(v6)
		_ = app
		own, from, un, big := tunnelAddr(tn, v6), "192.0.2.77", byte(3), [2]byte{3, 4}
		if v6 {
			from, un, big = "2001:db8:77::1", 1, [2]byte{2, 0}
		}
		bad := map[string][]byte{
			"another port":       icmpFor(t, from, buildPacket(t, v6, protoUDP, own, server, 41001, 443, []byte("x")), un, 3, 0),
			"another server":     icmpFor(t, from, buildPacket(t, v6, protoUDP, own, own, 41000, 443, []byte("x")), un, 3, 0),
			"another protocol":   icmpFor(t, from, buildPacket(t, v6, protoTCP, own, server, 41000, 443, nil), un, 3, 0),
			"another kind":       icmpFor(t, from, sent, 11, 0, 0),
			"MTU not smaller":    icmpFor(t, from, sent, big[0], big[1], len(sent)),
			"cut short":          icmpFor(t, from, sent, un, 3, 0)[:50],
			"no packet at all":   icmpFor(t, from, sent, un, 3, 0)[:ipv4Head+4],
			"from another place": nil,
		}
		if v6 {
			bad["IPv6 MTU under 1280"] = icmpFor(t, from, sent, 2, 0, 1279)
		}
		wrong := icmpFor(t, from, sent, un, 3, 0)
		wrong[len(wrong)-1] ^= 1
		bad["bad checksum"] = wrong
		for name, b := range bad {
			if b == nil {
				continue
			}
			r.fromTunnel(tn, slices.Clone(b))
			if n := len(h.take()); n != 0 {
				t.Errorf("v6 %v, %s: reached the app", v6, name)
			}
		}
		other := fakeTunnel(r, "SE")
		other.addr6, other.cfg = tn.addr6, tn.cfg
		r.fromTunnel(other, icmpFor(t, from, sent, un, 3, 0))
		if n := len(h.take()); n != 0 {
			t.Errorf("v6 %v: from another tunnel", v6)
		}
	}
}

// An error neither ends a connection nor keeps it, and nor does what an app's
// system refuses.
func TestICMPErrorsAndRefusalsLeaveTheFlow(t *testing.T) {
	r, tn, h, _, sent := errorLab(t, false, 100)
	r.fromApps(tcpSeg(t, 41005, 443, tcpSYN, nil))
	drain(tn)
	old := time.Now().Add(-time.Minute).Unix()
	for _, f := range r.flows {
		f.lastSeen.Store(old)
	}
	r.fromTunnel(tn, icmpFor(t, "192.0.2.77", sent, 3, 3, 0))
	r.fromApps(tcpSeg(t, 41005, 443, tcpRST, nil))
	if len(r.flows) != 2 || len(h.take()) != 1 {
		t.Fatalf("%d flows", len(r.flows))
	}
	for k, f := range r.flows {
		if f.lastSeen.Load() != old {
			t.Errorf("protocol %d: kept alive", k.proto)
		}
	}
}

// A DNS server that isn't there counts as failing: the next one is asked.
func TestRefusedLookupGoesToTheNextServer(t *testing.T) {
	t.Parallel()
	for _, first := range []string{dnsA4, dnsA6} {
		l := newDNSLab(t, "off", first, dnsB4)
		l.say = func(server string, q []byte) []byte {
			if server != first {
				return dnsAnswer(q, 0)
			}
			from := netip.MustParseAddr(first)
			sent := buildUDP(netip.MustParseAddr(tunnelAddr(l.tn, from.Is6())), from, 41000, 53, q)
			typ, code := byte(3), byte(3)
			if from.Is6() {
				typ, code = 1, 4
			}
			go l.fromTunnel(l.tn, icmpFor(t, first, sent, typ, code, 0))
			return nil
		}
		if a := l.look(t, 41000, "a.example.com", 500*time.Millisecond); a == nil {
			t.Errorf("%s: not at once", first)
		}
	}
}

// The app's connection is IPv4, the server's IPv6.
func TestICMPErrorAboutDNSOverTCPWithIPv6(t *testing.T) {
	t.Parallel()
	l := newDNSLab(t, "off", dnsA6)
	app := buildPacket(t, false, protoTCP, HostIPv4, DNSIPv4, 41000, 53, pattern(1300))
	l.fromApps(slices.Clone(app))
	sent := l.sent(t)
	l.fromTunnel(l.tn, icmpFor(t, "2001:db8:77::1", sent.b, 2, 0, 1300))
	got := l.h.take()
	if len(got) != 1 {
		t.Fatalf("%d packets to the app", len(got))
	}
	src, dst, typ, code, mtu, quote := readICMP(t, got[0])
	if src != dnsV4 || dst != hostV4 || typ != 3 || code != 4 || mtu != 1280 {
		t.Errorf("%v -> %v type %d code %d MTU %d", src, dst, typ, code, mtu)
	}
	if !bytes.Equal(quote[12:40], app[12:40]) { // addresses, ports, sequence numbers
		t.Errorf("quotes %x", quote[:40])
	}
}

// QUIC and DNS over QUIC that the filter refuses: the app is told, so it turns
// to TCP at once.
func TestRefusedUDPIsAnswered(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		r, tn, h := fragLab(t, fullConf, 1420)
		app, server := ends(v6)
		for range 2 {
			r.fromApps(buildPacket(t, v6, protoUDP, app, server, 41000, 853, []byte("x")))
			got := h.take()
			if len(got) != 1 || len(drain(tn)) != 0 {
				t.Fatalf("v6 %v: %d answers", v6, len(got))
			}
			if _, _, typ, code, _, _ := readICMP(t, got[0]); typ != 3-2*b2i(v6) || code != 3+b2i(v6) {
				t.Errorf("v6 %v: type %d code %d", v6, typ, code)
			}
		}
	}
}

func b2i(b bool) byte {
	if b {
		return 1
	}
	return 0
}

// Once an app is told, its socket may be gone, and the port another app's.
func TestReusedPortAfterICMPErrorFollowsNewOwner(t *testing.T) {
	for _, port := range []uint16{53, 443} {
		owner := &swapOwner{}
		r := NewRouter(nil, owner)
		a, b := fakeTunnel(r, "UK"), fakeTunnel(r, "IN")
		cfg := &wgconf.Config{MTU: 1420, Addresses: []netip.Addr{a.addr4}, Peers: []wgconf.Peer{{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}}}
		a.cfg, b.cfg = cfg, cfg
		a.dns4, b.dns4 = netip4("10.2.0.1"), netip4("10.2.0.1")
		h := &hostCapture{}
		r.host = h
		if err := r.SetUidMap("10001=UK\n10002=IN"); err != nil {
			t.Fatal(err)
		}
		dst := DNSIPv4
		if port == 443 {
			dst = "203.0.113.9"
		}
		q := buildPacket(t, false, protoUDP, HostIPv4, dst, 41000, port, dnsQuery("a.example.com", filter.TypeA))
		owner.uid.Store(10001)
		r.fromApps(slices.Clone(q))
		r.fromTunnel(a, icmpFor(t, "10.2.0.1", drain(a)[0], 3, 3, 0))
		if len(h.take()) != 1 {
			t.Fatal("not told")
		}
		owner.uid.Store(10002)
		r.fromApps(slices.Clone(q))
		if x, y := len(drain(a)), len(drain(b)); x != 0 || y != 1 {
			t.Errorf("port %d: the IN app's packet: UK %d, IN %d", port, x, y)
		}
	}
}

func TestReusedPortAfterRefusalFollowsNewOwner(t *testing.T) {
	owner := &swapOwner{}
	r := NewRouter(nil, owner)
	a, b := fakeTunnel(r, "UK"), fakeTunnel(r, "IN")
	b.addr6 = netip6("2001:db8:1::2")
	h := &hostCapture{}
	r.host = h
	_ = r.SetUidMap("10001=UK\n10002=IN")
	_ = a
	p := buildPacket(t, true, protoUDP, HostIPv6, "2606:4700::1111", 41000, 443, []byte("x"))
	owner.uid.Store(10001)
	r.fromApps(slices.Clone(p))
	h.take()
	owner.uid.Store(10002)
	r.fromApps(slices.Clone(p))
	if n := len(drain(b)); n != 1 {
		t.Errorf("the IN app was refused for the UK's lack of IPv6 (%d sent, %d errors)", n, len(h.take()))
	}
}

// The app isn't told while there is another DNS server to try.
func TestDNSOverTCPTriesTheNextServerAfterICMP(t *testing.T) {
	for _, first := range []string{dnsA4, dnsA6} {
		l := newDNSLab(t, "off", first, dnsB4)
		syn := buildPacket(t, false, protoTCP, HostIPv4, DNSIPv4, 41000, 53, nil)
		syn[20+13] = tcpSYN
		sp, _ := parse(syn)
		binary.BigEndian.PutUint16(syn[sp.l4ChecksumOffset():], l4Checksum(sp))
		l.fromApps(slices.Clone(syn))
		sent := l.sent(t)
		typ, code := byte(3), byte(3)
		if sent.v6 {
			typ, code = 1, 4
		}
		l.fromTunnel(l.tn, icmpFor(t, first, sent.b, typ, code, 0))
		if n := len(l.h.take()); n != 0 {
			t.Errorf("%s: the app's connect is ended (%d errors) before the next server is tried", first, n)
		}
		l.fromApps(slices.Clone(syn)) // what the app's system does if it isn't told
		if next := l.sent(t); next.dst.String() != dnsB4 {
			t.Errorf("repeat went to %v", next.dst)
		}
	}
}

func TestLookupSurvivesDamagedAndTooBigErrors(t *testing.T) {
	l := newDNSLab(t, "off", dnsA4, dnsB4)
	l.say = func(string, []byte) []byte { return nil }
	l.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41000, 53, dnsQuery("a.example.com", filter.TypeA)))
	time.Sleep(100 * time.Millisecond)
	for _, tooBig := range []bool{false, true} {
		sent := buildUDP(l.tn.addr4, netip.MustParseAddr(dnsA4), 41000, 53, dnsQuery("a.example.com", filter.TypeA))
		e := icmpFor(t, dnsA4, sent, 3, 3+b2i(tooBig), 0)
		if !tooBig {
			e[22] ^= 0xff
		}
		before := len(l.servers())
		l.fromTunnel(l.tn, e)
		time.Sleep(100 * time.Millisecond)
		if n := len(l.servers()); n != before {
			t.Errorf("tooBig %v: lookup given up at the first server: %v", tooBig, l.servers())
		}
	}
}

func TestOtherUDPToTheVPNDNSAddressIsRefused(t *testing.T) {
	r, _, h := fragLab(t, fullConf, 1420)
	for _, port := range []uint16{853, 443} {
		r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41000, port, []byte("x")))
		if len(h.take()) != 1 {
			t.Errorf("UDP %d to the VPN DNS address: no answer", port)
		}
	}
}

func TestErrorLimitIsPerApp(t *testing.T) {
	r, tn, h := fragLab(t, fullConf, 1420)
	owner := &swapOwner{}
	owner.uid.Store(10001)
	r.owner = owner
	if err := r.SetUidMap("10001=" + tn.country + "\n10002=" + tn.country); err != nil {
		t.Fatal(err)
	}
	for range 200 {
		r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", 41000, 853, []byte("x")))
	}
	h.take()
	owner.uid.Store(10002)
	big := buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", 42000, 9000, pattern(1450))
	big[6] = 0x40
	ipv4HeaderChecksum(big[:20])
	r.fromApps(big)
	if len(h.take()) != 1 || len(drain(tn)) != 0 {
		t.Error("another app isn't told that its packet is too big")
	}
}

// No DNS server is there: the app hears it at once.
func TestLookupWithoutAnyServerIsRefused(t *testing.T) {
	t.Parallel()
	for _, servers := range [][]string{{dnsA4, dnsB4}, {dnsA6}} {
		l := newDNSLab(t, "off", servers...)
		l.say = func(server string, q []byte) []byte {
			to := netip.MustParseAddr(server)
			sent := buildUDP(netip.MustParseAddr(tunnelAddr(l.tn, to.Is6())), to, 41000, 53, q)
			typ, code := byte(3), byte(3)
			if to.Is6() {
				typ, code = 1, 4
			}
			go l.fromTunnel(l.tn, icmpFor(t, server, sent, typ, code, 0))
			return nil
		}
		l.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 41000, 53, dnsQuery("a.example.com", filter.TypeA)))
		waitFor(t, "the error", &lineLog{}, func() bool {
			got := l.h.take()
			return len(got) == 1 && got[0][9] == protoICMP && got[0][20] == icmpUnreachable && got[0][21] == icmpPortClosed
		})
	}
}

// The old app's packet was queued already when it was told.
func TestReusedPortAfterAQueuedPacketFollowsNewOwner(t *testing.T) {
	r, tn, h := fragLab(t, "off", 1420)
	b := fakeTunnel(r, "IN")
	owner := &swapOwner{}
	owner.uid.Store(10001)
	r.owner = owner
	_ = r.SetUidMap("10001=UK\n10002=IN")
	q := buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", 41000, 443, []byte("x"))
	r.fromApps(slices.Clone(q))
	r.fromTunnel(tn, icmpFor(t, "203.0.113.9", drain(tn)[0], 3, 3, 0))
	if len(h.take()) != 1 {
		t.Fatal("not told")
	}
	r.fromApps(slices.Clone(q)) // was in the TUN queue already
	drain(tn)
	owner.uid.Store(10002)
	r.fromApps(slices.Clone(q))
	if x, y := len(drain(tn)), len(drain(b)); x != 0 || y != 1 {
		t.Errorf("the IN app's packet: UK %d, IN %d", x, y)
	}
}

// A lookup is a binder call, on the goroutine that reads every app's packets.
func TestOwnerLookupsAfterErrors(t *testing.T) {
	const n = 5000
	for _, kind := range []string{"refused by TV Router", "one error from the tunnel"} {
		r, tn, h := fragLab(t, fullConf, 1420)
		owner := &countingOwner{uid: 10001}
		r.owner = owner
		port := uint16(443)
		if kind == "refused by TV Router" {
			port = 853
		}
		q := buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", 41000, port, []byte("x"))
		r.fromApps(slices.Clone(q))
		if port == 443 {
			r.fromTunnel(tn, icmpFor(t, "203.0.113.9", drain(tn)[0], 3, 3, 0))
		}
		if len(h.take()) != 1 {
			t.Fatal("not told")
		}
		owner.calls.Store(0)
		for range n {
			r.fromApps(slices.Clone(q))
			drain(tn)
		}
		if c := owner.calls.Load(); c > 300 {
			t.Errorf("%s: %d owner lookups for %d packets", kind, c, n)
		}
	}
}
