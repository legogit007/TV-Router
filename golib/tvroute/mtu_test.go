package tvroute

import (
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func smallMTUConf(t *testing.T, mtu int) string {
	t.Helper()
	priv, _, _, _ := genKey(t)
	_, pub, _, _ := genKey(t)
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.2.0.2/32, 2001:db8:1::2/128\nDNS = 10.2.0.1\nMTU = %d\n\n"+
		"[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:1\nAllowedIPs = 0.0.0.0/0, ::/0\n", priv, mtu, pub)
}

// Android refuses an interface with IPv6 and an MTU under 1280.
func TestInterfaceMTUIsNeverTooSmallForIPv6(t *testing.T) {
	for conf, want := range map[int]int{576: 1280, 1200: 1280, 1280: 1280, 1300: 1300} {
		r := NewRouter(nil, &countingOwner{uid: 10001})
		if err := r.AddSpare("UK", smallMTUConf(t, conf)); err != nil {
			t.Fatal(err)
		}
		if err := r.AddTunnel("UK", smallMTUConf(t, 1420)); err != nil {
			t.Fatal(err)
		}
		if got := r.MTU(); got != want {
			t.Errorf("MTU %d: interface %d, want %d", conf, got, want)
		}
		r.Stop()
	}
}

// IPv6 needs 1280, so a smaller tunnel has none.
func TestSmallTunnelHasNoIPv6(t *testing.T) {
	for mtu, want := range map[int]bool{1200: false, 1279: false, 1280: true} {
		r := NewRouter(nil, &countingOwner{uid: 10001})
		if err := r.AddTunnel("UK", smallMTUConf(t, mtu)); err != nil {
			t.Fatal(err)
		}
		var s Status
		jsonInto(t, r.StatusJSON(), &s)
		if s.Tunnels[0].IPv6 != want {
			t.Errorf("MTU %d: IPv6 %v", mtu, s.Tunnels[0].IPv6)
		}
		r.Stop()
	}
}

// withMSS is a SYN or SYN-ACK that announces mss, after another option.
func withMSS(t *testing.T, v6 bool, src, dst string, sport, dport uint16, flags byte, mss uint16) []byte {
	t.Helper()
	b := buildPacket(t, v6, protoTCP, src, dst, sport, dport, []byte{1, 3, 3, 7, 2, 4, byte(mss >> 8), byte(mss)})
	p, _ := parse(b)
	b[p.l4+12], b[p.l4+13] = 7<<4, flags
	clear(b[p.l4+16 : p.l4+18])
	binary.BigEndian.PutUint16(b[p.l4+16:], l4Checksum(p))
	return b
}

func TestTCPSegmentsFitTheTunnel(t *testing.T) {
	for _, c := range []struct {
		v6              bool
		mtu, mss, after int
	}{{false, 1200, 1240, 1160}, {false, 1200, 900, 900}, {true, 1300, 1400, 1240}} {
		r, tn, h := fragLab(t, "off", c.mtu)
		app, server := ends(c.v6)
		check := func(b []byte) {
			t.Helper()
			p, ok := parse(b)
			if !ok || int(binary.BigEndian.Uint16(b[p.l4+26:])) != c.after {
				t.Errorf("%+v: MSS %d", c, binary.BigEndian.Uint16(b[p.l4+26:]))
			}
			if l4Checksum(p) != binary.BigEndian.Uint16(b[p.l4+16:]) {
				t.Errorf("%+v: bad checksum", c)
			}
		}
		r.fromApps(withMSS(t, c.v6, app, server, 41000, 443, tcpSYN, uint16(c.mss)))
		check(drain(tn)[0])
		r.fromTunnel(tn, withMSS(t, c.v6, server, tunnelAddr(tn, c.v6), 443, 41000, tcpSYN|tcpACK, uint16(c.mss)))
		check(h.take()[0])
	}
}

func TestBadTCPOptionsAreLeftAlone(t *testing.T) {
	for _, opts := range [][]byte{{2, 4, 9, 9, 2, 0, 9, 9}, {1, 1, 1, 1, 1, 1, 2, 4}, {3, 0, 2, 4, 9, 9, 0, 0}, {0, 0, 2, 4, 9, 9, 0, 0}, {2, 3, 9, 9, 9, 1, 1, 1}} {
		b := buildPacket(t, false, protoTCP, HostIPv4, "203.0.113.9", 41000, 443, opts)
		b[32], b[33] = 7<<4, tcpSYN
		p, _ := parse(b)
		clampMSS(p, 1200) // must not panic or read past the options
	}
}

func TestTooLargePacketsAreRefusedOrSplit(t *testing.T) {
	big := pattern(1240)
	t.Run("IPv4, not to be split", func(t *testing.T) {
		r, tn, h := fragLab(t, "off", 1200)
		b := buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", 41000, 443, big)
		b[6] = 0x40
		ipv4HeaderChecksum(b[:20])
		sent := slices.Clone(b)
		r.fromApps(b)
		got := h.take()
		if n := len(drain(tn)); n != 0 || len(got) != 1 {
			t.Fatalf("%d packets sent, %d answers", n, len(got))
		}
		m := got[0]
		if m[9] != protoICMP || m[20] != 3 || m[21] != 4 || binary.BigEndian.Uint16(m[26:]) != 1200 || len(m) > 576 ||
			!slices.Equal(m[28:], sent[:len(m)-28]) || onesSum(m[20:], 0) != 0xffff || onesSum(m[:20], 0) != 0xffff {
			t.Errorf("not \"fragmentation needed\": %x", m[:28])
		}
	})
	t.Run("IPv4, may be split", func(t *testing.T) {
		r, tn, h := fragLab(t, "off", 1200)
		r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", 41000, 443, big))
		if got := drain(tn); len(got) != 2 || len(h.take()) != 0 {
			t.Fatalf("%d packets sent", len(got))
		} else {
			whole(t, got, 1200)
		}
	})
	t.Run("IPv6", func(t *testing.T) {
		r, tn, h := fragLab(t, "off", 1280)
		r.fromApps(buildPacket(t, true, protoUDP, HostIPv6, "2606:4700::1111", 41000, 443, big))
		got := h.take()
		if n := len(drain(tn)); n != 0 || len(got) != 1 {
			t.Fatalf("%d packets sent, %d answers", n, len(got))
		}
		if m := got[0]; m[6] != protoICMPv6 || m[40] != 2 || m[41] != 0 || binary.BigEndian.Uint32(m[44:]) != 1280 || len(m) > 1280 {
			t.Errorf("not \"packet too big\": %x", m[:48])
		}
	})
}

func TestICMPErrorsAreLimited(t *testing.T) {
	r, _, h := labRouter(t, "off")
	b := buildPacket(t, true, protoUDP, HostIPv6, "2606:4700::1111", 41500, 443, nil)
	for range 5 * icmpBurst {
		r.fromApps(slices.Clone(b))
	}
	if n := len(h.take()); n < icmpBurst || n > 2*icmpBurst {
		t.Errorf("%d errors", n)
	}
	r.apps[10001].icmp.last = time.Now().Add(-time.Second) // a second later
	r.fromApps(slices.Clone(b))
	if n := len(h.take()); n != 1 {
		t.Errorf("%d errors a second later", n)
	}
}

func TestNoICMPErrorsForMulticast(t *testing.T) {
	r, _, h := labRouter(t, "off")
	r.fromApps(buildPacket(t, true, protoUDP, HostIPv6, "ff02::fb", 5353, 5353, []byte("x")))
	r2, _, h2 := fragLab(t, "off", 1200)
	for _, dst := range []string{"224.0.0.251", "255.255.255.255"} {
		b := buildPacket(t, false, protoUDP, HostIPv4, dst, 5353, 5353, pattern(1240))
		b[6] = 0x40
		ipv4HeaderChecksum(b[:20])
		r2.fromApps(b)
	}
	if n := len(h.take()) + len(h2.take()); n != 0 {
		t.Errorf("%d errors", n)
	}
}

func TestSmallMTUIsLogged(t *testing.T) {
	lines := &lineLog{}
	r := NewRouter(lines, &countingOwner{uid: 10001})
	defer r.Stop()
	if err := r.AddTunnel("UK", smallMTUConf(t, 1200)); err != nil {
		t.Fatal(err)
	}
	if s := strings.Join(lines.all(), "\n"); !strings.Contains(s, "needs an MTU of 1280") {
		t.Errorf("log %q", s)
	}
}
