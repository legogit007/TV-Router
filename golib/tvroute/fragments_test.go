package tvroute

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/legogit007/tv-router/golib/filter"
	"github.com/legogit007/tv-router/golib/internal/wgconf"
)

// cut splits packet b into fragments with at most size bytes of data each.
func cut(b []byte, id uint32, size int) (out [][]byte) {
	hl := 20
	if b[0]>>4 == 6 {
		hl = 40
	}
	for off := 0; off < len(b)-hl; off += size {
		out = append(out, piece(b, id, off, min(off+size, len(b)-hl)))
	}
	return out
}

// piece is the fragment of b that holds bytes from to to of its data.
func piece(b []byte, id uint32, from, to int) []byte {
	if b[0]>>4 == 6 {
		f := slices.Clone(b[:40])
		f[6] = 44
		binary.BigEndian.PutUint16(f[4:], uint16(8+to-from))
		f = append(f, b[6], 0, 0, 0, 0, 0, 0, 0)
		v := uint16(from)
		if to < len(b)-40 {
			v |= 1
		}
		binary.BigEndian.PutUint16(f[42:], v)
		binary.BigEndian.PutUint32(f[44:], id)
		return append(f, b[40+from:40+to]...)
	}
	f := slices.Clone(b[:20])
	binary.BigEndian.PutUint16(f[2:], uint16(20+to-from))
	binary.BigEndian.PutUint16(f[4:], uint16(id))
	v := uint16(from / 8)
	if to < len(b)-20 {
		v |= 0x2000
	}
	binary.BigEndian.PutUint16(f[6:], v)
	ipv4HeaderChecksum(f[:20])
	return append(f, b[20+from:20+to]...)
}

func pattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i * 7 >> 2)
	}
	return b
}

// fragLab is a router with a WireGuard tunnel of the given MTU, IPv4 and IPv6.
func fragLab(t *testing.T, conf string, mtu int) (*Router, *tunnel, *hostCapture) {
	t.Helper()
	r, tn, h := labRouter(t, conf)
	tn.addr6 = netip6("2001:db8:1::2")
	tn.cfg = &wgconf.Config{
		MTU: mtu, Addresses: []netip.Addr{tn.addr4, tn.addr6},
		Peers: []wgconf.Peer{{AllowedIPs: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}}},
	}
	return r, tn, h
}

func ends(v6 bool) (app, server string) {
	if v6 {
		return HostIPv6, "2606:4700::1111"
	}
	return HostIPv4, "203.0.113.9"
}

// whole joins fragments and checks each one; it is the far end's view.
func whole(t *testing.T, frags [][]byte, most int) pkt {
	t.Helper()
	var data []byte
	var out []byte
	for i, f := range frags {
		if len(f) > most {
			t.Fatalf("fragment of %d bytes, want at most %d", len(f), most)
		}
		last := i == len(frags)-1
		var off int
		var more bool
		if f[0]>>4 == 6 {
			v := binary.BigEndian.Uint16(f[42:])
			off, more = int(v&^7), v&1 != 0
			if f[6] != 44 || !bytes.Equal(f[44:48], frags[0][44:48]) || int(binary.BigEndian.Uint16(f[4:]))+40 != len(f) {
				t.Fatal("bad IPv6 fragment header")
			}
			if out == nil {
				out = slices.Clone(f[:40])
				out[6] = f[40]
			}
			f = f[48:]
		} else {
			v := binary.BigEndian.Uint16(f[6:])
			off, more = int(v&0x1fff)*8, v&0x2000 != 0
			if !bytes.Equal(f[4:6], frags[0][4:6]) || onesSum(f[:20], 0) != 0xffff || int(binary.BigEndian.Uint16(f[2:])) != len(f) {
				t.Fatal("bad IPv4 fragment header")
			}
			if out == nil {
				out = slices.Clone(f[:20])
			}
			f = f[20:]
		}
		if off != len(data) || more == last {
			t.Fatalf("fragment %d: offset %d of %d, more %v", i, off, len(data), more)
		}
		data = append(data, f...)
	}
	if out[0]>>4 == 6 {
		binary.BigEndian.PutUint16(out[4:], uint16(len(data)))
	} else {
		binary.BigEndian.PutUint16(out[2:], uint16(20+len(data)))
		out[6], out[7] = 0, 0
	}
	p, ok := parse(append(out, data...))
	if !ok {
		t.Fatal("the joined packet is bad")
	}
	if l4Checksum(p) != binary.BigEndian.Uint16(p.b[p.l4ChecksumOffset():]) {
		t.Fatal("bad checksum")
	}
	return p
}

func TestFragmentsFromAppsReachTheServer(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		r, tn, _ := fragLab(t, "off", 1420)
		app, server := ends(v6)
		data := pattern(3000)
		frags := cut(buildPacket(t, v6, protoUDP, app, server, 41000, 5000, data), 7, 1360)
		slices.Reverse(frags) // the last one first
		for _, f := range frags {
			r.fromApps(f)
		}
		got := drain(tn)
		if len(got) != 3 {
			t.Fatalf("v6 %v: %d packets sent, want 3", v6, len(got))
		}
		p := whole(t, got, 1420)
		if p.src.String() != tunnelAddr(tn, v6) || p.dst.String() != server || !bytes.Equal(p.b[p.l4+8:], data) {
			t.Fatalf("v6 %v: wrong packet %v -> %v", v6, p.src, p.dst)
		}
	}
}

// An app that has learned of a narrow path sends small fragments. Larger ones
// would not get through.
func TestFragmentsStayAsSmallAsTheAppMadeThem(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		r, tn, _ := fragLab(t, "off", 1420)
		app, server := ends(v6)
		for _, f := range cut(buildPacket(t, v6, protoUDP, app, server, 41000, 5000, pattern(1200)), 7, 976) {
			r.fromApps(f)
		}
		head := 20
		if v6 {
			head = 48
		}
		whole(t, drain(tn), 976+head)
	}
}

func TestFragmentsOfTwoAppsGetTheirOwnID(t *testing.T) {
	r, tn, _ := fragLab(t, "off", 1420)
	seen := map[uint16]bool{}
	for _, port := range []uint16{41000, 41001} {
		for _, f := range cut(buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", port, 5000, pattern(2000)), 7, 1360) {
			r.fromApps(f)
		}
		got := drain(tn)
		whole(t, got, 1420)
		seen[binary.BigEndian.Uint16(got[0][4:])] = true
	}
	// Also one that a router on the way may still split.
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", 41002, 5000, []byte("x")))
	seen[binary.BigEndian.Uint16(drain(tn)[0][4:])] = true
	if len(seen) != 3 {
		t.Errorf("IDs %v, want 3 different ones", seen)
	}
}

func TestFragmentsFromTheTunnelReachTheApp(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		r, tn, h := fragLab(t, "off", 1420)
		app, server := ends(v6)
		r.fromApps(buildPacket(t, v6, protoUDP, app, server, 41000, 5000, []byte("q")))
		data := pattern(3000)
		frags := cut(buildPacket(t, v6, protoUDP, server, tunnelAddr(tn, v6), 5000, 41000, data), 9, 1360)
		for _, f := range []int{1, 0, 0, 2} { // out of order, one twice
			r.fromTunnel(tn, slices.Clone(frags[f]))
		}
		got := h.take()
		if len(got) != 1 {
			t.Fatalf("v6 %v: %d packets to the app, want 1", v6, len(got))
		}
		p, ok := parse(got[0])
		if !ok || p.dst.String() != app || !bytes.Equal(p.b[p.l4+8:], data) || l4Checksum(p) != binary.BigEndian.Uint16(p.b[p.l4+6:]) {
			t.Fatalf("v6 %v: wrong packet", v6)
		}
	}
}

// A fragment that is a whole packet by itself has nothing to do with others.
func TestAtomicFragment(t *testing.T) {
	r, tn, h := fragLab(t, "off", 1420)
	r.fromApps(buildPacket(t, true, protoUDP, HostIPv6, "2606:4700::1111", 41000, 5000, []byte("q")))
	b := buildPacket(t, true, protoUDP, "2606:4700::1111", tunnelAddr(tn, true), 5000, 41000, pattern(100))
	big := buildPacket(t, true, protoUDP, "2606:4700::1111", tunnelAddr(tn, true), 5000, 41000, pattern(2000))
	parts := cut(big, 9, 1360)
	r.fromTunnel(tn, parts[0])
	r.fromTunnel(tn, piece(b, 9, 0, 108))
	if got := h.take(); len(got) != 1 || len(got[0]) != len(b) {
		t.Fatalf("%d packets to the app", len(got))
	}
	r.fromTunnel(tn, parts[1])
	if got := h.take(); len(got) != 1 || len(got[0]) != len(big) {
		t.Fatalf("the other packet was disturbed: %d packets", len(got))
	}
}

func TestOverlappingFragmentsDropThePacket(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		r, tn, _ := fragLab(t, "off", 1420)
		app, server := ends(v6)
		b := buildPacket(t, v6, protoUDP, app, server, 41000, 5000, pattern(2000))
		end := 2008
		for name, frags := range map[string][][]byte{
			"overlap":           {piece(b, 1, 0, 1200), piece(b, 1, 800, 1600), piece(b, 1, 1600, end)},
			"inside another":    {piece(b, 2, 0, 1200), piece(b, 2, 400, 800), piece(b, 2, 1200, end)},
			"past the end":      {piece(b, 3, 1200, end), piece(b[:len(b)-400], 3, 800, end-400), piece(b, 3, 0, 800)},
			"other data":        {piece(b, 4, 0, 1200), piece(append(slices.Clone(b[:len(b)-2000]), make([]byte, 2000)...), 4, 0, 1200), piece(b, 4, 1200, end)},
			"not a multiple":    {piece(b, 5, 0, 1201), piece(b, 5, 1200, end)},
			"no ports in first": {piece(b, 6, 0, 0), piece(b, 6, 0, 1200)},
		} {
			for _, f := range frags {
				r.fromApps(f)
			}
			if n := len(drain(tn)); n != 0 {
				t.Errorf("v6 %v, %s: %d packets sent", v6, name, n)
			}
			// What comes late doesn't start it anew.
			for _, f := range frags[1:] {
				r.fromApps(f)
			}
			if n := len(drain(tn)); n != 0 {
				t.Errorf("v6 %v, %s: %d packets sent later", v6, name, n)
			}
		}
	}
}

// The filter reads the whole packet, however it was split.
func TestFragmentedLookupIsFiltered(t *testing.T) {
	r, tn, h := fragLab(t, fullConf, 1420)
	for _, f := range cut(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 40000, 53, dnsQuery("x.ads.example.com", filter.TypeA)), 7, 24) {
		r.fromApps(f)
	}
	if n := len(drain(tn)); n != 0 {
		t.Errorf("%d packets of a blocked lookup sent", n)
	}
	if n := len(h.take()); n != 1 {
		t.Errorf("%d answers, want 1", n)
	}
}

// A DNS answer in fragments is easy to forge in part, so it isn't put
// together: the app is told to ask again over TCP.
func TestFragmentedDNSAnswerAsksForTCP(t *testing.T) {
	r, tn, h := fragLab(t, fullConf, 1420)
	q := dnsQuery("video.example.com", filter.TypeA)
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 40000, 53, q))
	answer := slices.Clone(q)
	answer[2], answer[7] = 0x81, 99
	answer = append(answer, pattern(2000)...)
	frags := cut(buildPacket(t, false, protoUDP, "10.2.0.1", tunnelAddr(tn, false), 53, 40000, answer), 9, 1360)
	r.fromTunnel(tn, slices.Clone(frags[1]))
	r.fromTunnel(tn, slices.Clone(frags[0]))
	r.fromTunnel(tn, slices.Clone(frags[1]))
	got := h.take()
	if len(got) != 1 {
		t.Fatalf("%d packets to the app, want 1", len(got))
	}
	p, ok := parse(got[0])
	if !ok || p.src != dnsV4 || p.dport != 40000 || l4Checksum(p) != binary.BigEndian.Uint16(p.b[p.l4+6:]) {
		t.Fatal("wrong packet")
	}
	m := p.b[p.l4+8:]
	if m[2]&0x82 != 0x82 || !bytes.Equal(m[:2], q[:2]) || !bytes.Equal(m[4:12], []byte{0, 1, 0, 0, 0, 0, 0, 0}) || !bytes.Equal(m[12:], q[12:]) {
		t.Errorf("not a truncated answer: %x", m)
	}
	// One nobody asked for goes nowhere.
	r.fromTunnel(tn, cut(buildPacket(t, false, protoUDP, "10.2.0.1", tunnelAddr(tn, false), 53, 40009, answer), 10, 1360)[0])
	if n := len(h.take()); n != 0 {
		t.Errorf("%d packets for an unknown lookup", n)
	}
}

// Fragments that never become a packet take a fixed amount of memory.
func TestFragmentsAreBounded(t *testing.T) {
	r, tn, _ := fragLab(t, "off", 1420)
	b := buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", 41000, 5000, pattern(60000))
	first := cut(b, 1, 1360)
	r.fromApps(first[0])
	for id := uint32(2); id < 500; id++ {
		r.fromApps(piece(b, id, 0, 1360))
	}
	for _, f := range first[1:] {
		r.fromApps(f)
	}
	if n := len(drain(tn)); n != 0 {
		t.Errorf("the oldest packet was kept: %d sent", n)
	}
	if n := len(r.frags.sets); n > maxFragSets {
		t.Errorf("%d packets kept, want at most %d", n, maxFragSets)
	}
	for id := uint32(1000); id < 1040; id++ {
		for _, f := range cut(b, id, 1360)[1:] {
			r.fromApps(f)
		}
	}
	if r.frags.size > maxFragBytes {
		t.Errorf("%d bytes kept, want at most %d", r.frags.size, maxFragBytes)
	}
}

// padded is a lookup with n bytes of EDNS padding.
func padded(name string, n int) []byte {
	q := dnsQuery(name, filter.TypeA)
	q[11] = 1
	q = append(q, 0, 0, 41, 4, 0xd0, 0, 0, 0, 0, byte((n+4)>>8), byte(n+4), 0, 12, byte(n>>8), byte(n))
	return append(q, make([]byte, n)...)
}

func TestPaddedLookupInFragmentsIsFiltered(t *testing.T) {
	for _, n := range []int{100, 3000, 4100} {
		r, tn, h := fragLab(t, fullConf, 1420)
		for _, f := range cut(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, 40000, 53, padded("x.ads.example.com", n)), 7, 1360) {
			r.fromApps(f)
		}
		if s, a := len(drain(tn)), len(h.take()); s != 0 || a != 1 {
			t.Errorf("padding %d: %d packets of a blocked lookup sent, %d answers", n, s, a)
		}
	}
}

func TestTinyFragmentsToIPv6DNS(t *testing.T) {
	r, tn, _ := fragLab(t, "off", 1420)
	r.setDNS(tn, []netip.Addr{netip6("2606:4700:4700::1111")})
	for _, size := range []int{8, 16, 32, 40, 1360} {
		b := buildPacket(t, false, protoTCP, HostIPv4, DNSIPv4, 40000, 53, pattern(100))
		for _, f := range cut(b, uint32(size), size) {
			r.fromAppsSafe(f)
		}
		if n := len(drain(tn)); n == 0 {
			t.Errorf("size %d: nothing sent", size)
		}
	}
	if r.pktPanics.Load() != 0 {
		t.Errorf("panics %d", r.pktPanics.Load())
	}
}

// Two servers could tell from it that their clients are the same TV.
func TestServersDoNotShareAnIDCounter(t *testing.T) {
	r, tn, _ := fragLab(t, "off", 1420)
	var ids []uint16
	for i, dst := range []string{"203.0.113.9", "198.51.100.7", "203.0.113.9", "198.51.100.7"} {
		b := buildPacket(t, false, protoUDP, HostIPv4, dst, uint16(41000+i%2), 5000, []byte("x"))
		binary.BigEndian.PutUint16(b[4:], uint16(0))
		ipv4HeaderChecksum(b[:20])
		r.fromApps(b)
		ids = append(ids, binary.BigEndian.Uint16(drain(tn)[0][4:]))
	}
	if ids[1] == ids[0]+1 && ids[2] == ids[1]+1 && ids[3] == ids[2]+1 {
		t.Error("two servers see one counter")
	}
}

// The same server, reached through two countries, must not see one TV.
func TestCountriesHaveTheirOwnIDs(t *testing.T) {
	r := NewRouter(nil, ownerAll(10001))
	a, b := fakeTunnel(r, "UK"), fakeTunnel(r, "IN")
	same := 0
	for i := range 50 {
		dst := netip4(fmt.Sprintf("203.0.113.%d", i+1))
		if a.nextID(dst) == b.nextID(dst) {
			same++
		}
	}
	if same > 2 {
		t.Errorf("%d of 50 servers see the same ID through both countries", same)
	}
}

func TestSpareHasItsOwnIDs(t *testing.T) {
	r := NewRouter(nil, ownerAll(10001))
	a, b := fakeTunnel(r, "UK"), fakeTunnel(r, "UK")
	d := netip4("203.0.113.9")
	if x, y := a.nextID(d), b.nextID(d); x == y {
		t.Errorf("the spare starts with the same ID %d", x)
	}
}

func TestNextIDAllocatesNothing(t *testing.T) {
	r := NewRouter(nil, ownerAll(10001))
	tn := fakeTunnel(r, "UK")
	d := netip4("203.0.113.9")
	if a := testing.AllocsPerRun(1000, func() { tn.nextID(d) }); a != 0 {
		t.Errorf("%.1f allocations", a)
	}
}
