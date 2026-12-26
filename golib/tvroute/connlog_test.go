package tvroute

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/filter"
	"github.com/legogit007/tv-router/golib/internal/proxyclient"
	"github.com/legogit007/tv-router/golib/internal/proxytest"
	"github.com/legogit007/tv-router/golib/internal/quictest"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const (
	connServer  = "203.0.113.7" // tcpSeg's server
	connServer6 = "2001:db8:7::7"
	synAck      = tcpSYN | tcpACK
	pshAck      = 0x18
)

// quicClose is a CONNECTION_CLOSE frame.
var quicClose = []byte{0x1c, 0x02, 0x00, 0x00}

// namelessInitial is a client Initial with no host name in it.
var namelessInitial = quictest.SealInitial([]byte{1, 2, 3, 4, 5, 6, 7, 8}, nil)

// connRouter is candRouter with the recorder on the same clock, and IPv6 in the tunnel.
func connRouter(t *testing.T) (*Router, *tunnel, *int64) {
	t.Helper()
	r, clock := candRouter(t)
	r.ab.conns.now = func() int64 { return *clock }
	tn := r.tuns["UK"]
	tn.addr6 = netip6("2001:db8:1::2")
	return r, tn, clock
}

// appSeg sends a TCP packet from the app's port sport to remote:443. The SYN
// takes sequence number 1000 and the first data 1001.
func appSeg(t *testing.T, r *Router, tn *tunnel, remote string, sport uint16, flags byte, data []byte) {
	t.Helper()
	v6 := netip.MustParseAddr(remote).Is6()
	host := HostIPv4
	if v6 {
		host = HostIPv6
	}
	b := buildPacket(t, v6, protoTCP, host, remote, sport, 443, data)
	p, _ := parse(b)
	b[p.l4+13] = flags
	seq := uint32(1001)
	if flags&tcpSYN != 0 {
		seq = 1000
	}
	binary.BigEndian.PutUint32(b[p.l4+4:], seq)
	binary.BigEndian.PutUint16(b[p.l4ChecksumOffset():], l4Checksum(p)) // the direct exit checks it
	r.fromApps(b)
	drain(tn)
}

// serverSeg delivers a TCP packet from remote:443 to the app's port sport.
// remote may be IPv4 or IPv6; the destination is the tunnel's own address.
func serverSeg(t *testing.T, r *Router, tn *tunnel, remote string, sport uint16, flags byte, data []byte) {
	t.Helper()
	v6 := netip.MustParseAddr(remote).Is6()
	b := buildPacket(t, v6, protoTCP, remote, tunnelAddr(tn, v6), 443, sport, data)
	p, _ := parse(b)
	b[p.l4+13] = flags
	r.fromTunnel(tn, b)
}

func tunnelAddr(tn *tunnel, v6 bool) string {
	if v6 {
		return tn.addr6.String()
	}
	return tn.addr4.String()
}

// openConn opens a connection to remote and, if sni isn't empty, names it.
func openConn(t *testing.T, r *Router, tn *tunnel, remote string, sport uint16, sni string) {
	t.Helper()
	appSeg(t, r, tn, remote, sport, tcpSYN, nil)
	serverSeg(t, r, tn, remote, sport, synAck, nil)
	if sni != "" {
		appSeg(t, r, tn, remote, sport, pshAck, clientHello(t, sni))
	}
}

// quicApp sends the app's first QUIC packet, for sni, and quicServer a
// server's datagram back.
func quicApp(t *testing.T, r *Router, tn *tunnel, sport uint16, dcid []byte, sni string) {
	t.Helper()
	r.fromApps(quicTo(t, sport, quictest.SealInitial(dcid, quictest.CryptoFrame(0, clientHello(t, sni)[5:]))))
	drain(tn)
}

func quicServer(t *testing.T, r *Router, tn *tunnel, sport uint16, payload []byte) {
	t.Helper()
	r.fromTunnel(tn, buildPacket(t, false, protoUDP, connServer, tunnelAddr(tn, false), 443, sport, payload))
}

// quicRetry is a version 1 Retry whose Source Connection ID is next.
func quicRetry(next []byte) []byte {
	b := append([]byte{0xf0, 0, 0, 0, 1, 0, byte(len(next))}, next...)
	return append(b, make([]byte, 4+16)...) // token and integrity tag
}

// unreachableFor is an ICMP (or ICMPv6) error sent to dst that quotes the
// start of a packet.
func unreachableFor(t *testing.T, dst string, typ, code byte, quote []byte) []byte {
	t.Helper()
	to := netip.MustParseAddr(dst)
	msg := append([]byte{typ, code, 0, 0, 0, 0, 0, 0}, quote[:min(len(quote), 60)]...)
	if to.Is6() {
		b := make([]byte, 40, 40+len(msg))
		b[0] = 6 << 4
		binary.BigEndian.PutUint16(b[4:], uint16(len(msg)))
		b[6], b[7] = protoICMPv6, 64
		copy(b[8:], netip6("2001:db8:ffff::1").AsSlice())
		copy(b[24:], to.AsSlice())
		b = append(b, msg...)
		binary.BigEndian.PutUint16(b[42:], ^icmpSum(b, b[40:]))
		return b
	}
	b := make([]byte, 20, 20+len(msg))
	b[0] = 4<<4 | 5
	binary.BigEndian.PutUint16(b[2:], uint16(20+len(msg)))
	b[8], b[9] = 64, 1
	copy(b[12:], netip4("192.0.2.1").AsSlice())
	copy(b[16:], to.AsSlice())
	ipv4HeaderChecksum(b)
	b = append(b, msg...)
	binary.BigEndian.PutUint16(b[22:], ^icmpSum(b, b[20:]))
	return b
}

// lookedUp makes the app on port sport look name up and get addr.
func lookedUp(t *testing.T, r *Router, tn *tunnel, sport uint16, name, addr string) {
	t.Helper()
	lookup(t, r, sport, name, filter.TypeA)
	drain(tn)
	m := dnsQuery(name, filter.TypeA)
	binary.BigEndian.PutUint16(m[2:], 0x8180)
	binary.BigEndian.PutUint16(m[6:], 1)
	m = append(m, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
	m = append(m, netip4(addr).AsSlice()...)
	r.fromTunnel(tn, buildPacket(t, false, protoUDP, "10.2.0.1", tunnelAddr(tn, false), 53, sport, m))
}

func results(t *testing.T, r *Router) []connResult {
	t.Helper()
	c := cands(t, r)
	if c.Connections == nil {
		t.Fatal("connections is null")
	}
	return c.Connections
}

func none(t *testing.T, r *Router) {
	t.Helper()
	if c := results(t, r); len(c) != 0 {
		t.Fatalf("want no results, got %+v", c)
	}
}

// one fails unless there is exactly one result, and returns it.
func one(t *testing.T, r *Router) connResult {
	t.Helper()
	c := results(t, r)
	if len(c) != 1 {
		t.Fatalf("want one result, got %+v", c)
	}
	return c[0]
}

// counts fails unless c holds exactly these counts.
func counts(t *testing.T, c connResult, opened, refused, unanswered int64) {
	t.Helper()
	if c.Opened != opened || c.Refused != refused || c.Unanswered != unanswered {
		t.Fatalf("want %d opened, %d refused, %d unanswered; got %+v", opened, refused, unanswered, c)
	}
}

// eachFamily runs f against an IPv4 and an IPv6 server.
func eachFamily(t *testing.T, f func(t *testing.T, server string, v6 bool)) {
	t.Run("ipv4", func(t *testing.T) { f(t, connServer, false) })
	t.Run("ipv6", func(t *testing.T) { f(t, connServer6, true) })
}

func TestConnOpened(t *testing.T) {
	eachFamily(t, func(t *testing.T, server string, v6 bool) {
		r, tn, clock := connRouter(t)
		openConn(t, r, tn, server, 41000, "video.example.org")
		serverSeg(t, r, tn, server, 41000, pshAck, []byte("data"))
		c := one(t, r)
		counts(t, c, 1, 0, 0)
		if c.UID != 10001 || c.Site != "video.example.org" || c.IPv6 != v6 || c.LastOpened != *clock/1000 {
			t.Fatalf("%+v", c)
		}
	})
}

func TestConnRefused(t *testing.T) {
	eachFamily(t, func(t *testing.T, server string, v6 bool) {
		r, tn, clock := connRouter(t)
		appSeg(t, r, tn, server, 41000, tcpSYN, nil)
		serverSeg(t, r, tn, server, 41000, tcpRST|tcpACK, nil)
		c := one(t, r)
		counts(t, c, 0, 1, 0)
		if c.Site != server || c.IPv6 != v6 || c.LastRefused != *clock/1000 {
			t.Fatalf("%+v", c)
		}
	})
}

func TestConnRefusedAfterOpening(t *testing.T) {
	r, tn, _ := connRouter(t)
	openConn(t, r, tn, connServer, 41000, "video.example.org")
	serverSeg(t, r, tn, connServer, 41000, tcpRST, nil)
	c := one(t, r)
	counts(t, c, 0, 1, 0)
	if c.LastOpened != 0 {
		t.Fatalf("time of a connection no longer counted as opened: %+v", c)
	}
}

func TestConnResetAfterDataStaysOpened(t *testing.T) {
	r, tn, _ := connRouter(t)
	openConn(t, r, tn, connServer, 41000, "video.example.org")
	serverSeg(t, r, tn, connServer, 41000, pshAck, []byte("data"))
	serverSeg(t, r, tn, connServer, 41000, tcpRST, nil)
	counts(t, one(t, r), 1, 0, 0)
}

func TestConnUnanswered(t *testing.T) {
	eachFamily(t, func(t *testing.T, server string, v6 bool) {
		r, tn, clock := connRouter(t)
		appSeg(t, r, tn, server, 41000, tcpSYN, nil)
		*clock += connWaitMs - 1
		none(t, r)
		*clock++
		c := one(t, r)
		counts(t, c, 0, 0, 1)
		if c.IPv6 != v6 || c.LastUnanswered != *clock/1000 {
			t.Fatalf("%+v", c)
		}
	})
}

func TestConnLateReply(t *testing.T) {
	r, tn, clock := connRouter(t)
	appSeg(t, r, tn, connServer, 41000, tcpSYN, nil)
	*clock += connWaitMs
	counts(t, one(t, r), 0, 0, 1)
	serverSeg(t, r, tn, connServer, 41000, synAck, nil)
	c := one(t, r)
	counts(t, c, 1, 0, 0)
	if c.LastUnanswered != 0 {
		t.Fatalf("%+v", c)
	}
}

func TestConnResentSYNCountsOnce(t *testing.T) {
	r, tn, _ := connRouter(t)
	for range 3 {
		appSeg(t, r, tn, connServer, 41000, tcpSYN, nil)
	}
	for range 2 {
		serverSeg(t, r, tn, connServer, 41000, synAck, nil)
	}
	counts(t, one(t, r), 1, 0, 0)
}

func TestConnQUICOpened(t *testing.T) {
	r, tn, _ := connRouter(t)
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	quicApp(t, r, tn, 41000, dcid, "video.example.org")
	quicServer(t, r, tn, 41000, quictest.SealServerInitial(quictest.V1, dcid, quictest.CryptoFrame(0, []byte("server hello"))))
	c := one(t, r)
	counts(t, c, 1, 0, 0)
	if c.Site != "video.example.org" {
		t.Fatalf("%+v", c)
	}
}

func TestConnQUICRefused(t *testing.T) {
	r, tn, _ := connRouter(t)
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	quicApp(t, r, tn, 41000, dcid, "video.example.org")
	quicServer(t, r, tn, 41000, quictest.SealServerInitial(quictest.V1, dcid, quicClose))
	counts(t, one(t, r), 0, 1, 0)
}

func TestConnQUICRefusedAfterRetry(t *testing.T) {
	r, tn, _ := connRouter(t)
	next := []byte{8, 7, 6, 5}
	quicApp(t, r, tn, 41000, []byte{1, 2, 3, 4, 5, 6, 7, 8}, "video.example.org")
	quicServer(t, r, tn, 41000, quicRetry(next))
	none(t, r)
	quicServer(t, r, tn, 41000, quictest.SealServerInitial(quictest.V1, next, quicClose))
	counts(t, one(t, r), 0, 1, 0)
}

// A Retry that comes late starts the wait again, so silence after it is
// still noticed.
func TestConnSilentAfterLateRetry(t *testing.T) {
	r, tn, clock := connRouter(t)
	quicApp(t, r, tn, 41000, []byte{1, 2, 3, 4, 5, 6, 7, 8}, "video.example.org")
	*clock += connWaitMs
	counts(t, one(t, r), 0, 0, 1)
	quicServer(t, r, tn, 41000, quicRetry([]byte{8, 7, 6, 5}))
	none(t, r)
	*clock += connWaitMs
	counts(t, one(t, r), 0, 0, 1)
}

func TestConnUnreachable(t *testing.T) {
	eachFamily(t, func(t *testing.T, server string, v6 bool) {
		r, tn, _ := connRouter(t)
		host, typ, code := HostIPv4, byte(3), byte(3)
		if v6 {
			host, typ, code = HostIPv6, 1, 4
		}
		own := tunnelAddr(tn, v6)
		r.fromApps(buildPacket(t, v6, protoUDP, host, server, 41000, 443, namelessInitial))
		drain(tn)
		quote := buildPacket(t, v6, protoUDP, own, server, 41000, 443, namelessInitial)
		r.fromTunnel(tn, unreachableFor(t, own, typ, code, quote))
		c := one(t, r)
		counts(t, c, 0, 1, 0)
		if c.Site != server || c.IPv6 != v6 {
			t.Fatalf("%+v", c)
		}
	})
}

func TestConnUnreachableIgnored(t *testing.T) {
	r, tn, clock := connRouter(t)
	own := tunnelAddr(tn, false)
	r.fromApps(quicTo(t, 41000, namelessInitial))
	quote := func(src string, sport uint16) []byte {
		return buildPacket(t, false, protoUDP, src, connServer, sport, 443, namelessInitial)
	}
	r.fromTunnel(tn, unreachableFor(t, own, 3, 4, quote(own, 41000)))        // packet too big
	r.fromTunnel(tn, unreachableFor(t, own, 3, 3, quote(own, 41999)))        // unknown connection
	r.fromTunnel(tn, unreachableFor(t, own, 3, 3, quote("10.9.0.2", 41000))) // another tunnel's address
	r.fromTunnel(tn, unreachableFor(t, "10.9.0.2", 3, 3, quote("10.9.0.2", 41000)))
	none(t, r)
	*clock += connWaitMs
	counts(t, one(t, r), 0, 0, 1) // still waiting, not settled by any of them
}

func TestConnNoIPv6InTunnel(t *testing.T) {
	r, tn, clock := connRouter(t)
	tn.addr6 = netip.Addr{}
	appSeg(t, r, tn, connServer6, 41000, tcpSYN, nil)
	*clock += connWaitMs
	none(t, r)
}

func TestConnNoIPv4InTunnel(t *testing.T) {
	r, tn, clock := connRouter(t)
	tn.addr4 = netip.Addr{}
	appSeg(t, r, tn, connServer, 41000, tcpSYN, nil)
	*clock += connWaitMs
	none(t, r)
}

// The direct exit answers for home-network addresses itself, with a RST.
func TestConnDirectExitRefusalIsNotServerFailure(t *testing.T) {
	r, tn, _ := connRouter(t)
	tn.direct = &directNet{opts: defaultDirectOpts()}
	appSeg(t, r, tn, "192.168.1.9", 41000, tcpSYN, nil)
	serverSeg(t, r, tn, "192.168.1.9", 41000, tcpRST|tcpACK, nil)
	none(t, r)
	appSeg(t, r, tn, "9.9.9.9", 41001, tcpSYN, nil)
	serverSeg(t, r, tn, "9.9.9.9", 41001, tcpRST|tcpACK, nil)
	counts(t, one(t, r), 0, 1, 0)
}

// A home-network address can't be reached through a country's tunnel. TV
// Router still sends it there, so the silence says nothing about the server.
func TestConnHomeAddressThroughTunnelIsNotServerFailure(t *testing.T) {
	for name, home := range map[string]string{"ipv4": "192.168.1.9", "ipv6": "fd00::9"} {
		t.Run(name, func(t *testing.T) {
			r, tn, clock := connRouter(t)
			appSeg(t, r, tn, home, 41000, tcpSYN, nil)
			if n := tn.pushed.Load(); n != 1 {
				t.Fatalf("%d packets sent into the tunnel, want 1", n)
			}
			*clock += connWaitMs
			none(t, r)
		})
	}
}

func TestConnBlockedByUsIsNotServerFailure(t *testing.T) {
	r, tn, _ := connRouter(t)
	openConn(t, r, tn, connServer, 41000, "tracker.example")
	serverSeg(t, r, tn, connServer, 41000, tcpRST, nil)
	c := one(t, r)
	counts(t, c, 1, 0, 0)
	if c.Site != connServer {
		t.Fatalf("%+v", c)
	}
}

func TestConnBlockedQUICIsNotUnanswered(t *testing.T) {
	r, tn, clock := connRouter(t)
	quicApp(t, r, tn, 41000, []byte{1, 2, 3, 4, 5, 6, 7, 8}, "tracker.example")
	*clock += connWaitMs
	none(t, r)
}

func TestConnNamedAfterClear(t *testing.T) {
	r, tn, _ := connRouter(t)
	openConn(t, r, tn, connServer, 41000, "")
	r.ClearCandidates()
	appSeg(t, r, tn, connServer, 41000, pshAck, clientHello(t, "video.example.org"))
	serverSeg(t, r, tn, connServer, 41000, pshAck, []byte("data"))
	none(t, r)
}

// connAddr is the i-th of many server addresses.
func connAddr(i int) string { return fmt.Sprintf("198.51.%d.%d", i>>8, i&0xff) }

func TestConnSettlesAfterEviction(t *testing.T) {
	r, tn, _ := connRouter(t)
	openConn(t, r, tn, connServer, 41000, "")
	for i := range maxConnRows {
		openConn(t, r, tn, connAddr(i), 41000, "")
	}
	serverSeg(t, r, tn, connServer, 41000, tcpRST, nil)
	for _, c := range results(t, r) {
		if c.Site == connServer {
			counts(t, c, 0, 1, 0)
			return
		}
	}
	t.Fatal("the refused address is missing")
}

func TestConnOffRecordsNothing(t *testing.T) {
	for name, off := range map[string]func(*Router) error{
		"switch":    func(r *Router) error { r.SetCandidates(false); return nil },
		"blocking":  func(r *Router) error { r.SetBlocking(false); return nil },
		"app level": func(r *Router) error { return r.SetAppLevels("10001=0") },
	} {
		t.Run(name, func(t *testing.T) {
			r, tn, _ := connRouter(t)
			if err := off(r); err != nil {
				t.Fatal(err)
			}
			openConn(t, r, tn, connServer, 41000, "")
			none(t, r)
		})
	}
}

func TestConnSwitchedOffMidway(t *testing.T) {
	r, tn, clock := connRouter(t)
	appSeg(t, r, tn, connServer, 41000, tcpSYN, nil)
	r.SetCandidates(false)
	serverSeg(t, r, tn, connServer, 41000, synAck, nil)
	none(t, r)
	r.SetCandidates(true)
	serverSeg(t, r, tn, connServer, 41000, synAck, nil)
	*clock += connWaitMs
	none(t, r)
}

func TestConnFullTableKeepsNewest(t *testing.T) {
	r, tn, clock := connRouter(t)
	for i := range maxConnRows + 1 {
		openConn(t, r, tn, connAddr(i), 41000, "")
		*clock++
	}
	got := map[string]bool{}
	for _, c := range results(t, r) {
		got[c.Site] = true
	}
	if len(got) != maxConnRows || got[connAddr(0)] || !got[connAddr(maxConnRows)] {
		t.Fatalf("%d results, first %v, last %v", len(got), got[connAddr(0)], got[connAddr(maxConnRows)])
	}
}

// With every place taken by a connection still waiting, a new one isn't
// watched; once they have run out of time there is room again.
func TestConnWaitingIsBounded(t *testing.T) {
	r, tn, clock := connRouter(t)
	for i := range maxConnPending + 1 {
		appSeg(t, r, tn, connAddr(i), 41000, tcpSYN, nil)
	}
	*clock += connWaitMs
	appSeg(t, r, tn, connServer, 41000, tcpSYN, nil)
	serverSeg(t, r, tn, connServer, 41000, tcpRST, nil)
	c := results(t, r)
	if len(c) != maxConnRows {
		t.Fatalf("%d results", len(c))
	}
	refused := false
	for _, x := range c {
		if x.Site == connAddr(maxConnPending) {
			t.Fatal("a connection past the limit was watched")
		}
		refused = refused || x.Site == connServer && x.Refused == 1
	}
	if !refused {
		t.Fatal("no room after the others ran out of time")
	}
}

func TestConnSharedAddress(t *testing.T) {
	r, tn, _ := connRouter(t)
	openConn(t, r, tn, connServer, 41000, "a.example.org")
	openConn(t, r, tn, connServer, 41001, "b.example.org")
	serverSeg(t, r, tn, connServer, 41000, pshAck, []byte("data"))
	serverSeg(t, r, tn, connServer, 41001, tcpRST, nil)
	c := results(t, r)
	if len(c) != 2 || c[0].Site != "b.example.org" || c[1].Site != "a.example.org" { // failures first
		t.Fatalf("%+v", c)
	}
	counts(t, c[0], 0, 1, 0)
	counts(t, c[1], 1, 0, 0)
}

func TestConnFailureNamedByLookup(t *testing.T) {
	r, tn, _ := connRouter(t)
	lookedUp(t, r, tn, 40000, "video.example.org", connServer)
	appSeg(t, r, tn, connServer, 41000, tcpSYN, nil)
	serverSeg(t, r, tn, connServer, 41000, tcpRST|tcpACK, nil)
	c := one(t, r)
	counts(t, c, 0, 1, 0)
	if c.Site != "video.example.org" || c.FromLookup != 1 {
		t.Fatalf("%+v", c)
	}
}

func TestConnNameBeatsLookup(t *testing.T) {
	// The same name again is no longer only a guess either.
	for _, sni := range []string{"other.example.org", "video.example.org"} {
		r, tn, _ := connRouter(t)
		lookedUp(t, r, tn, 40000, "video.example.org", connServer)
		openConn(t, r, tn, connServer, 41000, sni)
		c := one(t, r)
		counts(t, c, 1, 0, 0)
		if c.Site != sni || c.FromLookup != 0 {
			t.Fatalf("%+v", c)
		}
	}
}

func TestConnLookupIsPerApp(t *testing.T) {
	r, tn, _ := connRouter(t)
	r.owner = uidByPort{40000: 10001, 41000: 10002}
	if err := r.SetUidMap("10001=UK\n10002=UK"); err != nil {
		t.Fatal(err)
	}
	lookedUp(t, r, tn, 40000, "video.example.org", connServer)
	openConn(t, r, tn, connServer, 41000, "")
	if c := one(t, r); c.UID != 10002 || c.Site != connServer || c.FromLookup != 0 {
		t.Fatalf("%+v", c)
	}
}

// A full table of looked-up addresses drops the one used longest ago.
func TestConnLookupsAreBounded(t *testing.T) {
	r, tn, _ := connRouter(t)
	l := r.ab.conns
	for i := range maxConnNames + 1 {
		l.looked(10001, fmt.Sprintf("h%d.example.org", i), []netip.Addr{netip4(connAddr(i))})
	}
	if len(l.names) != maxConnNames {
		t.Fatalf("%d addresses kept", len(l.names))
	}
	openConn(t, r, tn, connAddr(0), 41000, "")
	if c := one(t, r); c.Site != connAddr(0) {
		t.Fatalf("oldest lookup kept: %+v", c)
	}
	r.ClearCandidates()
	if len(l.names) != 0 {
		t.Fatal("looked-up names kept after a clear")
	}
}

func TestConnLastBytes(t *testing.T) {
	r, tn, _ := connRouter(t)
	for i, n := range []int{5000, 300} {
		sport := uint16(41000 + i)
		openConn(t, r, tn, connServer, sport, "video.example.org")
		for left := n; left > 0; left -= 1000 {
			serverSeg(t, r, tn, connServer, sport, pshAck, make([]byte, min(left, 1000)))
		}
		if c := one(t, r); c.LastBytes != int64(n) || c.Opened != int64(i+1) {
			t.Fatalf("connection %d: %+v", i, c)
		}
	}
}

// Connections that turn out to be for another site leave the address's own
// figure as it was.
func TestConnLastBytesAfterOthersMoveAway(t *testing.T) {
	r, tn, _ := connRouter(t)
	openConn(t, r, tn, connServer, 41000, "")
	serverSeg(t, r, tn, connServer, 41000, pshAck, make([]byte, 700))
	openConn(t, r, tn, connServer, 41001, "")
	openConn(t, r, tn, connServer, 41002, "")
	for _, sport := range []uint16{41001, 41002} {
		appSeg(t, r, tn, connServer, sport, pshAck, clientHello(t, "video.example.org"))
	}
	for _, c := range results(t, r) {
		if c.Site == connServer {
			counts(t, c, 1, 0, 0)
			if c.LastBytes != 700 {
				t.Fatalf("%+v", c)
			}
			return
		}
	}
	t.Fatal("the address is missing")
}

func TestConnGroupsAddressesOfOneSite(t *testing.T) {
	r, tn, _ := connRouter(t)
	openConn(t, r, tn, connServer, 41000, "video.example.org")
	openConn(t, r, tn, "203.0.113.8", 41000, "video.example.org")
	counts(t, one(t, r), 2, 0, 0)
}

func TestConnClear(t *testing.T) {
	r, tn, _ := connRouter(t)
	openConn(t, r, tn, connServer, 41000, "")
	r.ClearCandidates()
	none(t, r)
}

func connOf(r *Router, proto uint8, sport uint16) *connWatch {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.flows[flowKey{proto, sport, netip4(connServer), 443}].conn
}

func TestDeliveredWatchedPacketAllocatesNothing(t *testing.T) {
	r, tn, _ := connRouter(t)
	openConn(t, r, tn, connServer, 41000, "video.example.org")
	serverSeg(t, r, tn, connServer, 41000, pshAck, []byte("data"))
	w := connOf(r, protoTCP, 41000)
	p, _ := parse(buildPacket(t, false, protoTCP, connServer, tunnelAddr(tn, false), 443, 41000, make([]byte, 1200)))
	if a := testing.AllocsPerRun(1000, func() { r.ab.conns.fromServer(w, p) }); a != 0 {
		t.Errorf("%.1f allocations per packet, want 0", a)
	}
}

// A QUIC flow that carries on after a long pause isn't a new connection.
func TestConnResumedQUICIsNotNew(t *testing.T) {
	for name, payload := range map[string][]byte{"short header": {0x40, 1, 2, 3, 4, 5, 6, 7, 8}, "empty": nil} {
		t.Run(name, func(t *testing.T) {
			r, _, clock := connRouter(t)
			r.fromApps(quicTo(t, 41000, payload))
			*clock += connWaitMs
			none(t, r)
		})
	}
}

// forgetting lists what makes the router forget an app's live flows. Each
// prepares r and returns the change itself.
var forgetting = map[string]func(t *testing.T, r *Router, tn *tunnel) (change func()){
	"app map": func(t *testing.T, r *Router, _ *tunnel) func() {
		fakeTunnel(r, "IN")
		return func() {
			if err := r.SetUidMap("10001=IN"); err != nil {
				t.Fatal(err)
			}
		}
	},
	"tunnel removed": func(t *testing.T, r *Router, _ *tunnel) func() {
		return func() {
			if err := r.RemoveTunnel("UK"); err != nil {
				t.Fatal(err)
			}
		}
	},
	"spare config": func(t *testing.T, r *Router, tn *tunnel) func() {
		priv, pub, _, _ := genKey(t)
		tn.confs = []string{"", fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:9\n", priv, pub)}
		return func() {
			r.switchConfig(tn, false)
			if r.tuns["UK"] == tn {
				t.Fatal("not switched")
			}
			t.Cleanup(func() { _ = r.RemoveTunnel("UK") })
		}
	},
	"direct exit restarted": func(t *testing.T, r *Router, _ *tunnel) func() {
		opts := defaultDirectOpts()
		opts.dial = func(ctx context.Context, _, _ string) (net.Conn, error) { // a server that stays silent
			<-ctx.Done()
			return nil, ctx.Err()
		}
		start := func(ipv6 bool) {
			if err := r.setDirect([]netip.Addr{netip4("203.0.113.53")}, ipv6, opts); err != nil {
				t.Fatal(err)
			}
		}
		start(false)
		t.Cleanup(r.RemoveDirect)
		if err := r.SetUidMap("10001=" + DirectExit); err != nil {
			t.Fatal(err)
		}
		return func() { start(true) }
	},
}

// The answer to a connection the router has forgotten can't be seen, so its
// silence isn't the server's.
func TestConnForgottenByUsIsNotUnanswered(t *testing.T) {
	for name, prepare := range forgetting {
		t.Run(name, func(t *testing.T) {
			r, tn, clock := connRouter(t)
			change := prepare(t, r, tn)
			appSeg(t, r, tn, connServer, 41000, tcpSYN, nil)
			change()
			if len(r.flows) != 0 {
				t.Fatal("the flow is still there")
			}
			*clock += connWaitMs
			none(t, r)
		})
	}
}

// One that had already waited its full time counts, read or not: silence is
// what makes the router switch configs, so this is the evidence.
func TestConnUnansweredBeforeForgottenCounts(t *testing.T) {
	for name, prepare := range forgetting {
		t.Run(name, func(t *testing.T) {
			r, tn, clock := connRouter(t)
			change := prepare(t, r, tn)
			appSeg(t, r, tn, connServer, 41000, tcpSYN, nil)
			*clock += connWaitMs
			change()
			counts(t, one(t, r), 0, 0, 1)
		})
	}
}

// An ICMP error doesn't end a connection: the app may try again and connect.
func TestConnOpenedAfterUnreachable(t *testing.T) {
	r, tn, clock := connRouter(t)
	own := tunnelAddr(tn, false)
	appSeg(t, r, tn, connServer, 41000, tcpSYN, nil)
	for range 2 { // one for each SYN sent
		r.fromTunnel(tn, unreachableFor(t, own, 3, 1, buildPacket(t, false, protoTCP, own, connServer, 41000, 443, nil)))
	}
	*clock += connWaitMs
	counts(t, one(t, r), 0, 1, 0) // silence after it: still refused, and once
	serverSeg(t, r, tn, connServer, 41000, synAck, nil)
	appSeg(t, r, tn, connServer, 41000, pshAck, clientHello(t, "video.example.org"))
	serverSeg(t, r, tn, connServer, 41000, pshAck, []byte("data"))
	c := one(t, r)
	counts(t, c, 1, 0, 0)
	if c.LastRefused != 0 {
		t.Fatalf("%+v", c)
	}
}

func TestConnRetryAfterUnreachable(t *testing.T) {
	r, tn, clock := connRouter(t)
	own := tunnelAddr(tn, false)
	r.fromApps(quicTo(t, 41000, namelessInitial))
	r.fromTunnel(tn, unreachableFor(t, own, 3, 1, buildPacket(t, false, protoUDP, own, connServer, 41000, 443, namelessInitial)))
	quicServer(t, r, tn, 41000, quicRetry([]byte{8, 7, 6, 5}))
	none(t, r)
	*clock += connWaitMs
	counts(t, one(t, r), 0, 0, 1)
}

// An app that gives up and uses the port again: the first connection never
// had its time to be answered in.
func TestConnReplacedOnReusedPortIsNotUnanswered(t *testing.T) {
	r, tn, clock := connRouter(t)
	appSeg(t, r, tn, connServer, 41000, tcpSYN, nil)
	*clock += 1000
	r.fromApps(tcpAt(t, connServer, 41000, 443, tcpSYN, 900000, nil))
	serverSeg(t, r, tn, connServer, 41000, synAck, nil)
	*clock += connWaitMs
	counts(t, one(t, r), 1, 0, 0)
}

// A client acts on one Retry only, so a second one changes nothing.
func TestConnSecondRetryIgnored(t *testing.T) {
	next, other := []byte{8, 7, 6, 5}, []byte{4, 3, 2, 1}
	t.Run("refusal", func(t *testing.T) {
		r, tn, _ := connRouter(t)
		r.fromApps(quicTo(t, 41000, namelessInitial))
		quicServer(t, r, tn, 41000, quicRetry(next))
		quicServer(t, r, tn, 41000, quicRetry(other))
		quicServer(t, r, tn, 41000, quictest.SealServerInitial(quictest.V1, next, quicClose))
		counts(t, one(t, r), 0, 1, 0)
	})
	t.Run("silence", func(t *testing.T) {
		r, tn, clock := connRouter(t)
		r.fromApps(quicTo(t, 41000, namelessInitial))
		quicServer(t, r, tn, 41000, quicRetry(next))
		*clock += connWaitMs - 1
		quicServer(t, r, tn, 41000, quicRetry(other))
		*clock++
		counts(t, one(t, r), 0, 0, 1)
		quicServer(t, r, tn, 41000, quicRetry(other))
		counts(t, one(t, r), 0, 0, 1)
	})
}

// A server may answer an app that has hung up with a RST.
func TestConnResetAfterAppClosedStaysOpened(t *testing.T) {
	for name, flags := range map[string]byte{"FIN": tcpFIN | tcpACK, "RST": tcpRST} {
		t.Run(name, func(t *testing.T) {
			r, tn, _ := connRouter(t)
			openConn(t, r, tn, connServer, 41000, "")
			appSeg(t, r, tn, connServer, 41000, flags, nil)
			serverSeg(t, r, tn, connServer, 41000, tcpRST, nil)
			counts(t, one(t, r), 1, 0, 0)
		})
	}
}

// The direct exit answers the app with the same RST whatever went wrong, so
// it has to say itself whose doing that was.
func TestConnDirectExitCauses(t *testing.T) {
	fails := func(err error) func(context.Context, string, string) (net.Conn, error) {
		return func(_ context.Context, network, _ string) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Net: network, Err: err}
		}
	}
	errno := func(e syscall.Errno) func(context.Context, string, string) (net.Conn, error) {
		return fails(os.NewSyscallError("connect", e))
	}
	// Go's own error for a dial that ran out of time.
	timeout := func(ctx context.Context, network, address string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, 0)
		defer cancel()
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	for _, c := range []struct {
		name                string
		proto               uint8
		dial                func(context.Context, string, string) (net.Conn, error) // nil: the connection limit is reached
		refused, unanswered int64
	}{
		{"limit", protoTCP, nil, 0, 0},
		{"no network", protoTCP, errno(syscall.ENETUNREACH), 0, 0},
		{"local failure", protoTCP, errno(syscall.EMFILE), 0, 0},
		{"dial timeout", protoTCP, timeout, 0, 1},
		{"system timeout", protoTCP, errno(syscall.ETIMEDOUT), 0, 1},
		{"refused", protoTCP, errno(syscall.ECONNREFUSED), 1, 0},
		{"reset", protoTCP, errno(syscall.ECONNRESET), 1, 0},
		{"host unreachable", protoTCP, errno(syscall.EHOSTUNREACH), 1, 0},
		{"UDP limit", protoUDP, nil, 0, 0},
		{"UDP no network", protoUDP, errno(syscall.ENETUNREACH), 0, 0},
		{"UDP host unreachable", protoUDP, errno(syscall.EHOSTUNREACH), 0, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, tn, clock := connRouter(t)
			opts := defaultDirectOpts()
			opts.dial = c.dial
			if err := r.setDirect([]netip.Addr{netip4("203.0.113.53")}, false, opts); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(r.RemoveDirect)
			if err := r.SetUidMap("10001=" + DirectExit); err != nil {
				t.Fatal(err)
			}
			// A slow report: were the RST sent first, it would be counted.
			d := r.tuns[DirectExit].direct
			report := d.opts.failed
			d.opts.failed = func(proto uint8, id stack.TransportEndpointID, err error) {
				time.Sleep(20 * time.Millisecond)
				report(proto, id, err)
			}
			if c.dial == nil {
				active := &d.active
				active.Store(maxDirectConns)
				defer active.Store(0)
			}
			if c.proto == protoTCP {
				appSeg(t, r, tn, connServer, 41000, tcpSYN, nil)
				h, _ := r.host.(*hostCapture)
				waitFor(t, "the RST", &lineLog{}, func() bool { return len(h.take()) > 0 })
			} else {
				r.fromApps(quicTo(t, 41000, namelessInitial))
				w := connOf(r, protoUDP, 41000)
				waitFor(t, "the cause", &lineLog{}, func() bool { return w.state.Load() == connDone })
				*clock += connWaitMs
			}
			if c.refused+c.unanswered == 0 {
				none(t, r)
				return
			}
			counts(t, one(t, r), 0, c.refused, c.unanswered)
		})
	}
}

// Traffic on UDP 443 that never looks like an established QUIC connection
// must not be read for as long as it lasts.
func TestConnStopsReadingOtherUDP(t *testing.T) {
	r, tn, _ := connRouter(t)
	r.fromApps(quicTo(t, 41000, namelessInitial))
	for range maxQUICReplies {
		quicServer(t, r, tn, 41000, []byte("\x80 not quic either"))
	}
	counts(t, one(t, r), 1, 0, 0)
	w := connOf(r, protoUDP, 41000)
	p, _ := parse(buildPacket(t, false, protoUDP, connServer, tunnelAddr(tn, false), 443, 41000, []byte("\x80 not quic either")))
	if a := testing.AllocsPerRun(1000, func() { r.ab.conns.fromServer(w, p) }); a != 0 {
		t.Errorf("%.1f allocations per packet, want 0", a)
	}
}

// Packets, reads and clears happen on different goroutines; -race checks
// them, and the final counts that nothing was lost or counted twice.
func TestConnConcurrent(t *testing.T) {
	r, tn, _ := connRouter(t)
	const conns = 50
	hello := clientHello(t, "video.example.org")
	var wg sync.WaitGroup
	for i := range conns {
		sport := uint16(41000 + i)
		appSeg(t, r, tn, connServer, sport, tcpSYN, nil)
		wg.Go(func() {
			for range 3 {
				serverSeg(t, r, tn, connServer, sport, synAck, nil)
			}
			serverSeg(t, r, tn, connServer, sport, pshAck, []byte("data"))
		})
		wg.Go(func() { appSeg(t, r, tn, connServer, sport, pshAck, hello) })
		wg.Go(func() { _ = r.CandidatesJSON() })
	}
	wg.Wait()
	counts(t, one(t, r), conns, 0, 0)
	for i := range conns {
		wg.Go(func() { openConn(t, r, tn, connServer, uint16(42000+i), "") })
		wg.Go(r.ClearCandidates)
	}
	wg.Wait()
	r.SetCandidates(false)
	none(t, r)
}

// What a proxy says about a site counts; trouble with the proxy itself says
// nothing about the site.
func TestConnProxyCauses(t *testing.T) {
	const site = "203.0.113.99" // nothing is there
	run := func(t *testing.T, link string) *Router {
		r, uk, _ := connRouter(t)
		if err := r.AddTunnel("SE", link); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.RemoveTunnel("SE") })
		if err := r.SetUidMap("10001=SE"); err != nil {
			t.Fatal(err)
		}
		appSeg(t, r, uk, site, 41000, tcpSYN, nil) // empties UK's queue, not the proxy's
		h, _ := r.host.(*hostCapture)
		waitFor(t, "the RST", &lineLog{}, func() bool { return len(h.take()) > 0 })
		return r
	}
	t.Run("site refused", func(t *testing.T) {
		s := proxytest.NewSOCKS5(t, proxytest.NewNet(t, "203.0.113.50"), "someuser", "somepass")
		counts(t, one(t, run(t, s.Link)), 0, 1, 0)
	})
	t.Run("proxy refused", func(t *testing.T) {
		old := proxyclient.DialHost
		proxyclient.DialHost = func(_ context.Context, network, _ string) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Net: network, Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}
		}
		t.Cleanup(func() { proxyclient.DialHost = old })
		none(t, run(t, "socks5://203.0.113.2:1080"))
	})
}
