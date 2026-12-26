package tvroute

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/legogit007/tv-router/golib/internal/quictest"
)

// quicTo is a UDP packet from the app to port 443 of the test server.
func quicTo(t *testing.T, sport uint16, payload []byte) []byte {
	return buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.7", sport, 443, payload)
}

// forwarded sends b and reports whether it went on into the tunnel.
func forwarded(r *Router, tn *tunnel, b []byte) bool {
	before := pushed(tn)
	r.fromApps(b)
	ok := pushed(tn) > before
	drain(tn)
	return ok
}

// The router reads the SNI of QUIC Initials (split over two packets, in the
// wrong order, as Chrome sends them) and drops the flow of a listed name.
func TestQUICSNIBlockedAcrossPackets(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	dcid := []byte{9, 8, 7, 6, 5, 4, 3, 2}
	initials := func(sni string) (first, second []byte) {
		hs := clientHello(t, sni)[5:]
		half := len(hs) / 2
		return quictest.SealInitial(dcid, quictest.CryptoFrame(half, hs[half:])),
			quictest.SealInitial(dcid, quictest.CryptoFrame(0, hs[:half]))
	}

	later, first := initials("cdn.ads.example.com")
	if !forwarded(r, tn, quicTo(t, 45000, later)) {
		t.Fatal("the half without offset 0 must go on while the name is unknown")
	}
	if forwarded(r, tn, quicTo(t, 45000, first)) {
		t.Fatal("the packet completing a listed name was forwarded")
	}
	if forwarded(r, tn, quicTo(t, 45000, []byte("1-RTT data"))) {
		t.Fatal("a later packet of a blocked QUIC flow was forwarded")
	}
	if got := h.take(); len(got) != 2 || got[0][9] != protoICMP || got[1][20] != icmpUnreachable || got[1][21] != icmpPortClosed {
		t.Fatalf("the app wasn't told: %x", got)
	}
	var s BlockStatus
	jsonInto(t, r.BlockStatusJSON(), &s)
	if len(s.Apps) != 1 || s.Apps[0].QUIC != 1 {
		t.Fatalf("QUIC block not counted: %+v", s.Apps)
	}

	later, first = initials("video.example.net")
	for i, b := range [][]byte{later, first, []byte("1-RTT data")} {
		if !forwarded(r, tn, quicTo(t, 45001, b)) {
			t.Fatalf("packet %d of an unlisted name was held", i)
		}
	}
}

// Datagrams on UDP 443 that aren't QUIC are read for maxQUICPkts packets,
// then the flow is left alone. None is ever held.
func TestQUICGivesUpOnOtherTraffic(t *testing.T) {
	r, tn, _ := labRouter(t, fullConf)
	for i := range 2 * maxQUICPkts {
		if !forwarded(r, tn, quicTo(t, 45100, []byte("not quic at all"))) {
			t.Fatalf("datagram %d held", i)
		}
	}
	r.mu.Lock()
	var pending bool
	for _, f := range r.flows {
		pending = f.ab.pending
	}
	r.mu.Unlock()
	if pending {
		t.Fatal("still inspecting after maxQUICPkts datagrams")
	}
}

// An app that stalls mid-ClientHello for helloMaxMs gets its flow let
// through uninspected (fail open); one that doesn't stall is still read.
func TestClientHelloStallFailsOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, tn, h := labRouter(t, fullConf)
		ch := clientHello(t, "x.ads.example.com")
		// The name sits past the first 100 bytes, so the first two segments
		// leave the filter asking for more.
		send := func(port uint16, wait time.Duration) (refused bool) {
			r.fromApps(tcpTo(t, "203.0.113.7", port, 443, 0x02, nil))
			for i, part := range [][]byte{ch[:50], ch[50:100], ch[100:]} {
				r.fromApps(tcpTo(t, "203.0.113.7", port, 443, 0x18, part))
				if i == 0 {
					time.Sleep(wait)
				}
			}
			for _, b := range h.take() {
				refused = refused || b[20+13]&tcpRST != 0
			}
			drain(tn)
			return refused
		}
		if !send(45200, helloMaxMs*time.Millisecond-time.Millisecond) {
			t.Fatal("a ClientHello finished in time was not read")
		}
		if send(45201, helloMaxMs*time.Millisecond) {
			t.Fatal("a stalled ClientHello was still held back for inspection")
		}
	})
}
