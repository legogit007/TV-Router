package tvroute

import (
	"encoding/json"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// countingOwner returns uid for every lookup and counts the calls.
type countingOwner struct {
	uid   int
	calls atomic.Int64
}

func (c *countingOwner) OwnerUid(int, string, int, string, int) int {
	c.calls.Add(1)
	return c.uid
}

// fakeTunnel is a tunnel with no WireGuard device: packets pushed to it are
// counted, which is all the flow-table logic needs.
func fakeTunnel(r *Router, country string) *tunnel {
	t := &tunnel{country: country, addr4: netip.MustParseAddr("10.2.0.2")}
	t.pipe = newPipeTUN(1420, func([]byte) {})
	r.tuns[country] = t
	return t
}

func udpFromApp(t testing.TB, sport uint16) []byte {
	return buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", sport, 443, []byte("x"))
}

// uidByPort returns a UID chosen by the app's local port, so one router can
// carry several "apps" in a unit test.
type uidByPort map[int]int

func (u uidByPort) OwnerUid(_ int, _ string, lport int, _ string, _ int) int {
	if uid, ok := u[lport]; ok {
		return uid
	}
	return -1
}

// TestAppCountersCountEachAppSeparately checks the per-app byte counters
// behind the live speed display: outgoing and reply bytes are counted
// per app, an unmapped app's dropped traffic is not counted, and an
// unsolicited packet from the tunnel is not counted.
func TestAppCountersCountEachAppSeparately(t *testing.T) {
	r := NewRouter(nil, uidByPort{5001: 10001, 5002: 10002, 5003: 10003})
	tn := fakeTunnel(r, "UK")
	if err := r.SetUidMap("10001=UK\n10002=UK"); err != nil { // 10003 has no country
		t.Fatal(err)
	}
	send := func(sport uint16, n int) int {
		b := buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", sport, 443, make([]byte, n))
		r.fromApps(b)
		return len(b)
	}
	reply := func(dport uint16, n int) int {
		b := buildPacket(t, false, protoUDP, "203.0.113.9", "10.2.0.2", 443, dport, make([]byte, n))
		r.fromTunnel(tn, b)
		return len(b)
	}
	tx1 := send(5001, 100) + send(5001, 200)
	rx1 := reply(5001, 1000)
	tx2 := send(5002, 50)
	send(5003, 999)   // unmapped: dropped, not counted
	reply(5009, 4000) // no such flow: unsolicited, not counted

	var s Status
	if err := json.Unmarshal([]byte(r.StatusJSON()), &s); err != nil {
		t.Fatal(err)
	}
	got := map[int]AppStatus{}
	for _, a := range s.Apps {
		got[a.UID] = a
	}
	if a := got[10001]; a.TxBytes != int64(tx1) || a.RxBytes != int64(rx1) {
		t.Errorf("app 10001 = %+v, want tx %d rx %d", a, tx1, rx1)
	}
	if a := got[10002]; a.TxBytes != int64(tx2) || a.RxBytes != 0 {
		t.Errorf("app 10002 = %+v, want tx %d rx 0", a, tx2)
	}
	if _, ok := got[10003]; ok || len(s.Apps) != 2 {
		t.Errorf("apps = %+v, want only 10001 and 10002", s.Apps)
	}
}

func TestFlowTableIsCapped(t *testing.T) {
	owner := &countingOwner{uid: 10001}
	r := NewRouter(nil, owner)
	fakeTunnel(r, "UK")
	if err := r.mapUID(10001, "UK"); err != nil {
		t.Fatal(err)
	}
	const extra = 10
	for i := range maxFlows + extra {
		// distinct remote port + local port per flow
		b := buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", uint16(1024+i%60000), uint16(1+i/60000), nil)
		r.fromApps(b)
	}
	if got := len(r.flows); got != maxFlows {
		t.Errorf("flows = %d, want cap %d", got, maxFlows)
	}
	if got := r.flowFull.Load(); got != extra {
		t.Errorf("flowFull = %d, want %d", got, extra)
	}
	if got := owner.calls.Load(); got != maxFlows {
		t.Errorf("owner lookups = %d, want %d (no lookup once full)", got, maxFlows)
	}
	var s Status
	if err := json.Unmarshal([]byte(r.StatusJSON()), &s); err != nil || s.FlowLimitPkts != extra {
		t.Errorf("status flowLimitPackets = %d (%v), want %d", s.FlowLimitPkts, err, extra)
	}
}

func TestFailedLookupIsCachedBriefly(t *testing.T) {
	synctest.Test(t, testFailedLookupIsCachedBriefly)
}

func testFailedLookupIsCachedBriefly(t *testing.T) {
	owner := &countingOwner{uid: -1} // owner unknown
	r := NewRouter(nil, owner)
	fakeTunnel(r, "UK")
	b := udpFromApp(t, 40000)
	for range 100 {
		r.fromApps(append([]byte(nil), b...))
	}
	if got := owner.calls.Load(); got != 1 {
		t.Fatalf("owner lookups within TTL = %d, want 1", got)
	}
	if got := r.unrout.Load(); got != 100 {
		t.Errorf("unrouted = %d, want 100 (all dropped, none leaked)", got)
	}
	time.Sleep(negTTL - time.Millisecond)
	r.fromApps(append([]byte(nil), b...))
	if got := owner.calls.Load(); got != 1 {
		t.Errorf("owner lookups 1 ms before the TTL = %d, want 1", got)
	}
	time.Sleep(time.Millisecond)
	r.fromApps(append([]byte(nil), b...))
	if got := owner.calls.Load(); got != 2 {
		t.Errorf("owner lookups at the TTL = %d, want 2", got)
	}
	// A new mapping makes the cached failure irrelevant at once.
	owner.uid = 10001
	if err := r.mapUID(10001, "UK"); err != nil {
		t.Fatal(err)
	}
	r.fromApps(append([]byte(nil), b...))
	if len(r.flows) != 1 {
		t.Errorf("flow not created right after mapUID (flows=%d)", len(r.flows))
	}
}

func TestNegativeCacheIsBounded(t *testing.T) {
	r := NewRouter(nil, &countingOwner{uid: -1})
	for i := range maxNeg + 50 {
		r.fromApps(udpFromApp(t, uint16(1024+i)))
	}
	if got := len(r.neg); got != maxNeg {
		t.Errorf("neg entries = %d, want cap %d", got, maxNeg)
	}
}

func TestSetUidMapMovesOnlyChangedApps(t *testing.T) {
	owner := fakeOwner{443: 10001, 444: 10002}
	r := NewRouter(nil, owner)
	uk, in := fakeTunnel(r, "UK"), fakeTunnel(r, "IN")
	if err := r.SetUidMap("10001=UK\n10002=UK\n"); err != nil {
		t.Fatal(err)
	}
	a := buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", 40000, 443, nil)
	b := buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", 40001, 444, nil)
	r.fromApps(append([]byte(nil), a...))
	r.fromApps(append([]byte(nil), b...))
	keyA := flowKey{protoUDP, 40000, netip.MustParseAddr("203.0.113.9"), 443}
	keyB := flowKey{protoUDP, 40001, netip.MustParseAddr("203.0.113.9"), 444}
	if r.flows[keyA].t != uk || r.flows[keyB].t != uk {
		t.Fatal("initial flows not on UK")
	}

	// Unknown country: rejected, nothing changes.
	if err := r.SetUidMap("10001=US"); err == nil {
		t.Fatal("mapping to a missing tunnel was accepted")
	}
	if r.uids[10001] != "UK" || len(r.flows) != 2 {
		t.Fatal("failed SetUidMap changed state")
	}
	if err := r.SetUidMap("x=UK"); err == nil {
		t.Fatal("malformed entry accepted")
	}

	// App 10001 moves to IN; app 10002 is unchanged and keeps its flow.
	if err := r.SetUidMap("10001=IN\n10002=UK"); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.flows[keyA]; ok {
		t.Error("moved app's old flow kept (would still exit via UK)")
	}
	if r.flows[keyB] == nil || r.flows[keyB].t != uk {
		t.Error("unchanged app lost its flow")
	}
	r.fromApps(append([]byte(nil), a...))
	if r.flows[keyA] == nil || r.flows[keyA].t != in {
		t.Error("moved app not routed via IN after SetUidMap")
	}

	// App 10001 unmapped entirely: its flow goes and its packets are dropped.
	if err := r.SetUidMap("10002=UK"); err != nil {
		t.Fatal(err)
	}
	before := r.unrout.Load()
	r.fromApps(append([]byte(nil), a...))
	if _, ok := r.flows[keyA]; ok || r.unrout.Load() != before+1 {
		t.Error("unmapped app was not dropped")
	}
}

func TestRemoveTunnelDropsItsApps(t *testing.T) {
	r := NewRouter(nil, fakeOwner{443: 10001})
	fakeTunnel(r, "UK")
	fakeTunnel(r, "IN")
	if err := r.SetUidMap("10001=UK"); err != nil {
		t.Fatal(err)
	}
	a := buildPacket(t, false, protoUDP, HostIPv4, "203.0.113.9", 40000, 443, nil)
	r.fromApps(append([]byte(nil), a...))
	if err := r.RemoveTunnel("uk"); err != nil {
		t.Fatal(err)
	}
	if got := r.Countries(); got != "IN" {
		t.Errorf("Countries() = %q, want IN", got)
	}
	if len(r.flows) != 0 || len(r.uids) != 0 {
		t.Errorf("flows=%d uids=%d after RemoveTunnel, want 0", len(r.flows), len(r.uids))
	}
	before := r.unrout.Load()
	r.fromApps(append([]byte(nil), a...))
	if r.unrout.Load() != before+1 {
		t.Error("packet of removed tunnel's app was not dropped")
	}
	if r.RemoveTunnel("UK") == nil {
		t.Error("removing a missing tunnel succeeded")
	}
}

// panickingOwner panics on its first lookup only.
type panickingOwner struct{ done atomic.Bool }

func (p *panickingOwner) OwnerUid(int, string, int, string, int) int {
	if p.done.CompareAndSwap(false, true) {
		panic("lookup failed")
	}
	return 10001
}

// TestPanicDropsOnlyThatPacket checks fromAppsSafe: a panic while handling
// one app packet drops that packet and nothing else, so routing carries on
// (it must not end the TUN reader and take every app's network with it).
func TestPanicDropsOnlyThatPacket(t *testing.T) {
	r := NewRouter(nil, &panickingOwner{})
	tn := fakeTunnel(r, "UK")
	if err := r.SetUidMap("10001=UK"); err != nil {
		t.Fatal(err)
	}
	r.fromAppsSafe(udpFromApp(t, 5001)) // must not panic
	if r.pktPanics.Load() != 1 || tn.pushed.Load() != 0 {
		t.Fatalf("after the panic: panics %d, pushed %d; want 1, 0", r.pktPanics.Load(), tn.pushed.Load())
	}
	r.fromAppsSafe(udpFromApp(t, 5001))
	if tn.pushed.Load() != 1 {
		t.Fatalf("next packet pushed %d, want 1: routing didn't carry on", tn.pushed.Load())
	}
}

// gcFlows forgets a flow only once it has been idle for flowIdle, and a
// failed lookup once it has expired, checked on its real 30 s tick.
func TestGCForgetsIdleFlowsAndExpiredLookups(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := NewRouter(nil, uidByPort{40000: 10001, 40001: 10001})
		tn := fakeTunnel(r, "UK")
		if err := r.mapUID(10001, "UK"); err != nil {
			t.Fatal(err)
		}
		r.fromApps(udpFromApp(t, 40000)) // goes idle
		r.fromApps(udpFromApp(t, 40001)) // keeps sending
		r.fromApps(udpFromApp(t, 40002)) // no owner: a failed lookup
		counts := func() (flows, neg int) {
			r.mu.Lock()
			defer r.mu.Unlock()
			return len(r.flows), len(r.neg)
		}
		if f, n := counts(); f != 2 || n != 1 {
			t.Fatalf("flows %d, failed lookups %d", f, n)
		}
		stop := make(chan struct{})
		r.wg.Add(1)
		go r.gcFlows(stop)

		time.Sleep(gcEvery)
		synctest.Wait()
		if f, n := counts(); f != 2 || n != 0 {
			t.Fatalf("first tick: flows %d, failed lookups %d; want 2, 0", f, n)
		}
		for elapsed := gcEvery; elapsed < flowIdle; elapsed += gcEvery {
			r.fromApps(udpFromApp(t, 40001))
			time.Sleep(gcEvery)
			synctest.Wait()
		}
		if f, _ := counts(); f != 2 { // the idle one is exactly flowIdle old: kept
			t.Fatalf("at flowIdle: flows %d, want 2", f)
		}
		r.fromApps(udpFromApp(t, 40001))
		time.Sleep(gcEvery)
		synctest.Wait()
		if f, _ := counts(); f != 1 {
			t.Fatalf("after flowIdle: flows %d, want 1", f)
		}
		close(stop)
		r.wg.Wait()
		drain(tn)
	})
}

// An open TCP connection may be quiet for hours and then hear from its
// server, so its flow outlives flowIdle. A closed one, and one that never
// opened, don't.
func TestOpenTCPConnectionOutlivesFlowIdle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := NewRouter(nil, uidByPort{40000: 10001, 40001: 10001, 40002: 10001, 40003: 10001})
		tn := fakeTunnel(r, "UK")
		if err := r.mapUID(10001, "UK"); err != nil {
			t.Fatal(err)
		}
		h := &hostCapture{}
		r.host = h
		app := func(port uint16, flags byte) {
			r.fromApps(tcpAt(t, "203.0.113.7", port, 443, flags, 1000, nil))
		}
		server := func(port uint16, flags byte) {
			b := buildPacket(t, false, protoTCP, "203.0.113.7", "10.2.0.2", 443, port, nil)
			p, _ := parse(b)
			b[p.l4+13] = flags
			r.fromTunnel(tn, b)
		}
		for port := uint16(40000); port < 40003; port++ {
			app(port, tcpSYN)
			server(port, tcpSYN|tcpACK)
			app(port, tcpACK)
		}
		app(40001, tcpFIN|tcpACK) // closed by both ends
		server(40001, tcpFIN|tcpACK)
		server(40002, tcpRST) // ended by the server
		app(40003, tcpSYN)    // never answered
		h.take()
		drain(tn)

		kept := func() int {
			r.mu.Lock()
			defer r.mu.Unlock()
			return len(r.flows)
		}
		stop := make(chan struct{})
		r.wg.Add(1)
		go r.gcFlows(stop)
		time.Sleep(time.Hour)
		synctest.Wait()
		server(40000, tcpACK)
		if len(h.take()) != 1 {
			t.Error("a quiet connection's server isn't heard after an hour")
		}
		if n := kept(); n != 1 {
			t.Errorf("%d flows kept, want the open one only", n)
		}
		time.Sleep(3 * time.Hour)
		synctest.Wait()
		if n := kept(); n != 0 {
			t.Errorf("%d flows kept for good", n)
		}
		close(stop)
		r.wg.Wait()
	})
}

// Quiet open connections are kept for hours, but never at the cost of new
// ones: a full table drops them first.
func TestFullTableDropsQuietConnections(t *testing.T) {
	r := NewRouter(nil, uidByPort{40000: 10001})
	tn := fakeTunnel(r, "UK")
	if err := r.mapUID(10001, "UK"); err != nil {
		t.Fatal(err)
	}
	quiet := time.Now().Add(-2 * flowIdle).Unix()
	for i := range maxFlows {
		f := &flow{t: tn, uid: 10001, st: &appStats{}}
		f.tcp.Store(tcpOpen)
		f.lastSeen.Store(quiet)
		r.flows[flowKey{protoTCP, uint16(i), netip4("198.51.100.1"), uint16(i >> 8)}] = f
	}
	r.fromApps(udpFromApp(t, 40000))
	if len(drain(tn)) != 1 || len(r.flows) != 1 {
		t.Fatalf("%d flows; the new one was dropped", len(r.flows))
	}
}

// What the filter refused isn't open, though the server had answered.
func TestRefusedConnectionIsNotKeptOpen(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	r.fromApps(tcpAt(t, "203.0.113.7", 41000, 443, tcpSYN, 1000, nil))
	b := buildPacket(t, false, protoTCP, "203.0.113.7", "10.2.0.2", 443, 41000, nil)
	p, _ := parse(b)
	b[p.l4+13] = tcpSYN | tcpACK
	r.fromTunnel(tn, b)
	f := r.flows[flowKey{protoTCP, 41000, netip4("203.0.113.7"), 443}]
	if f.tcp.Load() != tcpOpen {
		t.Fatal("not open after the server's answer")
	}
	h.take()
	r.fromApps(tcpAt(t, "203.0.113.7", 41000, 443, 0x18, 1001, clientHello(t, "tracker.example")))
	if len(h.take()) != 1 || f.tcp.Load() != tcpEnding {
		t.Fatal("a refused connection still counts as open")
	}
}
