package tvroute

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/internal/testnet"
)

func TestNextAddr(t *testing.T) {
	a4, b4, a6 := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8::1")
	cases := []struct {
		addrs []netip.Addr
		cur   netip.Addr
		want  netip.Addr
	}{
		{[]netip.Addr{a4}, a4, netip.Addr{}},         // one address, in use: nothing to try
		{[]netip.Addr{b4}, a4, b4},                   // the name moved
		{[]netip.Addr{a4, a6}, a4, a6},               // IPv4 silent: try IPv6
		{[]netip.Addr{a4, a6}, a6, a4},               // and back
		{[]netip.Addr{a4, b4, a6}, b4, a6},           // the one after the current
		{[]netip.Addr{a4}, netip.Addr{}, a4},         // no endpoint known
		{nil, a4, netip.Addr{}},                      // nothing found
		{[]netip.Addr{a6, a4}, netip.Addr{}, a6},     // resolver order kept
		{[]netip.Addr{a4, a4.Next()}, a4.Next(), a4}, // wraps
		{[]netip.Addr{a4, b4}, netip.MustParseAddr("192.0.2.9"), a4},
	}
	for _, c := range cases {
		if got, _ := nextAddr(c.addrs, c.cur); got != c.want {
			t.Errorf("nextAddr(%v, %v) = %v, want %v", c.addrs, c.cur, got, c.want)
		}
	}
}

// fastRecovery shortens the watch and recovery timers for a test.
func fastRecovery(t *testing.T) {
	every, after, re, sp := tunnelWatchEvery, notRespondingAfter, reresolveEvery, spareAfter
	tunnelWatchEvery, notRespondingAfter, reresolveEvery, spareAfter = 50*time.Millisecond, time.Second, 500*time.Millisecond, 500*time.Millisecond
	t.Cleanup(func() { tunnelWatchEvery, notRespondingAfter, reresolveEvery, spareAfter = every, after, re, sp })
}

// fakeNames makes the endpoint lookups answer from names (all addresses)
// instead of DNS, and counts the re-lookups.
func fakeNames(t *testing.T, names func(host string) []netip.Addr) *atomic.Int64 {
	look, res := lookupHost, resolveEndpoint
	n := new(atomic.Int64)
	lookupHost = func(_ context.Context, host string) ([]netip.Addr, error) {
		n.Add(1)
		if a := names(host); len(a) > 0 {
			return a, nil
		}
		return nil, errors.New("no such host")
	}
	resolveEndpoint = func(_ context.Context, host string) (netip.Addr, error) {
		if a := names(host); len(a) > 0 {
			return a[0], nil
		}
		return netip.Addr{}, errors.New("no such host")
	}
	t.Cleanup(func() { lookupHost, resolveEndpoint = look, res })
	return n
}

// fakeServerConf returns a client config for a new fake WireGuard server,
// with its endpoint written as host (an IP or a name) and the server's port.
func fakeServerConf(t *testing.T, host, exit string) (conf, port string) {
	t.Helper()
	cPriv, _, _, cPubHex := genKey(t)
	sPub, port := startFakeServer(t, exit, cPubHex)
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s\n",
		cPriv, sPub, net.JoinHostPort(host, port)), port
}

// keepDialing has the app behind port dial through the router until the
// test ends, so its tunnel always has something to send.
func keepDialing(t *testing.T, apps *testnet.Net, port int) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() { cancel(); <-done })
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			dctx, dcancel := context.WithTimeout(ctx, time.Second)
			if c, err := apps.DialContext(dctx, "tcp4", fmt.Sprintf("10.0.0.1:%d", port)); err == nil {
				_ = c.Close()
			}
			dcancel()
			select {
			case <-ctx.Done():
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()
}

func tunnelStatus(t *testing.T, r *Router, country string) TunnelStatus {
	t.Helper()
	var s struct {
		Tunnels []TunnelStatus `json:"tunnels"`
	}
	if err := json.Unmarshal([]byte(r.StatusJSON()), &s); err != nil {
		t.Fatal(err)
	}
	for _, ts := range s.Tunnels {
		if ts.Country == country {
			return ts
		}
	}
	return TunnelStatus{}
}

func startRouter(t *testing.T, r *Router) *testnet.Net {
	t.Helper()
	hostTun, apps, err := testnet.CreateNetTUN([]netip.Addr{hostV4}, nil, r.MTU())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.startWithDevice(hostTun); err != nil {
		t.Fatal(err)
	}
	return apps
}

func waitFor(t *testing.T, what string, lines *lineLog, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; log: %q", what, lines.all())
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// unroutedTestNet: TEST-NET-1 (RFC 5737) is never routed, so a WireGuard
// peer there gets the TV's sends and never answers, like a server that went
// away. Skips if this machine can't send there at all.
func unroutedTestNet(t *testing.T) netip.Addr {
	c, err := net.Dial("udp4", "192.0.2.1:9")
	if err != nil {
		t.Skipf("no route to send to TEST-NET-1: %v", err)
	}
	_ = c.Close()
	return netip.MustParseAddr("192.0.2.1")
}

// A server name that moved (dynamic DNS): the silent tunnel is moved to the
// name's new address and answers again, with no restart and no spare.
func TestSilentTunnelFollowsMovedName(t *testing.T) {
	fastRecovery(t)
	gone := unroutedTestNet(t)
	var moved atomic.Bool
	lookups := fakeNames(t, func(host string) []netip.Addr {
		if host != "home.example" {
			return nil
		}
		if moved.Load() {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		}
		return []netip.Addr{gone}
	})
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{81: 10002})
	defer r.Stop()
	conf, _ := fakeServerConf(t, "home.example", "203.0.113.7")
	if err := r.AddTunnel("NZ", conf); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10002=NZ"); err != nil {
		t.Fatal(err)
	}
	keepDialing(t, startRouter(t, r), 81)

	waitFor(t, "NZ flagged", lines, func() bool { return lines.has("[NZ] not responding") })
	waitFor(t, "first re-lookup", lines, func() bool { return lines.has("still gives the same, single address") })
	moved.Store(true) // the home's address changed; the next lookup sees it
	waitFor(t, "move to the new address", lines, func() bool { return lines.has("[NZ] its server's name now gives a new address: using it (IPv4)") })
	waitFor(t, "NZ answering", lines, func() bool { return lines.has("[NZ] responding again") })
	if s := tunnelStatus(t, r, "NZ"); s.NotResponding || s.HandshakeAgeSec < 0 || s.Config != 1 || s.Configs != 1 {
		t.Fatalf("status after the move: %+v", s)
	}
	if lookups.Load() < 2 {
		t.Fatalf("%d lookups", lookups.Load())
	}
	if strings.Contains(strings.Join(lines.all(), "\n"), "127.0.0.1") {
		t.Fatal("server address logged")
	}
}

// A name with an IPv4 address that went silent and a working second address:
// the tunnel tries the next address.
func TestSilentTunnelTriesNextAddress(t *testing.T) {
	fastRecovery(t)
	// Stay on each address longer than one handshake retry. wireguard-go
	// sends at most one handshake per RekeyTimeout (5 s) and retries after
	// RekeyTimeout plus up to 334 ms (device/send.go, device/timers.go), so
	// with fastRecovery's 500 ms the retries landed on either address by
	// chance and the test failed when every one hit the dead address.
	// The real reresolveEvery (30 s) gives each address several attempts.
	reresolveEvery = 6 * time.Second
	gone := unroutedTestNet(t)
	fakeNames(t, func(host string) []netip.Addr {
		if host == "vpn.example" {
			return []netip.Addr{gone, netip.MustParseAddr("127.0.0.1")}
		}
		return nil
	})
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{81: 10002})
	defer r.Stop()
	conf, _ := fakeServerConf(t, "vpn.example", "203.0.113.7")
	if err := r.AddTunnel("NZ", conf); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10002=NZ"); err != nil {
		t.Fatal(err)
	}
	keepDialing(t, startRouter(t, r), 81)
	waitFor(t, "next address", lines, func() bool { return lines.has("[NZ] trying its server's address 2 of 2 (IPv4)") })
	waitFor(t, "NZ answering", lines, func() bool { return lines.has("[NZ] responding again") })
}

// A silent country with a spare: its apps move to the spare, the other
// country is left alone, and the app map is kept.
func TestSilentTunnelMovesToSpare(t *testing.T) {
	fastRecovery(t)
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{80: 10001, 81: 10002})
	defer r.Stop()
	addFakeTunnel(t, r, "UK", "198.51.100.44")
	cPriv, _, _, _ := genKey(t)
	_, deadPub, _, _ := genKey(t)
	dead := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s\n", cPriv, deadPub, silentPeer(t))
	spare, _ := fakeServerConf(t, "127.0.0.1", "203.0.113.7")
	if err := r.AddSpare("NZ", spare); err != nil {
		t.Fatal(err)
	}
	if err := r.AddTunnel("NZ", dead); err != nil {
		t.Fatal(err)
	}
	if s := tunnelStatus(t, r, "NZ"); s.Config != 1 || s.Configs != 2 {
		t.Fatalf("before: %+v", s)
	}
	if err := r.SetUidMap("10001=UK\n10002=NZ"); err != nil {
		t.Fatal(err)
	}
	apps := startRouter(t, r)
	keepDialing(t, apps, 80)
	keepDialing(t, apps, 81)

	waitFor(t, "switch to the spare", lines, func() bool { return lines.has("[NZ] not responding: switched to spare config 2 of 2") })
	waitFor(t, "NZ answering on the spare", lines, func() bool {
		s := tunnelStatus(t, r, "NZ")
		return s.Config == 2 && s.HandshakeAgeSec >= 0 && !s.NotResponding
	})
	if lines.has("[UK] not responding") {
		t.Fatalf("UK touched; log: %q", lines.all())
	}
	r.mu.Lock()
	uid := r.uids[10002]
	r.mu.Unlock()
	if uid != "NZ" {
		t.Fatalf("app map changed: %q", uid)
	}
	if lines.has("looking up") {
		t.Fatal("an IP endpoint was looked up")
	}
}

// At start, a main config that can't come up gives way to a spare.
func TestAddTunnelStartsSpareWhenMainFails(t *testing.T) {
	fakeNames(t, func(string) []netip.Addr { return nil }) // every name fails
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{})
	defer r.Stop()
	bad, _ := fakeServerConf(t, "gone.example", "203.0.113.7")
	good, _ := fakeServerConf(t, "127.0.0.1", "203.0.113.8")
	if err := r.AddSpare("NZ", good); err != nil {
		t.Fatal(err)
	}
	if err := r.AddTunnel("NZ", bad); err != nil {
		t.Fatal(err)
	}
	if s := tunnelStatus(t, r, "NZ"); s.Config != 2 || s.Configs != 2 {
		t.Fatalf("status: %+v", s)
	}
	if !lines.has("[NZ] main config didn't start") {
		t.Fatalf("log: %q", lines.all())
	}

	// Every config failing for good reports the main config's error.
	noPort := strings.Replace(bad, "gone.example:", "gone.example:9", 1) // over 65535
	r2 := NewRouter(&lineLog{}, fakeOwner{})
	defer r2.Stop()
	resolveEndpoint = func(context.Context, string) (netip.Addr, error) { return netip.MustParseAddr("192.0.2.1"), nil }
	if err := r2.AddTunnel("NZ", noPort); err == nil || !strings.Contains(err.Error(), "port") {
		t.Fatalf("err = %v", err)
	}
	if r2.Countries() != "" {
		t.Fatal("tunnel added")
	}
	// The failed country's spares are gone, so a retry can add them again.
	for range MaxSpares {
		if err := r2.AddSpare("NZ", good); err != nil {
			t.Fatal(err)
		}
	}
}

// Configs the app couldn't read are "": the ones after them are used, under
// their own numbers, and nothing of a failed start is left for the next one.
func TestUnreadableConfigsKeepTheirPlace(t *testing.T) {
	good, _ := fakeServerConf(t, "127.0.0.1", "203.0.113.8")
	r := NewRouter(&lineLog{}, fakeOwner{})
	defer r.Stop()
	if err := errors.Join(r.AddSpare("NZ", ""), r.AddSpare("NZ", good), r.AddTunnel("NZ", "")); err != nil {
		t.Fatal(err)
	}
	if s := tunnelStatus(t, r, "NZ"); s.Config != 3 || s.Configs != 3 {
		t.Fatalf("status: %+v", s)
	}
	if err := errors.Join(r.RemoveTunnel("NZ"), r.AddSpare("NZ", "")); err != nil {
		t.Fatal(err)
	}
	if err := r.AddTunnel("NZ", ""); err == nil {
		t.Fatal("started without a usable config")
	}
	if err := r.AddTunnel("NZ", good); err != nil {
		t.Fatal(err)
	}
	if s := tunnelStatus(t, r, "NZ"); s.Configs != 1 {
		t.Fatalf("a spare of the failed start is still there: %+v", s)
	}
}

func TestAddSpareRules(t *testing.T) {
	r := NewRouter(&lineLog{}, fakeOwner{})
	defer r.Stop()
	conf, _ := fakeServerConf(t, "127.0.0.1", "203.0.113.7")
	small := strings.Replace(conf, "[Interface]\n", "[Interface]\nMTU = 1280\n", 1)
	if err := r.AddSpare("nz", "not a config"); err == nil {
		t.Fatal("bad spare accepted")
	}
	if err := r.AddSpare(DirectExit, conf); err == nil {
		t.Fatal("spare for the direct exit accepted")
	}
	for range MaxSpares - 1 {
		if err := r.AddSpare("nz", conf); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.AddSpare("NZ", small); err != nil {
		t.Fatal(err)
	}
	if err := r.AddSpare("NZ", conf); err == nil {
		t.Fatal("more than MaxSpares accepted")
	}
	if err := r.AddTunnel("NZ", conf); err != nil {
		t.Fatal(err)
	}
	if r.MTU() != 1280 {
		t.Fatalf("MTU %d: a spare's smaller MTU not counted", r.MTU())
	}
	if err := r.AddSpare("NZ", conf); err == nil {
		t.Fatal("spare added after the tunnel")
	}
	if err := r.RemoveTunnel("NZ"); err != nil {
		t.Fatal(err)
	}
	if r.MTU() == 1280 {
		t.Fatal("removed country's spares still counted")
	}
}

// Routing often starts before the TV's network is up, such as after a reboot.
// A country whose server is a name must then come up by itself once the name
// can be looked up, with its apps mapped to it (and so blocked) meanwhile.
func TestTunnelWaitsForItsServersName(t *testing.T) {
	fastRecovery(t)
	var online atomic.Bool
	fakeNames(t, func(string) []netip.Addr {
		if online.Load() {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		}
		return nil
	})
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{81: 10002})
	defer r.Stop()
	conf, _ := fakeServerConf(t, "home.example", "203.0.113.7")
	if err := r.AddTunnel("NZ", conf); err != nil {
		t.Fatalf("offline: %v", err)
	}
	if err := r.SetUidMap("10002=NZ"); err != nil {
		t.Fatal(err)
	}
	if s := tunnelStatus(t, r, "NZ"); !s.NotResponding || s.HandshakeAgeSec != -1 {
		t.Fatalf("status while offline: %+v", s)
	}
	keepDialing(t, startRouter(t, r), 81)
	time.Sleep(500 * time.Millisecond) // several failed lookups
	if n := len(lines.all()); n > 5 {
		t.Fatalf("waiting fills the log: %q", lines.all())
	}
	online.Store(true)
	waitFor(t, "NZ answering", lines, func() bool {
		s := tunnelStatus(t, r, "NZ")
		return s.HandshakeAgeSec >= 0 && !s.NotResponding
	})
	if strings.Contains(strings.Join(lines.all(), "\n"), "home.example") {
		t.Fatalf("server name logged: %q", lines.all())
	}
}

// The main config's name never resolves but a spare's comes to: the country
// moves to the spare instead of waiting for good.
func TestWaitingTunnelMovesToSpare(t *testing.T) {
	fastRecovery(t)
	var online atomic.Bool
	fakeNames(t, func(host string) []netip.Addr {
		if online.Load() && host == "good.example" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		}
		return nil
	})
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{81: 10002})
	defer r.Stop()
	main, _ := fakeServerConf(t, "gone.example", "203.0.113.7")
	spare, _ := fakeServerConf(t, "good.example", "203.0.113.8")
	if err := r.AddSpare("NZ", spare); err != nil {
		t.Fatal(err)
	}
	if err := r.AddTunnel("NZ", main); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10002=NZ"); err != nil {
		t.Fatal(err)
	}
	keepDialing(t, startRouter(t, r), 81)
	online.Store(true)
	waitFor(t, "NZ on its spare", lines, func() bool {
		s := tunnelStatus(t, r, "NZ")
		return s.Config == 2 && s.HandshakeAgeSec >= 0 && !s.NotResponding
	})
}

// Every spare is dead for good and the main config's name comes back: the
// lookups must still get their turn between the tries to switch.
func TestMainNameIsLookedUpBetweenDeadSpares(t *testing.T) {
	fastRecovery(t)
	var online atomic.Bool
	fakeNames(t, func(host string) []netip.Addr {
		if online.Load() && host == "home.example" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		}
		return nil
	})
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{81: 10002})
	defer r.Stop()
	main, _ := fakeServerConf(t, "home.example", "203.0.113.7")
	spare, _ := fakeServerConf(t, "gone.example", "203.0.113.8")
	if err := r.AddSpare("NZ", spare); err != nil {
		t.Fatal(err)
	}
	if err := r.AddTunnel("NZ", main); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10002=NZ"); err != nil {
		t.Fatal(err)
	}
	keepDialing(t, startRouter(t, r), 81)
	waitFor(t, "a failed switch", lines, func() bool { return lines.has("no other config started") })
	online.Store(true)
	waitFor(t, "NZ on its main config", lines, func() bool {
		s := tunnelStatus(t, r, "NZ")
		return s.Config == 1 && s.HandshakeAgeSec >= 0 && !s.NotResponding
	})
}

// A lookup that hangs, as on a network without a working DNS server, must not
// hold up turning routing off.
func TestStopEndsARunningLookup(t *testing.T) {
	fastRecovery(t)
	fakeNames(t, func(string) []netip.Addr { return nil })
	asked := make(chan struct{}, 1)
	lookupHost = func(ctx context.Context, _ string) ([]netip.Addr, error) {
		select {
		case asked <- struct{}{}:
		default:
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(10 * time.Second):
			return nil, errors.New("timed out")
		}
	}
	r := NewRouter(nil, fakeOwner{})
	conf, _ := fakeServerConf(t, "home.example", "203.0.113.7")
	if err := r.AddTunnel("NZ", conf); err != nil {
		t.Fatal(err)
	}
	startRouter(t, r)
	<-asked
	began := time.Now()
	r.Stop()
	if d := time.Since(began); d > 3*time.Second {
		t.Fatalf("Stop took %v", d)
	}
}

// Apps kept trying while their proxy waited for its address. Once it has one,
// it gets the whole time to answer before it counts as silent.
func TestFoundAddressGetsItsTimeToAnswer(t *testing.T) {
	health := &tunnelHealth{keyLife: proxyKeyLife}
	health.waiting, health.down = true, true
	now := time.Now()
	health.update(now, -1, 100)
	now = now.Add(notRespondingAfter * 3)
	health.addressFound()
	if health.update(now, -1, 200); health.down {
		t.Error("silent at the first sample after its address was found")
	}
	if health.update(now.Add(notRespondingAfter), -1, 300); !health.down {
		t.Error("not silent though it never answered")
	}
}

// A TV that stays offline must not push everything else out of the log.
func TestOfflineSparesLogOnce(t *testing.T) {
	fastRecovery(t)
	fakeNames(t, func(string) []netip.Addr { return nil })
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{})
	defer r.Stop()
	main, _ := fakeServerConf(t, "a.example", "203.0.113.7")
	spare, _ := fakeServerConf(t, "b.example", "203.0.113.8")
	if err := r.AddSpare("NZ", spare); err != nil {
		t.Fatal(err)
	}
	if err := r.AddTunnel("NZ", main); err != nil {
		t.Fatal(err)
	}
	startRouter(t, r)
	waitFor(t, "a first try", lines, func() bool { return lines.has("no other config started") })
	n := len(lines.all())
	time.Sleep(6 * spareAfter)
	if got := lines.all(); len(got) != n {
		t.Errorf("%d more lines: %q", len(got)-n, got[n:])
	}
}

func TestSpareThatCarriesNothingIsRefused(t *testing.T) {
	priv, _, _, _ := genKey(t)
	_, pub, _, _ := genKey(t)
	conf := func(addr, mtu string) string {
		return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\n%s[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:1\nAllowedIPs = 0.0.0.0/0, ::/0\n", priv, addr, mtu, pub)
	}
	r := NewRouter(nil, ownerAll(10001))
	defer r.Stop()
	err := r.AddSpare("UK", conf("2001:db8:1::2/128", "MTU = 1200\n"))
	if err == nil {
		t.Error("taken")
	}
	if err := r.AddTunnel("UK", conf("10.2.0.2/32", "")); err != nil {
		t.Fatal(err)
	}
	if m := r.MTU(); m != 1420 {
		t.Errorf("interface MTU %d because of a spare that can never run", m)
	}
	e := r.AddTunnel("IN", conf("2001:db8:1::2/128", "MTU = 1200\n"))
	if e == nil || !strings.HasPrefix(e.Error(), "IN: ") {
		t.Errorf("error doesn't start with the country: %v", e)
	}
}
