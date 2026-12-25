package tvroute

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/internal/geocheck"
	"github.com/legogit007/tv-router/golib/internal/testnet"
)

// pointExitCheckAt sends the exit-IP check to the fake servers' HTTP port
// for the length of one test.
func pointExitCheckAt(t *testing.T, delay time.Duration) {
	t.Helper()
	url, addr, d := exitProbeURL, exitProbeAddr, exitFirstDelay
	exitProbeURL = "http://10.0.0.1:80/"
	exitProbeAddr = netip.MustParseAddrPort("10.0.0.1:80")
	exitFirstDelay = delay
	t.Cleanup(func() { exitProbeURL, exitProbeAddr, exitFirstDelay = url, addr, d })
}

func addFakeTunnel(t *testing.T, r *Router, country, exit string) {
	t.Helper()
	cPriv, _, _, cPubHex := genKey(t)
	sPub, port := startFakeServer(t, exit, cPubHex)
	conf := fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = 127.0.0.1:%s\n", cPriv, sPub, port)
	if err := r.AddTunnel(country, conf); err != nil {
		t.Fatal(err)
	}
}

func exitEntries(t *testing.T, r *Router) []exitEntry {
	t.Helper()
	var es []exitEntry
	if err := json.Unmarshal([]byte(r.ExitLogJSON()), &es); err != nil {
		t.Fatal(err)
	}
	return es
}

// Each tunnel's check leaves through that tunnel, and an app's own request
// through the same tunnel at the same time still gets its answer.
func TestExitCheckUsesEachTunnelAndLeavesAppsAlone(t *testing.T) {
	pointExitCheckAt(t, time.Hour)
	owner := fakeOwner{80: 10001}
	lines := &lineLog{}
	r := NewRouter(lines, owner)
	defer r.Stop()
	addFakeTunnel(t, r, "UK", "198.51.100.44")
	addFakeTunnel(t, r, "NZ", "203.0.113.7")
	if err := r.mapUID(10001, "NZ"); err != nil {
		t.Fatal(err)
	}
	hostTun, apps, err := testnet.CreateNetTUN([]netip.Addr{hostV4}, nil, r.MTU())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.startWithDevice(hostTun); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	var appGot string
	var appErr error
	wg.Add(1)
	go func() {
		defer wg.Done()
		for range 5 {
			c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: apps.DialContext, DisableKeepAlives: true}}
			resp, err := c.Get("http://10.0.0.1:80/")
			if err != nil {
				appErr = err
				return
			}
			b, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			appGot, appErr = string(b), err
			if err != nil {
				return
			}
		}
	}()
	r.checkAllExits(r.lifetime())
	wg.Wait()
	if appErr != nil || appGot != "203.0.113.7" {
		t.Errorf("app request during the check: got %q, %v", appGot, appErr)
	}

	es := exitEntries(t, r)
	if len(es) != 2 {
		t.Fatalf("want 2 entries, got %+v", es)
	}
	want := map[string]string{"NZ": "203.0.113.7", "UK": "198.51.100.44"}
	for _, e := range es {
		if e.Err != "" || e.IP != want[e.Country] {
			t.Errorf("%s: got %+v, want IP %s", e.Country, e, want[e.Country])
		}
		if e.Time == 0 {
			t.Errorf("%s: no time", e.Country)
		}
	}
	if !lines.has("[NZ] exit IP 203.0.113.7") || !lines.has("[UK] exit IP 198.51.100.44") {
		t.Errorf("first IP of each country should be logged; log: %q", lines.all())
	}

	// Same IPs again: recorded, but nothing new in the log.
	n := lines.count("exit IP")
	r.checkAllExits(r.lifetime())
	if got := len(exitEntries(t, r)); got != 4 {
		t.Errorf("want 4 entries after a second round, got %d", got)
	}
	if lines.count("exit IP") != n {
		t.Errorf("unchanged IPs should not be logged again; log: %q", lines.all())
	}
	for _, tn := range r.tuns {
		if tn.probe.Load() != nil {
			t.Errorf("%s: probe still attached after the check", tn.country)
		}
	}
}

// Successive checks through a tunnel take the ports in turn, so a server
// rarely sees the same ports again while it still holds the old connection
// in TIME-WAIT.
func TestExitChecksDoNotReuseALocalPort(t *testing.T) {
	r := NewRouter(nil, fakeOwner{})
	defer r.Stop()
	addFakeTunnel(t, r, "NZ", "203.0.113.7")
	hostTun, _, err := testnet.CreateNetTUN([]netip.Addr{hostV4}, nil, r.MTU())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.startWithDevice(hostTun); err != nil {
		t.Fatal(err)
	}
	tn := r.tuns["NZ"]
	seen := map[string]bool{}
	for i := range exitPortLast - exitPortFirst + 1 {
		err := r.withExitStack(r.lifetime(), tn, exitTimeout, func(ctx context.Context, dial geocheck.DialIP) {
			c, err := dial(ctx, netip.MustParseAddrPort("10.0.0.1:80"))
			if err != nil {
				t.Fatalf("check %d: %v", i, err)
			}
			local := c.LocalAddr().String()
			_ = c.Close()
			if seen[local] {
				t.Errorf("check %d reused %s", i, local)
			}
			seen[local] = true
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// The server closes each HTTP connection first and holds it in TIME-WAIT,
// where it takes a new SYN on the same ports only if its sequence number is
// higher than the old connection's. Checks come back to a port once all of
// them are used, which a location check (several connections per tunnel)
// does within a minute; each check's new stack must still pick a higher
// sequence number, or the check times out.
func TestExitChecksReuseAPortTheServerHoldsInTimeWait(t *testing.T) {
	r := NewRouter(nil, fakeOwner{})
	defer r.Stop()
	addFakeTunnel(t, r, "NZ", "203.0.113.7")
	hostTun, _, err := testnet.CreateNetTUN([]netip.Addr{hostV4}, nil, r.MTU())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.startWithDevice(hostTun); err != nil {
		t.Fatal(err)
	}
	tn := r.tuns["NZ"]
	ports := exitPortLast - exitPortFirst + 1
	for i := range 2 * ports {
		var got string
		err := r.withExitStack(r.lifetime(), tn, 3*time.Second, func(ctx context.Context, dial geocheck.DialIP) {
			c, err := dial(ctx, netip.MustParseAddrPort("10.0.0.1:80"))
			if err != nil {
				got = err.Error()
				return
			}
			_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: 10.0.0.1\r\nConnection: close\r\n\r\n")
			b, err := io.ReadAll(c) // to the server's FIN: it closes first
			_ = c.Close()
			if err != nil {
				got = err.Error()
				return
			}
			got = string(b[strings.LastIndex(string(b), "\r\n")+2:])
			// Until the server has our FIN, so it holds the connection in
			// TIME-WAIT, before this check's stack goes.
			conns := tn.probe.Load().st.Stats().TCP.CurrentConnected
			for conns.Value() != 0 && ctx.Err() == nil {
				time.Sleep(time.Millisecond)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		if got != "203.0.113.7" {
			t.Fatalf("check %d (port %d, used before: %v): %s", i, exitPortFirst+i%ports, i >= ports, got)
		}
	}
}

// StartExitLog runs its first round after the delay and ends with Stop
// (TestMain's leak check fails the package if its goroutine lingers).
func TestStartExitLogRunsAndStops(t *testing.T) {
	pointExitCheckAt(t, 10*time.Millisecond)
	r := NewRouter(nil, fakeOwner{})
	if err := r.StartExitLog(300); err == nil {
		t.Error("StartExitLog before Start should fail")
	}
	addFakeTunnel(t, r, "NZ", "203.0.113.7")
	hostTun, _, err := testnet.CreateNetTUN([]netip.Addr{hostV4}, nil, r.MTU())
	if err != nil {
		t.Fatal(err)
	}
	if err := r.startWithDevice(hostTun); err != nil {
		t.Fatal(err)
	}
	if err := r.StartExitLog(1); err != nil { // raised to the 60 s minimum
		t.Fatal(err)
	}
	if err := r.StartExitLog(300); err != nil {
		t.Errorf("second call should be a no-op, got %v", err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for len(exitEntries(t, r)) == 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	es := exitEntries(t, r)
	if len(es) != 1 || es[0].IP != "203.0.113.7" {
		t.Fatalf("want one NZ entry, got %+v", es)
	}
	r.Stop()
}

// A reply to a check port with no check running is dropped, never handed
// to an app; ports 1024 and up are left to the flow table.
func TestExitProbePortsAreReserved(t *testing.T) {
	tn := &tunnel{addr4: netip.MustParseAddr("10.0.0.2")}
	for _, c := range []struct {
		port uint16
		want bool
	}{{999, false}, {1000, true}, {1023, true}, {1024, false}, {40000, false}} {
		b := buildPacket(t, false, protoTCP, "1.1.1.1", "10.0.0.2", 443, c.port, nil)
		p, ok := parse(b)
		if !ok {
			t.Fatal("parse")
		}
		if got := isExitProbePacket(tn, p); got != c.want {
			t.Errorf("port %d: got %v, want %v", c.port, got, c.want)
		}
	}
	udp := buildPacket(t, false, protoUDP, "1.1.1.1", "10.0.0.2", 443, 1000, nil)
	if p, _ := parse(udp); isExitProbePacket(tn, p) {
		t.Error("UDP to port 1000 is not the check's")
	}

	r := NewRouter(nil, fakeOwner{})
	b := buildPacket(t, false, protoTCP, "1.1.1.1", "10.0.0.2", 443, 1000, nil)
	r.fromTunnel(tn, b)
	if tn.inNoFlow.Load() != 1 {
		t.Errorf("stray reply should count as no-flow, got %d", tn.inNoFlow.Load())
	}
}

func TestParseTrace(t *testing.T) {
	ip, loc, colo := parseTrace("fl=1\nh=1.1.1.1\nip=203.0.113.7\nts=1\nvisit_scheme=https\ncolo=FRA\nloc=DE\n")
	if ip != "203.0.113.7" || loc != "DE" || colo != "FRA" {
		t.Errorf("got %q %q %q", ip, loc, colo)
	}
	if ip, _, _ := parseTrace("  198.51.100.4 \n"); ip != "198.51.100.4" {
		t.Errorf("bare IP: got %q", ip)
	}
	if ip, _, _ := parseTrace("ip=not-an-ip\n<html>"); ip != "" {
		t.Errorf("garbage: got %q", ip)
	}
}

func TestExitLogKeepsLastAndSpotsChanges(t *testing.T) {
	var l exitLog
	if _, changed := l.add(exitEntry{Country: "NZ", IP: "a"}); !changed {
		t.Error("first entry is a change")
	}
	if _, changed := l.add(exitEntry{Country: "NZ", IP: "a"}); changed {
		t.Error("same IP is not a change")
	}
	if prev, changed := l.add(exitEntry{Country: "NZ", IP: "b"}); !changed || prev != "a" {
		t.Errorf("a→b: prev %q changed %v", prev, changed)
	}
	if _, changed := l.add(exitEntry{Country: "NZ", Err: "timed out"}); !changed {
		t.Error("a failure after a success is a change")
	}
	if _, changed := l.add(exitEntry{Country: "NZ", Err: "timed out"}); changed {
		t.Error("a second failure in a row is not")
	}
	for i := range exitLogMax + 50 {
		l.add(exitEntry{Country: "UK", IP: strconv.Itoa(i)})
	}
	if len(l.entries) != exitLogMax || l.entries[exitLogMax-1].IP != strconv.Itoa(exitLogMax+49) {
		t.Errorf("want the last %d entries, got %d ending %q", exitLogMax, len(l.entries), l.entries[len(l.entries)-1].IP)
	}
}

// lineLog collects the router's log lines.
type lineLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *lineLog) Log(s string) { l.mu.Lock(); l.lines = append(l.lines, s); l.mu.Unlock() }
func (l *lineLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.lines...)
}
func (l *lineLog) has(sub string) bool { return l.count(sub) > 0 }
func (l *lineLog) count(sub string) (n int) {
	for _, s := range l.all() {
		if strings.Contains(s, sub) {
			n++
		}
	}
	return n
}

// Turning routing off must not wait for a check that a dead server leaves
// hanging: the Routing switch would look stuck.
func TestStopEndsARunningCheck(t *testing.T) {
	pointExitCheckAt(t, 10*time.Millisecond)
	r := NewRouter(nil, fakeOwner{})
	for _, cc := range []string{"NZ", "UK"} {
		cPriv, _, _, _ := genKey(t)
		_, sPub, _, _ := genKey(t)
		if err := r.AddTunnel(cc, fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s\n", cPriv, sPub, silentPeer(t))); err != nil {
			t.Fatal(err)
		}
	}
	tn := r.tuns["NZ"]
	startRouter(t, r)
	if err := r.StartExitLog(300); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the check", &lineLog{}, func() bool { return tn.probe.Load() != nil })
	began := time.Now()
	r.Stop()
	if d := time.Since(began); d > 3*time.Second {
		t.Fatalf("Stop took %v", d)
	}
	if n := len(exitEntries(t, r)); n != 0 {
		t.Errorf("%d checks recorded that Stop cut short", n)
	}
}

// Turned off while routing runs: a check in progress ends at once, nothing
// is kept, no more follow, and it can be turned on again.
func TestStopExitLog(t *testing.T) {
	pointExitCheckAt(t, 10*time.Millisecond)
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{})
	defer r.Stop()
	r.StopExitLog() // before routing starts: nothing to do
	addFakeTunnel(t, r, "NZ", "203.0.113.7")
	cPriv, _, _, _ := genKey(t)
	_, sPub, _, _ := genKey(t)
	if err := r.AddTunnel("UK", fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s\n", cPriv, sPub, silentPeer(t))); err != nil {
		t.Fatal(err)
	}
	uk := r.tuns["UK"]
	startRouter(t, r)
	for range 2 { // on, off, and the same again
		if err := r.StartExitLog(300); err != nil {
			t.Fatal(err)
		}
		// NZ is done, UK's server leaves its check hanging.
		waitFor(t, "UK's check", lines, func() bool { return len(exitEntries(t, r)) == 1 && uk.probe.Load() != nil })
		r.StopExitLog()
		if n := len(exitEntries(t, r)); n != 0 {
			t.Errorf("%d checks kept", n)
		}
		began := time.Now()
		waitFor(t, "UK's check to end", lines, func() bool { return uk.probe.Load() == nil })
		if d := time.Since(began); d > 3*time.Second {
			t.Errorf("the check went on for %v", d)
		}
		time.Sleep(100 * time.Millisecond) // several times the delay before a first check
		if n := len(exitEntries(t, r)); n != 0 || uk.probe.Load() != nil {
			t.Errorf("still checking: %d entries", n)
		}
	}
	if n := lines.count("[NZ] exit IP 203.0.113.7"); n != 2 {
		t.Errorf("logged %d times, want once each time it is turned on; log %q", n, lines.all())
	}
	if lines.has("exit IP check failed") {
		t.Errorf("a check that was cut short counts as failed; log %q", lines.all())
	}
}
