package tvroute

import (
	"fmt"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/internal/proxytest"
)

// quickHealthChecks makes the checks frequent for a test.
func quickHealthChecks(t *testing.T) {
	t.Helper()
	first, every := healthFirst, healthEvery
	healthFirst, healthEvery = 100*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { healthFirst, healthEvery = first, every })
}

// No app sends anything: a dead server is still noticed, and the country is
// on its spare before an app needs it. A server that answers is left alone.
func TestIdleDeadServerIsNoticed(t *testing.T) {
	for name, settings := range map[string]string{"WireGuard": "", "AmneziaWG": "Jc = 2\nJmin = 10\nJmax = 50\n"} {
		t.Run(name, func(t *testing.T) {
			fastRecovery(t)
			quickHealthChecks(t)
			lines := &lineLog{}
			r := NewRouter(lines, fakeOwner{})
			defer r.Stop()
			addFakeTunnel(t, r, "UK", "198.51.100.44")
			cPriv, _, _, _ := genKey(t)
			_, deadPub, _, _ := genKey(t)
			spare, _ := fakeServerConf(t, "127.0.0.1", "203.0.113.7")
			if err := r.AddSpare("NZ", spare); err != nil {
				t.Fatal(err)
			}
			if err := r.AddTunnel("NZ", fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n%s\n[Peer]\nPublicKey = %s\nAllowedIPs = 0.0.0.0/0\nEndpoint = %s\n", cPriv, settings, deadPub, silentPeer(t))); err != nil {
				t.Fatal(err)
			}
			startRouter(t, r)
			waitFor(t, "NZ answering on the spare", lines, func() bool {
				s := tunnelStatus(t, r, "NZ")
				return s.Config == 2 && s.HandshakeAgeSec >= 0 && !s.NotResponding
			})
			if s := tunnelStatus(t, r, "UK"); s.HandshakeAgeSec < 0 || lines.has("[UK] not responding") {
				t.Errorf("UK: %+v; log %q", s, lines.all())
			}
			if n := len(exitEntries(t, r)); n != 0 {
				t.Errorf("%d exit IPs looked up without the exit IP log", n)
			}
		})
	}
}

// An idle proxy is asked too, and only for the DNS server in its link.
func TestIdleProxyIsChecked(t *testing.T) {
	fastProxy(t)
	quickHealthChecks(t)
	fresh := healthFresh
	healthFresh = 0
	t.Cleanup(func() { healthFresh = fresh })
	eachProxy(t, func(t *testing.T, n *proxytest.Net, s *proxytest.Server, wrong func(...netip.AddrPort) []string) {
		r, _, lines := proxyRouter(t, s.LinkWithDNS(homeDNS))
		waitFor(t, "several checks", lines, func() bool { return n.Count("tcp "+homeDNS+":53") >= 4 })
		if tunnelStatus(t, r, "SE").NotResponding {
			t.Errorf("a working proxy was flagged; log %q", lines.all())
		}
		if slices.ContainsFunc(n.Asked(), func(a string) bool { return a != "tcp "+homeDNS+":53" && a != "udp "+homeDNS+":53" }) {
			t.Errorf("the proxy was asked for %q", n.Asked())
		}
		if w := wrong(s.Addr); len(w) != 0 {
			t.Errorf("dialled %q", w)
		}
		s.Stop()
		waitFor(t, "the dead proxy", lines, func() bool { return tunnelStatus(t, r, "SE").NotResponding })
	})
}

// With several peers, the one that carries internet traffic is the country's
// server. Another one, such as a home network's, neither hides its silence
// nor counts as it.
func TestHealthOfSeveralPeers(t *testing.T) {
	fastRecovery(t)
	quickHealthChecks(t)
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{})
	defer r.Stop()
	const n = 6 // of each: the engine lists a device's peers in any order
	for i := range 2 * n {
		cPriv, _, _, cPubHex := genKey(t)
		alive, port := startFakeServer(t, "203.0.113.7", cPubHex)
		_, dead, _, _ := genKey(t)
		peer := func(key, endpoint, ips string) string {
			return fmt.Sprintf("\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\nEndpoint = %s\n", key, ips, endpoint)
		}
		const internet, home = "0.0.0.0/0", "10.9.0.0/24"
		cc, conf := fmt.Sprintf("A%c", 'A'+i), peer(alive, "127.0.0.1:"+port, internet)+peer(dead, silentPeer(t), home)
		if i >= n {
			cc, conf = fmt.Sprintf("D%c", 'A'+i), peer(alive, "127.0.0.1:"+port, home)+peer(dead, silentPeer(t), internet)
		}
		if err := r.AddTunnel(cc, fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\nDNS = 10.0.0.1\n", cPriv)+conf); err != nil {
			t.Fatal(err)
		}
		if i%n == 0 { // the home peer is in use, and changes nothing
			tn := r.tuns[cc]
			tn.dev.AskPeer(tn.cfg.Peers[1-i/n].PublicKeyHex)
		}
	}
	startRouter(t, r)
	waitFor(t, "every dead server to be noticed", lines, func() bool { return lines.count("[D") >= 2*n && lines.count("not responding") >= n })
	time.Sleep(2 * notRespondingAfter)
	for _, tn := range r.countryTunnels() {
		if s := tunnelStatus(t, r, tn.country); s.NotResponding != (tn.country[0] == 'D') || s.NotResponding != (s.HandshakeAgeSec < 0) {
			t.Errorf("%+v", s)
		}
	}
	if lines.has("responding again") {
		t.Errorf("log: %q", lines.all())
	}
}

// A country that starts without its server's address is asked as soon as it
// has one, not at the next round.
func TestFoundAddressIsChecked(t *testing.T) {
	fastRecovery(t)
	quickHealthChecks(t)
	healthEvery = time.Hour
	var online atomic.Bool
	fakeNames(t, func(string) []netip.Addr {
		if online.Load() {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		}
		return nil
	})
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{})
	defer r.Stop()
	conf, _ := fakeServerConf(t, "home.example", "203.0.113.7")
	if err := r.AddTunnel("NZ", conf); err != nil {
		t.Fatal(err)
	}
	startRouter(t, r)
	time.Sleep(3 * healthFirst) // the only round finds no address
	online.Store(true)
	waitFor(t, "NZ answering", lines, func() bool { return tunnelStatus(t, r, "NZ").HandshakeAgeSec >= 0 })
}

// A server that apps heard from a moment ago needs no check.
func TestHealthCheckSkipsAServerJustHeard(t *testing.T) {
	for age, want := range map[int64]bool{-1: true, 0: false, 119: false, 120: true, 900: true} {
		if got := needsHealthCheck(age); got != want {
			t.Errorf("last heard %d s ago: check %v, want %v", age, got, want)
		}
	}
}
