package tvroute

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/legogit007/tv-router/golib/internal/wgconf"
	"github.com/legogit007/tv-router/golib/internal/wgtest"
)

const (
	awgServer = "s1=20\ns2=30\ns3=40\ns4=24\nh1=1000-2000\nh2=3000\nh3=4000\nh4=5000-6000\n"
	awgClient = "S1=20\nS2=30\nS3=40\nS4=24\nH1=1000-2000\nH2=3000\nH3=4000\nH4=5000-6000\nJc=3\nJmin=40\nJmax=70\nI1=<b 0xc0ff><r 20>"
)

// relayed points conf at a new relay in front of its server.
func relayed(t *testing.T, conf, port string) (string, *wgtest.Relay) {
	t.Helper()
	relay := wgtest.NewRelay(t, port)
	return strings.Replace(conf, "127.0.0.1:"+port, "127.0.0.1:"+relay.Port, 1), relay
}

// relayedMuted points conf at a server that never answers.
func relayedMuted(t *testing.T, conf string) (string, *wgtest.Relay) {
	t.Helper()
	_, rest, _ := strings.Cut(conf, "127.0.0.1:")
	port, _, _ := strings.Cut(rest, "\n")
	conf, relay := relayed(t, conf, port)
	relay.Mute.Store(true)
	return conf, relay
}

// exitOf fetches path from the server behind the app on port.
func exitOf(dial func(context.Context, string, string) (net.Conn, error), port int, path string) (string, error) {
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: dial}}
	resp, err := c.Get(fmt.Sprintf("http://10.0.0.1:%d%s", port, path))
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

// Both kinds of country at once, each app leaving through its own, also
// after the network changes. Large downloads get through.
func TestAmneziaCountryBesidePlainOne(t *testing.T) {
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{80: 10001, 81: 10002})
	defer r.Stop()
	addFakeTunnel(t, r, "UK", "198.51.100.44")
	conf, port := wgtest.Conf(t, "203.0.113.7", awgServer, awgClient, "PersistentKeepalive = 20-30")
	conf, relay := relayed(t, conf, port)
	if err := r.AddTunnel("NZ", conf); err != nil {
		t.Fatal(err)
	}
	if !lines.has("[NZ] tunnel up: ") || !lines.has(", AmneziaWG") || lines.count("AmneziaWG") != 1 {
		t.Errorf("log: %q", lines.all())
	}
	if r.MTU() != 1420-24 {
		t.Errorf("MTU %d leaves no room for S4", r.MTU())
	}
	if err := r.SetUidMap("10001=UK\n10002=NZ"); err != nil {
		t.Fatal(err)
	}
	apps := startRouter(t, r)
	for range 2 {
		for port, want := range map[int]string{80: "198.51.100.44", 81: "203.0.113.7"} {
			if got, err := exitOf(apps.DialContext, port, "/"); err != nil || !strings.Contains(got, want) {
				t.Fatalf("port %d: %q, %v", port, got, err)
			}
		}
		r.Rebind()
	}
	const size = 2 << 20
	if got, err := exitOf(apps.DialContext, 81, fmt.Sprintf("/down?bytes=%d", size)); err != nil || len(got) != size {
		t.Fatalf("downloaded %d bytes, %v", len(got), err)
	}
	if n := relay.Down.Load(); n < 1400 || n > 1452 {
		t.Errorf("packets of up to %d bytes", n)
	}
	if lines.has("error") {
		t.Errorf("log: %q", lines.all())
	}
}

// A silent AmneziaWG country moves to its WireGuard spare, and the other way
// round. Its apps leave through the spare.
func TestSpareOfTheOtherKind(t *testing.T) {
	fastRecovery(t)
	for name, c := range map[string]struct{ mainServer, mainClient, spareServer, spareClient string }{
		"AmneziaWG to WireGuard": {awgServer, awgClient, "", ""},
		"WireGuard to AmneziaWG": {"", "", awgServer, awgClient},
	} {
		t.Run(name, func(t *testing.T) {
			lines := &lineLog{}
			r := NewRouter(lines, fakeOwner{81: 10002})
			defer r.Stop()
			first, port := wgtest.Conf(t, "203.0.113.1", c.mainServer, c.mainClient, "")
			first, relay := relayed(t, first, port)
			relay.Mute.Store(true)
			spare, _ := wgtest.Conf(t, "203.0.113.2", c.spareServer, c.spareClient, "")
			if err := r.AddSpare("NZ", spare); err != nil {
				t.Fatal(err)
			}
			if err := r.AddTunnel("NZ", first); err != nil {
				t.Fatal(err)
			}
			if err := r.SetUidMap("10002=NZ"); err != nil {
				t.Fatal(err)
			}
			if r.MTU() != 1420-24 {
				t.Errorf("MTU %d doesn't fit both configs", r.MTU())
			}
			apps := startRouter(t, r)
			keepDialing(t, apps, 81)
			waitFor(t, "the spare", lines, func() bool { return tunnelStatus(t, r, "NZ").Config == 2 })
			if got, err := exitOf(apps.DialContext, 81, "/"); err != nil || got != "203.0.113.2" {
				t.Fatalf("%q, %v", got, err)
			}
		})
	}
}

// An AmneziaWG country that answered and then went silent is noticed by its
// own key life, tries a WireGuard spare that is silent too, and comes back.
func TestAmneziaMainAndBack(t *testing.T) {
	fastRecovery(t)
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{81: 10002})
	defer r.Stop()
	first, port := wgtest.Conf(t, "203.0.113.1", awgServer, awgClient+"\nRekeyAfterTime=1\nRekeyTimeout=1\nRejectAfterTime=3-4", "")
	first, relay := relayed(t, first, port)
	spare, port := wgtest.Conf(t, "203.0.113.2", "", "", "")
	spare, spareRelay := relayed(t, spare, port)
	spareRelay.Mute.Store(true)
	if err := r.AddSpare("NZ", spare); err != nil {
		t.Fatal(err)
	}
	if err := r.AddTunnel("NZ", first); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10002=NZ"); err != nil {
		t.Fatal(err)
	}
	apps := startRouter(t, r)
	if got, err := exitOf(apps.DialContext, 81, "/"); err != nil || got != "203.0.113.1" {
		t.Fatalf("%q, %v", got, err)
	}
	keepDialing(t, apps, 81)
	relay.Mute.Store(true)
	waitFor(t, "the spare", lines, func() bool { return tunnelStatus(t, r, "NZ").Config == 2 })
	relay.Mute.Store(false)
	waitFor(t, "the main config answering", lines, func() bool {
		s := tunnelStatus(t, r, "NZ")
		return s.Config == 1 && s.HandshakeAgeSec >= 0 && !s.NotResponding
	})
	if got, err := exitOf(apps.DialContext, 81, "/"); err != nil || got != "203.0.113.1" {
		t.Fatalf("%q, %v", got, err)
	}
}

// Moving a tunnel to its server's new address leaves its AmneziaWG settings
// in place.
func TestAmneziaFollowsMovedName(t *testing.T) {
	fastRecovery(t)
	gone := unroutedTestNet(t)
	var moved atomic.Bool
	fakeNames(t, func(string) []netip.Addr {
		if moved.Load() {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		}
		return []netip.Addr{gone}
	})
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{81: 10002})
	defer r.Stop()
	conf, _ := wgtest.Conf(t, "203.0.113.7", awgServer, awgClient, "")
	if err := r.AddTunnel("NZ", strings.Replace(conf, "127.0.0.1:", "home.example:", 1)); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10002=NZ"); err != nil {
		t.Fatal(err)
	}
	apps := startRouter(t, r)
	keepDialing(t, apps, 81)
	waitFor(t, "NZ flagged", lines, func() bool { return lines.has("[NZ] not responding") })
	moved.Store(true)
	waitFor(t, "NZ answering", lines, func() bool { return lines.has("[NZ] responding again") })
	if got, err := exitOf(apps.DialContext, 81, "/"); err != nil || got != "203.0.113.7" {
		t.Fatalf("%q, %v", got, err)
	}
}

// Imports refuse a bad AmneziaWG value. A config stored before such values
// were looked at keeps working without them, and the log says so.
func TestStoredConfigWithBadAmneziaSettings(t *testing.T) {
	conf, _ := wgtest.Conf(t, "203.0.113.7", "", "Jc=500\nS4=20", "PresharedKey = AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	if err := ValidateConfig(conf); err == nil || !strings.Contains(err.Error(), "(jc)") {
		t.Fatalf("import: %v", err)
	}
	if err := ValidateStoredConfig(conf); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if err := ValidateStoredConfig("[Interface]\nPrivateKey = x\n"); err == nil {
		t.Fatal("restore: accepted a config that never worked")
	}
	if psk, err := ConfigHasPSK(conf); err != nil || !psk {
		t.Fatalf("preshared key: %v, %v", psk, err)
	}
	conf = strings.Replace(conf, "PresharedKey = AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "", 1)
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{81: 10002})
	defer r.Stop()
	if err := r.AddSpare("NZ", conf); err != nil {
		t.Fatal(err)
	}
	if err := r.AddTunnel("NZ", conf); err != nil {
		t.Fatal(err)
	}
	if !lines.has("[NZ] AmneziaWG settings ignored: line ") {
		t.Errorf("log: %q", lines.all())
	}
	if r.MTU() != 1420 {
		t.Errorf("MTU %d", r.MTU())
	}
	if err := r.SetUidMap("10002=NZ"); err != nil {
		t.Fatal(err)
	}
	if got, err := exitOf(startRouter(t, r).DialContext, 81, "/"); err != nil || got != "203.0.113.7" {
		t.Fatalf("%q, %v", got, err)
	}
}

func TestKeyLife(t *testing.T) {
	limit := int(notRespondingAfter / time.Second)
	for _, c := range []struct {
		settings string
		want     int // seconds
	}{
		{"", 180},
		{"RejectAfterTime=60", 60},
		{"RejectAfterTime=170-175", 175},
		{"RejectAfterTime=1", limit}, // shorter than a server gets to answer in
		// Long-lived keys: a sending tunnel still handshakes again after
		// RekeyAfterTime (120 s unless set), so silence shows then.
		{"RejectAfterTime=3600", 180},
		{"RejectAfterTime=65535\nRekeyAfterTime=100", 180},
		{"RejectAfterTime=3600\nRekeyAfterTime=500-600", 660},
		{"RejectAfterTime=620\nRekeyAfterTime=600", 620},
		{"RekeyAfterTime=600", 180},
	} {
		conf, _ := wgtest.Conf(t, "x", "", c.settings, "")
		cfg, err := wgconf.Parse(conf)
		if err != nil {
			t.Fatal(err)
		}
		if got := keyLife(cfg); got != time.Duration(c.want)*time.Second {
			t.Errorf("%q: %v, want %d s", c.settings, got, c.want)
		}
	}

	h := &tunnelHealth{keyLife: 60 * time.Second}
	t0 := time.Unix(1_000_000, 0)
	h.update(t0, 59, 1000)
	if !h.trying.IsZero() {
		t.Error("a live key counted as silence")
	}
	h.update(t0, 61, 2000)
	if h.trying.IsZero() {
		t.Error("an expired key not noticed")
	}
}

// The first packets carry the settings also when the config has more peers:
// the engine starts the first peer when it reads the second.
func TestSecondPeerDoesNotUndoDisguise(t *testing.T) {
	for range 10 {
		conf, port := wgtest.Conf(t, "x", awgServer, awgClient, "PersistentKeepalive = 25")
		conf, relay := relayed(t, conf, port)
		r := NewRouter(&lineLog{}, fakeOwner{})
		if err := r.AddTunnel("NZ", wgtest.WithSecondPeer(t, conf)); err != nil {
			t.Fatal(err)
		}
		relay.CheckDisguised(t, 5)
		r.Stop()
	}
}

// The server's address isn't moved again before the config's own retry time
// has given it a handshake.
func TestAddressStaysForARetry(t *testing.T) {
	fastRecovery(t)
	reresolveEvery = 2 * time.Second
	gone := unroutedTestNet(t)
	fakeNames(t, func(string) []netip.Addr { return []netip.Addr{gone, netip.MustParseAddr("127.0.0.1")} })
	lines := &lineLog{}
	r := NewRouter(lines, fakeOwner{81: 10002})
	defer r.Stop()
	conf, _ := wgtest.Conf(t, "x", "", "RekeyTimeout=4", "")
	if err := r.AddTunnel("NZ", strings.Replace(conf, "127.0.0.1:", "home.example:", 1)); err != nil {
		t.Fatal(err)
	}
	if err := r.SetUidMap("10002=NZ"); err != nil {
		t.Fatal(err)
	}
	keepDialing(t, startRouter(t, r), 81)
	waitFor(t, "NZ answering", lines, func() bool { return lines.has("[NZ] responding again") })
	if n := lines.count("trying its server's address"); n != 1 {
		t.Errorf("moved %d times; log: %q", n, lines.all())
	}
}

// A silent country whose settings the server has to share says so.
func TestSilentLogNamesSettingsToCheck(t *testing.T) {
	fastRecovery(t)
	const hint = "settings must match the server's"
	for iface, want := range map[string]bool{"": false, "Jc=2\nJmax=50": false, "S1=77\nH1=987654": true} {
		lines := &lineLog{}
		r := NewRouter(lines, fakeOwner{81: 10002})
		conf, _ := wgtest.Conf(t, "x", "", iface, "")
		conf, _ = relayedMuted(t, conf)
		if err := r.AddTunnel("NZ", conf); err != nil {
			t.Fatal(err)
		}
		if err := r.SetUidMap("10002=NZ"); err != nil {
			t.Fatal(err)
		}
		apps := startRouter(t, r)
		keepDialing(t, apps, 81)
		waitFor(t, "NZ flagged", lines, func() bool { return lines.has("[NZ] not responding") })
		if lines.has(hint) != want || lines.has("77") || lines.has("987654") {
			t.Errorf("%q: log %q", iface, lines.all())
		}
		r.Stop()
	}
}

// A spare whose AmneziaWG settings are ignored still counts for the MTU.
func TestStoredSpareCountsForMTU(t *testing.T) {
	conf, _ := wgtest.Conf(t, "x", "", "", "")
	spare, _ := wgtest.Conf(t, "y", "", "Jc=500\nMTU=1300", "")
	r := NewRouter(&lineLog{}, fakeOwner{})
	defer r.Stop()
	if err := r.AddSpare("NZ", spare); err != nil {
		t.Fatal(err)
	}
	if err := r.AddTunnel("NZ", conf); err != nil {
		t.Fatal(err)
	}
	if r.MTU() != 1300 {
		t.Errorf("MTU %d", r.MTU())
	}
}
