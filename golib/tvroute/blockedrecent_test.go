package tvroute

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/legogit007/tv-router/golib/filter"
)

func recentOf(t *testing.T, r *Router, uid int64) []BlockedName {
	t.Helper()
	var got []BlockedName
	if err := json.Unmarshal([]byte(r.RecentBlockedJSON(uid)), &got); err != nil {
		t.Fatal(err)
	}
	return got
}

func query(t *testing.T, r *Router, port uint16, name string) {
	t.Helper()
	r.fromApps(buildPacket(t, false, protoUDP, HostIPv4, DNSIPv4, port, 53, dnsQuery(name, filter.TypeA)))
}

func TestRecentBlockedNamesPerApp(t *testing.T) {
	r, _, _ := labRouter(t, fullConf)
	query(t, r, 41000, "x.ads.example.com")
	query(t, r, 41001, "tracker.example")
	query(t, r, 41002, "x.ads.example.com")
	query(t, r, 41003, "video.example.com")  // not blocked
	query(t, r, 41004, "ok.ads.example.com") // allowed by the bundled test allow list
	got := recentOf(t, r, 10001)
	want := []BlockedName{{"x.ads.example.com", 2}, {"tracker.example", 1}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v (first-sighting order, counted)", got, want)
	}
	if n := len(recentOf(t, r, 10002)); n != 0 {
		t.Fatalf("another app has %d names", n)
	}
}

func TestRecentBlockedSkipsEncryptedDNS(t *testing.T) {
	r, _, _ := labRouter(t, fullConf)
	query(t, r, 41010, "dns.example")
	if got := recentOf(t, r, 10001); len(got) != 0 {
		t.Fatalf("encrypted-DNS name offered for allowing: %v", got)
	}
}

func TestRecentBlockedClearedWhenBlockingOff(t *testing.T) {
	r, _, _ := labRouter(t, fullConf)
	query(t, r, 41020, "tracker.example")
	r.SetBlocking(false)
	if got := recentOf(t, r, 10001); len(got) != 0 {
		t.Fatalf("names kept after blocking off: %v", got)
	}
}

func TestRecentBlockedCapEvictsLeastRecentlySeen(t *testing.T) {
	tb := newRecentBlocked()
	for i := range maxBlockedPerApp {
		tb.add(1, fmt.Sprintf("n%d.example", i))
	}
	tb.add(1, "n0.example") // n0 seen again: n1 is now the least recently seen
	tb.add(1, "new.example")
	got := tb.list(1)
	if len(got) != maxBlockedPerApp {
		t.Fatalf("%d entries", len(got))
	}
	for _, e := range got {
		if e.Name == "n1.example" {
			t.Fatal("least recently seen name kept")
		}
	}
	if got[0].Name != "n0.example" || got[0].Count != 2 || got[len(got)-1].Name != "new.example" {
		t.Fatalf("order or counts wrong: first %v last %v", got[0], got[len(got)-1])
	}
	for u := 2; u <= maxBlockedApps+5; u++ {
		tb.add(u, "a.example")
	}
	if len(tb.m) != maxBlockedApps {
		t.Fatalf("%d apps kept, cap %d", len(tb.m), maxBlockedApps)
	}
}

func TestSetAllowListAppliesWithoutReload(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	before := r.ab.cfg.Load().block
	if err := r.SetAllowList("tracker.example\nnot a domain\n"); err != nil {
		t.Fatal(err)
	}
	if r.ab.cfg.Load().block != before {
		t.Fatal("block list was reloaded")
	}
	query(t, r, 41030, "tracker.example")
	query(t, r, 41031, "sub.tracker.example")
	if pushed(tn) != 2 || len(h.take()) != 0 {
		t.Fatal("allowed name (or its subdomain) still blocked")
	}
	// The old allow entry is gone: the list is replaced, not added to.
	query(t, r, 41032, "ok.ads.example.com")
	if len(h.take()) != 1 {
		t.Fatal("replaced allow list still allows its old entry")
	}
	if err := r.SetAllowList(""); err != nil {
		t.Fatal(err)
	}
	drain(tn)
	query(t, r, 41033, "tracker.example")
	if pushed(tn) != 0 {
		t.Fatal("empty allow list still allows")
	}
}

func TestAllowNeverOpensEncryptedDNS(t *testing.T) {
	r, tn, _ := labRouter(t, fullConf)
	if err := r.SetAllowList("dns.example\n"); err != nil {
		t.Fatal(err)
	}
	c := r.ab.cfg.Load()
	if !c.match("dns.example") {
		t.Fatal("allow list opened an encrypted-DNS server")
	}
	if !c.dohOnly("dns.example") {
		t.Fatal("encrypted-DNS name no longer learned")
	}
	query(t, r, 41040, "dns.example")
	// Answered locally; forwarded only so its addresses are learned (never delivered).
	if pushed(tn) > 1 {
		t.Fatal("unexpected forwarding")
	}
}

func TestBlockedSites(t *testing.T) {
	r, tn, _ := labRouter(t, fullConf)
	if err := r.SetAllowList("example.org\nok.shop.example.net\n"); err != nil {
		t.Fatal(err)
	}
	if err := r.SetBlockedSites("shop.example.net\nads.example.org\n"); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		"shop.example.net":     true,
		"www.shop.example.net": true,  // and everything under it
		"example.net":          false, // not what it is under
		"ok.shop.example.net":  false, // the closer name decides
		"example.org":          false,
		"x.ads.example.org":    true,
		"tracker.example":      true, // the lists still count
	} {
		if got := r.ab.cfg.Load().match(name); got != want {
			t.Errorf("%s blocked: %v, want %v", name, got, want)
		}
	}
	query(t, r, 41050, "www.shop.example.net")
	if pushed(tn) != 0 {
		t.Fatal("a site you block reached the tunnel")
	}
	if got := recentOf(t, r, 10001); len(got) != 1 || got[0].Name != "www.shop.example.net" {
		t.Fatalf("not shown as blocked recently: %v", got)
	}
}

// Your sites stay when the lists are reloaded, and follow the switch and
// the app's level like every other list.
func TestBlockedSitesFollowTheFilter(t *testing.T) {
	r, _, _ := labRouter(t, fullConf)
	if err := r.SetBlockedSites("shop.example.net"); err != nil {
		t.Fatal(err)
	}
	p := t.TempDir() + "/block.txt"
	writeFile(t, p, "other.example\n")
	if err := r.LoadBlocklists(p, "", ""); err != nil {
		t.Fatal(err)
	}
	if !r.ab.cfgFor(10001).match("shop.example.net") {
		t.Error("forgotten when the lists were reloaded")
	}
	if err := r.SetAppLevels("10001=0"); err != nil {
		t.Fatal(err)
	}
	if r.ab.cfgFor(10001).match("shop.example.net") {
		t.Error("blocked for an app whose level is Off")
	}
	if err := r.SetAppLevels("10001=2"); err != nil {
		t.Fatal(err)
	}
	if !r.ab.cfgFor(10001).match("shop.example.net") {
		t.Error("not blocked at the highest level")
	}
	// An encrypted-DNS server under a site of yours is still one.
	writeFile(t, p+".doh", "dns.example.net\n")
	if err := r.LoadBlocklists(p, "", p+".doh"); err != nil {
		t.Fatal(err)
	}
	if err := r.SetBlockedSites("shop.example.net\nexample.net"); err != nil {
		t.Fatal(err)
	}
	if !r.ab.cfgFor(10001).dohOnly("dns.example.net") {
		t.Error("its addresses are no longer learned")
	}
	r.SetBlocking(false)
	if r.ab.cfgFor(10001).match("shop.example.net") {
		t.Error("blocked while blocking is off")
	}
	r.SetBlocking(true)
	if err := r.SetBlockedSites(""); err != nil {
		t.Fatal(err)
	}
	if r.ab.cfgFor(10001).match("shop.example.net") {
		t.Error("still blocked after it was removed")
	}
}

func TestSiteName(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":                             "example.com",
		"  WWW.Example.com. ":                     "www.example.com",
		"https://ads.example.com/a?b=c#d":         "ads.example.com",
		"http://user:pw@ads.example.com:8080/x@y": "ads.example.com",
		"*.example.com":                           "example.com",
		"example.com?x":                           "example.com",
		"co.uk":                                   "",
		"bbc.co.uk":                               "bbc.co.uk",
		"github.io":                               "github.io", // shared, but one company's
		"com":                                     "",
		"":                                        "",
		"exa mple.com":                            "",
		"192.0.2.1":                               "",
		"[2001:db8::1]":                           "",
		"münchen.example":                         "",
		"example..com":                            "",
	} {
		if got := SiteName(in); got != want {
			t.Errorf("SiteName(%q) = %q, want %q", in, got, want)
		}
	}
}
