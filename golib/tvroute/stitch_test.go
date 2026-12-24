package tvroute

import (
	"bytes"
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"
)

const appStitchRule = "uid=10001;mode=noh2;hosts=vod-origin-cdn.example"

var (
	adSession = []string{"http/1.1"}       // an app's MediaTailor session client
	videoPlay = []string{"h2", "http/1.1"} // its video player
)

func stitchCount(t *testing.T, r *Router) int64 {
	t.Helper()
	var s BlockStatus
	if err := json.Unmarshal([]byte(r.BlockStatusJSON()), &s); err != nil {
		t.Fatal(err)
	}
	for _, a := range s.Apps {
		if a.UID == 10001 {
			return a.Stitch
		}
	}
	return 0
}

func TestStitchRuleRefusesAdSessionOnlyAtAdsLevel(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	if err := r.SetStitchRules(appStitchRule); err != nil {
		t.Fatal(err)
	}
	// Default level (Trackers): the rule waits.
	if sendHello(t, r, tn, h, 44000, "vod-origin-cdn.example", adSession) {
		t.Fatal("rule applied at the Trackers level")
	}
	if err := r.SetAppLevels("10001=2"); err != nil {
		t.Fatal(err)
	}
	if !sendHello(t, r, tn, h, 44001, "vod-origin-cdn.example", adSession) {
		t.Fatal("ad-session client not refused at Trackers and ads")
	}
	if sendHello(t, r, tn, h, 44002, "vod-origin-cdn.example", videoPlay) {
		t.Fatal("video client refused")
	}
	if sendHello(t, r, tn, h, 44003, "other.example", adSession) {
		t.Fatal("other host refused")
	}
	if got := stitchCount(t, r); got != 1 {
		t.Fatalf("stitch count %d, want 1", got)
	}
	// Paused or Off: nothing is inspected.
	if err := r.SetAppLevels("10001=0"); err != nil {
		t.Fatal(err)
	}
	if sendHello(t, r, tn, h, 44004, "vod-origin-cdn.example", adSession) {
		t.Fatal("rule applied at the Off level")
	}
	// Removing the rules turns it off.
	if err := r.SetAppLevels("10001=2"); err != nil {
		t.Fatal(err)
	}
	if err := r.SetStitchRules(""); err != nil {
		t.Fatal(err)
	}
	if sendHello(t, r, tn, h, 44005, "vod-origin-cdn.example", adSession) {
		t.Fatal("rule still on after removal")
	}
}

func TestStitchGuardPausesAfterTooManyRefusals(t *testing.T) {
	synctest.Test(t, testStitchGuardPausesAfterTooManyRefusals)
}

func testStitchGuardPausesAfterTooManyRefusals(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	if err := r.SetStitchRules(appStitchRule); err != nil {
		t.Fatal(err)
	}
	if err := r.SetAppLevels("10001=2"); err != nil {
		t.Fatal(err)
	}
	for i := range stitchMaxRefusals {
		if !sendHello(t, r, tn, h, uint16(44100+i), "vod-origin-cdn.example", adSession) {
			t.Fatalf("refusal %d not made", i)
		}
	}
	if r.ab.stitch.pausedUntil(10001) != 0 {
		t.Fatal("paused too early")
	}
	// One more within the window: the guard pauses the rule and lets it through.
	if sendHello(t, r, tn, h, 44200, "vod-origin-cdn.example", adSession) {
		t.Fatal("guard didn't pause the rule")
	}
	if r.ab.stitch.pausedUntil(10001) == 0 {
		t.Fatal("pause not reported")
	}
	if sendHello(t, r, tn, h, 44201, "vod-origin-cdn.example", adSession) {
		t.Fatal("refused while paused")
	}
	// The pause lasts stitchPauseMs from the refusal that tripped it.
	time.Sleep(stitchPauseMs*time.Millisecond - time.Millisecond)
	if sendHello(t, r, tn, h, 44202, "vod-origin-cdn.example", adSession) {
		t.Fatal("refused before the pause ended")
	}
	time.Sleep(time.Millisecond)
	if !sendHello(t, r, tn, h, 44203, "vod-origin-cdn.example", adSession) {
		t.Fatal("rule didn't come back after the pause")
	}
}

// Refusals spread out wider than the guard's window never pause the rule.
func TestStitchGuardWindowSlides(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, tn, h := labRouter(t, fullConf)
		if err := r.SetStitchRules(appStitchRule); err != nil {
			t.Fatal(err)
		}
		if err := r.SetAppLevels("10001=2"); err != nil {
			t.Fatal(err)
		}
		gap := stitchWindowMs * time.Millisecond / stitchMaxRefusals
		for i := range 3 * stitchMaxRefusals {
			if !sendHello(t, r, tn, h, uint16(44400+i), "vod-origin-cdn.example", adSession) {
				t.Fatalf("refusal %d turned into a pass", i)
			}
			time.Sleep(gap)
		}
	})
}

func TestSetStitchRulesRejectsBadSpecs(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	if err := r.SetStitchRules(appStitchRule); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{
		"uid=10001;hosts=a.example",            // no mode
		"uid=10001;mode=trace;hosts=a.example", // trace is experiment-only
		"mode=noh2;hosts=a.example",            // no uid
		"uid=99;mode=noh2;hosts=a.example",     // system uid
		"uid=10001;mode=noh2;hosts=localhost",  // not a domain
		"uid=10001;mode=noh2",                  // no hosts
		appStitchRule + "\n" + appStitchRule,   // duplicate
		"nonsense",
	} {
		if err := r.SetStitchRules(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	// A rejected spec leaves the previous rules in place.
	if err := r.SetAppLevels("10001=2"); err != nil {
		t.Fatal(err)
	}
	if !sendHello(t, r, tn, h, 44300, "vod-origin-cdn.example", adSession) {
		t.Fatal("previous rules lost after a rejected spec")
	}
}

// A ClientHello larger than one segment can show the host name before the
// list of protocols. The video player must not be taken for the ad session
// because its "h2" is still on the way.
func TestStitchRuleWaitsForTheProtocolList(t *testing.T) {
	r, tn, h := labRouter(t, fullConf)
	if err := r.SetStitchRules(appStitchRule); err != nil {
		t.Fatal(err)
	}
	if err := r.SetAppLevels("10001=2"); err != nil {
		t.Fatal(err)
	}
	send := func(sport uint16, protos []string) (refused bool) {
		t.Helper()
		b := helloALPN(t, "vod-origin-cdn.example", protos)
		cut := bytes.Index(b, append([]byte{byte(len(protos[0]))}, protos[0]...))
		if at := bytes.Index(b, []byte("vod-origin-cdn.example")); at < 0 || cut < at {
			t.Fatalf("host name at %d, protocols at %d", at, cut)
		}
		r.fromApps(tcpTo(t, "203.0.113.7", sport, 443, 0x02, nil))
		r.fromApps(tcpTo(t, "203.0.113.7", sport, 443, 0x18, b[:cut]))
		if got := h.take(); len(got) != 0 {
			t.Fatal("decided before the protocols arrived")
		}
		r.fromApps(tcpTo(t, "203.0.113.7", sport, 443, 0x18, b[cut:]))
		drain(tn)
		return len(h.take()) == 1
	}
	if send(45000, videoPlay) {
		t.Fatal("video client refused")
	}
	if !send(45001, adSession) {
		t.Fatal("ad-session client not refused")
	}
}
