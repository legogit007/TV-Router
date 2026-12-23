package wgprobe

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/legogit007/tv-router/golib/internal/wgtest"
)

func TestProbeThroughAmneziaServer(t *testing.T) {
	const settings = "s1=20\ns2=20\ns3=20\ns4=20\nh1=1000-2000\nh2=3000\nh3=4000\nh4=5000\nheader_protection_key=0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\n"
	conf, _ := wgtest.Conf(t, "203.0.113.20", settings,
		"S1=20\nS2=20\nS3=20\nS4=20\nH1=1000-2000\nH2=3000\nH3=4000\nH4=5000\nHeaderProtectionKey=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\nJc=3\nJmax=60", "")
	plain, _ := wgtest.Conf(t, "203.0.113.10", "", "", "")
	s := NewProber(nil)
	defer s.StopAll()
	for name, c := range map[string]string{"IN": conf, "US": plain} {
		if err := s.AddTunnel(name, c); err != nil {
			t.Fatal(err)
		}
	}
	var results []ProbeResult
	if err := json.Unmarshal([]byte(s.ProbeAll("http://10.0.0.1/", 10)), &results); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"IN": "203.0.113.20", "US": "203.0.113.10"}
	for _, r := range results {
		if r.Error != "" || r.ExitIP != want[r.Name] || r.HandshakeAgeSec < 0 {
			t.Errorf("%+v", r)
		}
	}
	if len(results) != 2 {
		t.Fatalf("%d results", len(results))
	}
}

func TestSecondPeerDoesNotUndoDisguise(t *testing.T) {
	for range 10 {
		conf, port := wgtest.Conf(t, "x", "s1=20\nh1=1000-2000\n", "S1=20\nH1=1000-2000\nJc=3\nJmin=50\nJmax=60\nI1=<b 0xc0ff>", "PersistentKeepalive = 25")
		relay := wgtest.NewRelay(t, port)
		conf = strings.Replace(conf, "127.0.0.1:"+port, "127.0.0.1:"+relay.Port, 1)
		s := NewProber(nil)
		if err := s.AddTunnel("NZ", wgtest.WithSecondPeer(t, conf)); err != nil {
			t.Fatal(err)
		}
		relay.CheckDisguised(t, 5)
		s.StopAll()
	}
}

// A stored config with settings an import would refuse can still be tested.
func TestProbeStoredConfigWithBadSettings(t *testing.T) {
	conf, _ := wgtest.Conf(t, "203.0.113.9", "", "Jc=500", "")
	s := NewProber(nil)
	defer s.StopAll()
	if err := s.AddTunnel("NZ", conf); err != nil {
		t.Fatal(err)
	}
	if out := s.ProbeAll("http://10.0.0.1/", 10); !strings.Contains(out, `"exitIp":"203.0.113.9"`) {
		t.Fatal(out)
	}
}
